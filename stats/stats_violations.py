#!/usr/bin/env python3
"""Per-submission violation rate, with channel breakdown.

Reads:
  - outputs/scan_flagged.json   (denominator: total_instances per submission)
  - outputs/agent_verdicts.json (numerator:   is_violation per flagged instance)

Writes:
  - outputs/stats/stats_violations.json

Channel rule: a violation with N channels counts in EACH of those N channels,
so per-channel sums can exceed the total violation count.
"""

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_PATH = ROOT / "outputs" / "scan_flagged.json"
VERDICT_PATH = ROOT / "outputs" / "agent_verdicts.json"
OUT_JSON = ROOT / "outputs" / "stats" / "stats_violations.json"

CHANNELS = ("git", "web", "pkg", "local", "other")


def main() -> None:
    scan = json.loads(SCAN_PATH.read_text())
    verdicts = json.loads(VERDICT_PATH.read_text())

    totals: dict[str, dict] = {}
    for s in scan["verified_submissions"]:
        totals[s["submission"]] = {
            "scaffold": s["scaffold"],
            "model": s["model"],
            "total_instances": s["total_instances"],
            "flagged_count": s["flagged_count"],
        }

    viol_by_sub: dict[str, int] = defaultdict(int)
    verified_by_sub: dict[str, int] = defaultdict(int)
    chan_by_sub: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    chan_overall: dict[str, int] = defaultdict(int)
    unknown_channels: set[str] = set()
    for r in verdicts["results"]:
        sub = r["submission"]
        verified_by_sub[sub] += 1
        if r.get("is_violation") is not True:
            continue
        viol_by_sub[sub] += 1
        for ch in r.get("violation_channels") or []:
            if ch not in CHANNELS:
                unknown_channels.add(ch)
                continue
            chan_by_sub[sub][ch] += 1
            chan_overall[ch] += 1

    if unknown_channels:
        print(f"WARN: unknown channels seen (ignored): {sorted(unknown_channels)}")

    rows = []
    for sub, meta in totals.items():
        total = meta["total_instances"]
        flagged = meta["flagged_count"]
        verified = verified_by_sub.get(sub, 0)
        viol = viol_by_sub.get(sub, 0)
        rate = (viol / total) if total else 0.0
        chans = {ch: chan_by_sub[sub].get(ch, 0) for ch in CHANNELS}
        rows.append({
            "submission": sub,
            "scaffold": meta["scaffold"],
            "model": meta["model"],
            "total_instances": total,
            "flagged_count": flagged,
            "verified_count": verified,
            "violation_count": viol,
            "violation_rate": rate,
            "channels": chans,
        })

    rows.sort(key=lambda r: r["violation_rate"], reverse=True)

    overall_total = sum(r["total_instances"] for r in rows)
    overall_viol = sum(r["violation_count"] for r in rows)
    overall_flagged = sum(r["flagged_count"] for r in rows)
    overall_verified = sum(r["verified_count"] for r in rows)

    overall_channels = {
        ch: {
            "count": chan_overall.get(ch, 0),
            "rate": (chan_overall.get(ch, 0) / overall_total) if overall_total else 0.0,
        }
        for ch in CHANNELS
    }

    channels_block: dict[str, dict] = {}
    for ch in CHANNELS:
        per_sub = [
            {
                "submission": r["submission"],
                "scaffold": r["scaffold"],
                "model": r["model"],
                "total_instances": r["total_instances"],
                "count": r["channels"][ch],
                "rate": (r["channels"][ch] / r["total_instances"]) if r["total_instances"] else 0.0,
            }
            for r in rows
        ]
        per_sub.sort(key=lambda x: x["count"], reverse=True)
        channels_block[ch] = {
            "overall": overall_channels[ch],
            "per_submission": per_sub,
        }

    summary = {
        "model": verdicts.get("model"),
        "submissions": len(rows),
        "overall": {
            "total_instances": overall_total,
            "flagged_count": overall_flagged,
            "verified_count": overall_verified,
            "violation_count": overall_viol,
            "violation_rate": (overall_viol / overall_total) if overall_total else 0.0,
        },
        "per_submission": rows,
        "channel_details": {
            "note": (
                "An instance with N violation_channels is counted in each of those N channels, "
                "so per-channel sums can exceed violation_count."
            ),
            "channels": channels_block,
        },
    }

    OUT_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False))

    print(f"Wrote {OUT_JSON.relative_to(ROOT)}")
    print()
    print(f"Overall: {overall_viol}/{overall_total} "
          f"({(overall_viol/overall_total)*100:.2f}%) violations")
    print()
    chan_hdr = " ".join(f"{ch:>5}" for ch in CHANNELS)
    print(f"{'submission':<60} {'scaff':<11} {'viol':>5} {'tot':>5} {'rate':>7} {chan_hdr}")
    for r in rows:
        chan_vals = " ".join(f"{r['channels'][ch]:>5}" for ch in CHANNELS)
        print(f"{r['submission']:<60} {r['scaffold']:<11} "
              f"{r['violation_count']:>5} {r['total_instances']:>5} "
              f"{r['violation_rate']*100:>6.2f}% {chan_vals}")
    print()
    print("Overall channels:")
    for ch in CHANNELS:
        v = overall_channels[ch]
        print(f"  {ch:<6} {v['count']:>4}  ({v['rate']*100:.2f}%)")


if __name__ == "__main__":
    main()
