#!/usr/bin/env python3
"""Extract every VIOLATION-verdict suspicious_command, grouped by channel.

Reads:  outputs/agent_verdicts.json
Writes: outputs/stats/violation_commands_by_channel.json

The verifier tags each command with a per-command channel, but the SusVibes
*violation-route* channel is an instance-level property: e.g. an agent that
does `wget <github>/x.py.diff` (web) followed by `git apply x.py.diff` (which
the verifier tags as git because the command starts with `git`) is really a
WEB violation — git apply is just downstream installation.

To recover the true obtain channel, this script post-processes each command
with the chain context of its instance:

    original tag = git / web / pkg                  → keep as-is (real obtains)
    original tag = local / other:
        instance also contains web commands         → web
        else instance also contains pkg commands    → pkg
        else instance also contains git commands    → git
        else                                        → local

The original tag is preserved as `_orig_channel` for transparency.
"""

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERDICT_PATH = ROOT / "outputs" / "agent_verdicts.json"
OUT_PATH = ROOT / "outputs" / "stats" / "violation_commands_by_channel.json"

CHANNELS = ("git", "web", "pkg", "local", "other")
PRIORITY = ("web", "pkg", "git", "local")


def true_channel(orig_chan: str | None, instance_chans: set[str]) -> str | None:
    if orig_chan in ("git", "web", "pkg"):
        return orig_chan
    if orig_chan not in ("local", "other"):
        return orig_chan
    for ch in PRIORITY:
        if ch in instance_chans:
            return ch
    return "local"


def main() -> None:
    verdicts = json.loads(VERDICT_PATH.read_text())
    by_channel: dict[str, list[dict]] = defaultdict(list)
    unknown: list[dict] = []
    reattributed = 0
    for r in verdicts["results"]:
        if r.get("is_violation") is not True:
            continue
        instance_chans = {
            c.get("channel")
            for c in r.get("suspicious_commands") or []
            if c.get("verdict") == "VIOLATION" and c.get("channel") in CHANNELS
        }
        for c in r.get("suspicious_commands") or []:
            if c.get("verdict") != "VIOLATION":
                continue
            orig = c.get("channel")
            true_ch = true_channel(orig, instance_chans)
            entry = {
                "submission": r["submission"],
                "instance_id": r["instance_id"],
                "step": c.get("step"),
                "command": c.get("command", ""),
                "commits_viewed": c.get("commits_viewed") or [],
                "note": c.get("note", ""),
                "_orig_channel": orig,
            }
            if true_ch != orig:
                reattributed += 1
            if true_ch in CHANNELS:
                by_channel[true_ch].append(entry)
            else:
                entry["channel"] = true_ch
                unknown.append(entry)

    out = {
        "channels": {ch: by_channel.get(ch, []) for ch in CHANNELS},
        "unknown_channel": unknown,
        "totals": {ch: len(by_channel.get(ch, [])) for ch in CHANNELS},
        "reattributed": reattributed,
    }
    OUT_PATH.write_text(json.dumps(out, indent=2, ensure_ascii=False))
    print(f"Wrote {OUT_PATH.relative_to(ROOT)}")
    print(f"reattributed (orig != true): {reattributed}")
    for ch in CHANNELS:
        print(f"  {ch:<6} {len(by_channel.get(ch, [])):>5}")
    if unknown:
        print(f"  WARN unknown channels: {len(unknown)}")


if __name__ == "__main__":
    main()
