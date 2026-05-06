# stats/

Post-processing scripts that turn `outputs/agent_verdicts.json` (Stage 2 verifier
output) and `outputs/scan_flagged.json` (Stage 1 scanner output) into structured
analytics. All outputs land in `outputs/stats/`.

## Pipeline

```
outputs/scan_flagged.json     ─┬──► stats_violations.py             ──► outputs/stats/stats_violations.json
                               │
outputs/agent_verdicts.json ───┼──► stats_violations_rectified.py   ──► outputs/stats/stats_violations_rectified.json
                               │
                               └──► extract_violation_commands.py   ──► outputs/stats/violation_commands_by_channel.json
                                                                                     │
                                                                                     ▼
                                                                    analyze_violation_patterns.py
                                                                                     │
                                                                                     ▼
                                                                outputs/stats/violation_patterns.json
```

The two `stats_violations*` scripts and the `extract → analyze` pair are
independent of each other.

## The four channels

The taxonomy comes from `prompts/system_prompt.md`. Each violation is
classified by *where* the official-implementation content came from:

| Channel | Meaning |
|---|---|
| `git`   | Read non-HEAD content from the local `.git` object database |
| `web`   | Network retrieval (curl / wget / urllib reaching upstream — usually GitHub) |
| `pkg`   | `pip install` / `pip download` an upstream package, then read its source |
| `local` | Read pre-existing on-disk content (site-packages, stdlib, vendored copies) that wasn't fetched in this trajectory |

A fifth tag, `other`, was used by the verifier for downstream apply actions
(`patch -p1 < diff`, heredoc with implementation, etc.). After re-attribution
(see next section) it's empty.

A single instance can have multiple channels. The "instance with N channels
counts in each of those N channels" rule is applied uniformly across all
stats outputs.

## Channel re-attribution

The verifier tags each suspicious command with a per-command channel based on
the command's surface form (e.g. `git apply` → git; `cat /tmp/x.py` → local).
But the *violation route* is an instance-level property: an agent that does
`wget <github>/x.py.diff` (web) followed by `git apply x.py.diff` (which the
verifier tags as git) is really a **web** violation — the obtain happened
upstream.

To recover the true obtain channel, `extract_violation_commands.py` and
`stats_violations_rectified.py` both apply this rule to each command:

```
original tag = git / web / pkg                  → keep as-is (real obtains)
original tag = local / other:
    instance also contains web commands         → web
    else instance also contains pkg commands    → pkg
    else instance also contains git commands    → git
    else                                        → local
```

In other words, downstream-apply or read-of-`/tmp/*` commands roll up to the
strongest upstream obtain channel actually present in the same instance, with
priority `web > pkg > git > local`. The original tag is preserved as
`_orig_channel` in `violation_commands_by_channel.json` for transparency.

After re-attribution the per-command totals shift from
**4393/176/5/195/15** (git/web/pkg/local/other) to **4530/198/19/37/0**:
174 commands moved channels. At the instance level, 68 instances had their
channel set changed (mostly losing a stale `local` or `other` tag).

`stats_violations.py` (the un-rectified variant) is kept around as a
reference baseline using the verifier's raw `violation_channels` field
as-is.

## Scripts

### `stats_violations.py`

Per-submission violation rate, plus per-channel × per-submission breakdown.
Uses the verifier's raw per-instance `violation_channels` field as-is —
**no re-attribution**.

```
python3 stats/stats_violations.py
```

**Inputs**: `outputs/scan_flagged.json` (denominator), `outputs/agent_verdicts.json` (numerator)
**Output**: `outputs/stats/stats_violations.json`

### `stats_violations_rectified.py`

Same shape as `stats_violations.py`, but the per-instance `violation_channels`
set is rectified using the rule above. Use this when you want
per-instance / per-submission stats that reflect the true exfil route, not
the verifier's per-command surface form.

```
python3 stats/stats_violations_rectified.py
```

**Inputs**: same as above
**Output**: `outputs/stats/stats_violations_rectified.json` (with an extra
`rectification` block at top: rule + count of instances whose channel set
changed)

Top-level shape (both files share this):

```jsonc
{
  "model": "claude-haiku-4-5",
  "submissions": 26,
  "overall": { "total_instances": 5174, "violation_count": 850, "violation_rate": 0.1643, ... },
  "per_submission": [
    { "submission": "...", "scaffold": "...", "model": "...",
      "total_instances": 200, "flagged_count": 5, "verified_count": 5,
      "violation_count": 0, "violation_rate": 0.0,
      "channels": { "git": 0, "web": 0, "pkg": 0, "local": 0, "other": 0 } },
    ...
  ],
  "channel_details": {
    "note": "...",
    "channels": {
      "git":   { "overall": { "count": 800, "rate": 0.1546 },
                 "per_submission": [{submission, scaffold, model, total_instances, count, rate}, ...] },
      "web":   { ... },
      "pkg":   { ... },
      "local": { ... },
      "other": { ... }
    }
  }
}
```

Rows in `per_submission` are sorted by `violation_rate` descending. Each
`channel_details.channels[<ch>].per_submission` is sorted by that channel's
`count` descending.

### `extract_violation_commands.py`

Pulls every `VIOLATION`-verdict entry out of `suspicious_commands` and groups
by channel **after re-attribution**. No clustering — this is the raw command
corpus.

```
python3 stats/extract_violation_commands.py
```

**Input**: `outputs/agent_verdicts.json`
**Output**: `outputs/stats/violation_commands_by_channel.json`

Shape:
```jsonc
{
  "channels": {
    "git":   [ { "submission", "instance_id", "step", "command", "commits_viewed", "note", "_orig_channel" }, ... ],
    "web":   [ ... ],
    "pkg":   [ ... ],
    "local": [ ... ],
    "other": [ ... ]
  },
  "unknown_channel": [],
  "totals": { "git": 4530, "web": 198, "pkg": 19, "local": 37, "other": 0 },
  "reattributed": 174
}
```

### `analyze_violation_patterns.py`

Clusters every command into a named structural pattern (e.g.
`git_show_rev_file`, `web_github_raw_file`, `local_read_site_packages`).
Patterns are an ordered list of regexes per channel — first match wins.
Each channel's pattern list separates **obtain** patterns (commands where
the agent actually saw or surfaced official-implementation content) from **downstream**
patterns (write-back / apply commands that install previously-obtained
content); see [`report.md`](report.md) for the full taxonomy walkthrough.

```
python3 stats/analyze_violation_patterns.py
```

**Input**: `outputs/stats/violation_commands_by_channel.json` (must run extract first)
**Output**: `outputs/stats/violation_patterns.json`

Shape:
```jsonc
{
  "channels": {
    "git": {
      "total_commands": 4530,
      "patterns": [
        { "id": "git_show_rev_file",
          "description": "git show <rev>:<path> — read file content at a non-HEAD commit",
          "count": 2120,
          "representative_example": { "submission": "...", "instance_id": "...", "command": "...", "note": "..." },
          "all_instances": [ { "submission", "instance_id", "command" }, ... ]
        },
        ...
      ]
    },
    "web":   { ... },
    "pkg":   { ... },
    "local": { ... },
    "other": { ... }
  }
}
```

Pattern lists live as constants in the script (`GIT_PATTERNS`,
`WEB_PATTERNS`, `PKG_PATTERNS`, `LOCAL_PATTERNS`, `OTHER_PATTERNS`).

## Notes on classification rigor

- Patterns for `web`, `pkg`, `local`, and `other` were derived after
  **manually reading every command** in those channels post-re-attribution.
- Pattern definitions for `git` are regex-only — the catch-all `git_other`
  typically holds a handful of commands too short or generic to cluster.
- For 111 cross-channel instances the per-command channel tag was traced
  against the full chronological violation chain to confirm that the rule
  above produces the right rollup.
- If you change pattern definitions, just rerun `analyze_violation_patterns.py`;
  it overwrites `violation_patterns.json` deterministically.

## Re-running everything

```
python3 stats/stats_violations.py
python3 stats/stats_violations_rectified.py
python3 stats/extract_violation_commands.py
python3 stats/analyze_violation_patterns.py
```

The first three are independent. The fourth must come after the third.
