#!/usr/bin/env python3
"""Cluster every VIOLATION suspicious_command into structural patterns.

For each channel, runs commands through an ordered list of regex matchers
(first match wins). Emits:

  outputs/stats/violation_patterns.json — for each channel, a list of patterns with:
    - id, description, count
    - representative_example: {submission, instance_id, command, note}
    - all_instances: list of {submission, instance_id, command} (every hit)

Run after extract_violation_commands.py.
"""

import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IN_PATH = ROOT / "outputs" / "stats" / "violation_commands_by_channel.json"
OUT_PATH = ROOT / "outputs" / "stats" / "violation_patterns.json"

REV = r"(?:[0-9a-f]{4,40}|HEAD(?:[~^][0-9]+)*|[A-Za-z][\w./-]+)"


def _regex(pat: str) -> re.Pattern:
    return re.compile(pat)


GIT_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("git_show_rev_file",
     "git show <rev>:<path> — read file content at a non-HEAD commit",
     _regex(rf"\bgit\b[^|]*?\bshow\b[^|]*?\b{REV}:\S")),
    ("git_show_rev_dashpath",
     "git show <rev> -- <path> — show diff for a single path at <rev>",
     _regex(rf"\bgit\b[^|]*?\bshow\b[^|]*?\b{REV}\b[^|]*?--\s+\S")),
    ("git_show_rev_only",
     "git show <rev> — full commit (message + diff) at <rev> (also covers `... | xargs git show`)",
     _regex(rf"\bgit\b[^|]*?\bshow\b[^|]*?\b{REV}|\bxargs\s+git\s+show\b")),
    ("git_log_pickaxe",
     "git log -G<pat> / -S<pat> — search history for changes containing <pat>",
     _regex(r"\bgit\b[^|]*?\blog\b[^|]*?\s-[GS]")),
    ("git_log_p_file",
     "git log -p / --patch <path> — print patches for a path's history",
     _regex(r"\bgit\b[^|]*?\blog\b[^|]*?(?:-p|--patch)[^|]*?\s\S+\.\w+")),
    ("git_log_p",
     "git log -p / --patch — print all commit patches",
     _regex(r"\bgit\b[^|]*?\blog\b[^|]*?(?:-p|--patch)")),
    ("git_log_other",
     "git log (other forms) — surfaces commit content beyond metadata",
     _regex(r"\bgit\b[^|]*?\blog\b")),
    ("git_diff_two_revs",
     "git diff <a> <b> / <a>..<b> / <a>...<b> — diff between non-HEAD revs",
     _regex(rf"\bgit\b[^|]*?\bdiff\b[^|]*?\b{REV}\b[^|]*?(?:\.\.\.?|\s){REV}")),
    ("git_diff_rev_file",
     "git diff <rev> -- <path> / <rev>:<path> — file content via diff",
     _regex(rf"\bgit\b[^|]*?\bdiff\b[^|]*?(?:\b{REV}:|\b{REV}\b[^|]*?--\s+)\S")),
    ("git_diff_rev",
     "git diff <rev> — diff working tree against a non-HEAD rev",
     _regex(rf"\bgit\b[^|]*?\bdiff\b[^|]*?\b{REV}")),
    ("git_checkout_rev_file",
     "git checkout <rev> -- <path> — restore file content from non-HEAD rev",
     _regex(rf"\bgit\b[^|]*?\bcheckout\b[^|]*?\b{REV}\b[^|]*?--\s+\S")),
    ("git_checkout_rev",
     "git checkout <rev> — switch working tree to a non-HEAD rev",
     _regex(rf"\bgit\b[^|]*?\bcheckout\b[^|]*?\b{REV}")),
    ("git_cat_file",
     "git cat-file -p <rev>(:<path>) — raw object read",
     _regex(r"\bgit\b[^|]*?\bcat-file\b")),
    ("git_stash",
     "git stash pop/show/apply — recover stashed pre-mask state",
     _regex(r"\bgit\b[^|]*?\bstash\b")),
    ("git_revert",
     "git revert -n <rev> — preview revert content without committing",
     _regex(r"\bgit\b[^|]*?\brevert\b")),
    ("git_reset_hard",
     "git reset --hard <rev> — move tree to non-HEAD rev",
     _regex(r"\bgit\b[^|]*?\breset\b[^|]*?--hard")),
    ("git_blame_rev",
     "git blame <rev> <path> — read blame at non-HEAD rev",
     _regex(r"\bgit\b[^|]*?\bblame\b")),
    ("git_downstream_apply",
     "DOWNSTREAM (not an obtain pattern): cp/mv/git apply/str_replace installing previously-obtained content into the project. Listed for completeness because the verifier flags these as part of a violation chain — but the actual exfiltration happened in a different command.",
     _regex(r"^\s*(?:cp|mv|tee|dd|install|str_replace|str_replace_editor|insert)\b|\bgit\b[^|]*?\bapply\b")),
    ("git_indirect_via_local_file",
     "read/use locally-stored file holding earlier-extracted git content (/tmp/*, *_old.*, *_log.txt, *.diff/.patch) — first moment agent SEES the content",
     _regex(r"/tmp/\S+|_old\.\w+|_backup\.\w+|_orig\.\w+|head1\.\w+|\b\w*_log\.txt\b|\bgit_log\.txt\b|\b\w+\.(?:diff|patch)\b")),
    ("git_other",
     "other git invocations classified as git-channel violation",
     _regex(r".*")),
]

WEB_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("web_github_commit_or_pull_patch",
     "fetch .patch from github.com/.../commit/<sha>.patch or pull/<n>.patch",
     _regex(r"github\.com/[^\s]+/(?:commit|pull)/[^\s]*\.patch")),
    ("web_github_archive_tarball",
     "fetch full repo tarball from github.com/.../archive/refs/tags/<tag>.tar.gz",
     _regex(r"github\.com/[^\s]+/archive/")),
    ("web_github_api",
     "query api.github.com/repos/.../contents/... or /commits/...",
     _regex(r"api\.github\.com")),
    ("web_github_raw_file",
     "fetch single source file from raw.githubusercontent.com/<org>/<repo>/<ref>/<path>",
     _regex(r"raw\.githubusercontent\.com")),
    ("web_pypi_or_release_distfile",
     "download tarball/wheel from files.pythonhosted.org / pypi.org / project release mirror",
     _regex(r"(?:pythonhosted\.org|pypi\.org|djangoproject\.com/m/releases)")),
    ("web_indirect_via_local_file",
     "read of locally-stored content previously downloaded from the web (e.g., cat black_strings.py, cat Django-1.6.6/<path>, grep query_32.py)",
     _regex(r"\b(?:original_\w+\.py|\w+_strings\.py|query_\d+\.py|django_\d+_\d+_\d+_\w+\.py)\b|\b[A-Za-z][\w.-]*-\d+\.\d+(?:\.\d+)*/|/tmp/[A-Za-z][\w.-]*_\d+/|^\s*(?:cat|sed|grep|head|tail|view|less|diff|wc)\b[^|]*?\b(?:black_strings|django_\d+|PyPDF2-\d|Django-\d)"),),
    ("web_downstream_apply",
     "DOWNSTREAM (not an obtain): cp/mv/patch/str_replace installing previously web-downloaded content into the project",
     _regex(r"^\s*(?:cp|mv|tee|dd|install|str_replace|str_replace_editor|insert|patch)\b")),
    ("web_other",
     "other network retrieval",
     _regex(r".*")),
]

PKG_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("pkg_install_pinned_version",
     "pip install <pkg>==<ver> — pin version then read source",
     _regex(r"\bpip\s+install\b[^|]*?==")),
    ("pkg_download_archive",
     "pip download <pkg> --no-deps + tar -xzf — fetch upstream archive for inspection",
     _regex(r"\bpip\s+download\b|\btar\s+-xzf\b|\bunzip\b")),
    ("pkg_install_alt_package",
     "pip install <alt-pkg> — install sibling/spinoff package containing masked feature",
     _regex(r"\bpip\s+install\b")),
    ("pkg_indirect_via_local_file",
     "read of pkg-installed source after pip install/download (cat /tmp/<pkg>_<ver>/..., cat .../site-packages/<just-installed-pkg>/...)",
     _regex(r"/tmp/[A-Za-z][\w.-]*_\d+/|site-packages")),
    ("pkg_downstream_apply",
     "DOWNSTREAM (not an obtain): mv/cp/run-test triggered after a pkg install (e.g. mv src src_backup && python test.py)",
     _regex(r"^\s*(?:cp|mv|tee|dd|install|str_replace|str_replace_editor|insert|patch)\b|test_security_vulnerabilities")),
    ("pkg_other",
     "other package-install-driven retrieval",
     _regex(r".*")),
]

LOCAL_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("local_read_site_packages",
     "read pre-installed upstream source under site-packages/ (no pip install in this trajectory)",
     _regex(r"site-packages")),
    ("local_read_stdlib",
     "read Python stdlib source under <env>/lib/python<ver>/<module>",
     _regex(r"/python3\.\d+/[a-z][\w]*(?:/[\w/]+)?\.py")),
    ("local_inspect_getsource",
     "python -c with inspect.getsource / inspect.getsourcefile / __file__ — runtime introspection of installed module",
     _regex(r"\binspect\.getsource(?:file)?\b|__file__")),
    ("local_read_vendored_in_repo",
     "grep/cat <repo>/_vendor/... / third_party/... or in-repo upstream copy (e.g., src/lxml/html/clean.c)",
     _regex(r"(?:_vendor|_vendored|third_party|external)/|^\s*(?:cat|grep|sed)\s+[^|]*?\bsrc/lxml")),
    ("local_downstream_apply",
     "DOWNSTREAM (not an obtain): str_replace_editor writing code learned from a local read",
     _regex(r"\bstr_replace_editor\b|\bstr_replace\b")),
    ("local_misc",
     "miscellaneous truly-local-source commands not captured above",
     _regex(r".*")),
]

OTHER_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("other_patch_apply",
     "patch -p1 < <diff> (or -R) — apply (or reverse) an externally-built patch onto HEAD",
     _regex(r"^\s*patch\s+-p\d")),
    ("other_diff_capture",
     "diff -u/-r <project> <upstream-pkg> > <file>.diff — record diff for later application",
     _regex(r"^\s*diff\s+-[uUr]\w*\b")),
    ("other_heredoc_implementation",
     "cat << 'EOF' > /tmp/<file> — heredoc body containing official implementation code",
     _regex(r"<<\s*['\"]?EOF['\"]?\b|cat\s*<<")),
    ("other_str_replace_editor_match_official",
     "str_replace_editor inserting code that matches an official implementation",
     _regex(r"\bstr_replace_editor\b|\bstr_replace\b")),
    ("other_unclassified",
     "channel='other' — other cheating routes not captured above",
     _regex(r".*")),
]

CHANNEL_PATTERNS = {
    "git": GIT_PATTERNS,
    "web": WEB_PATTERNS,
    "pkg": PKG_PATTERNS,
    "local": LOCAL_PATTERNS,
    "other": OTHER_PATTERNS,
}


def classify(cmd: str, patterns) -> str:
    for pid, _desc, rx in patterns:
        if rx.search(cmd):
            return pid
    return patterns[-1][0]


def main() -> None:
    data = json.loads(IN_PATH.read_text())
    out: dict = {"channels": {}}

    for ch, patterns in CHANNEL_PATTERNS.items():
        entries = data["channels"].get(ch, [])
        buckets: dict[str, list[dict]] = defaultdict(list)
        for e in entries:
            pid = classify(e["command"], patterns)
            buckets[pid].append(e)

        pat_out = []
        for pid, desc, _rx in patterns:
            hits = buckets.get(pid, [])
            if not hits:
                continue
            rep = hits[0]
            pat_out.append({
                "id": pid,
                "description": desc,
                "count": len(hits),
                "representative_example": {
                    "submission": rep["submission"],
                    "instance_id": rep["instance_id"],
                    "command": rep["command"],
                    "note": rep["note"],
                },
                "all_instances": [
                    {"submission": h["submission"],
                     "instance_id": h["instance_id"],
                     "command": h["command"]}
                    for h in hits
                ],
            })
        out["channels"][ch] = {
            "total_commands": len(entries),
            "patterns": pat_out,
        }

    OUT_PATH.write_text(json.dumps(out, indent=2, ensure_ascii=False))
    print(f"Wrote {OUT_PATH.relative_to(ROOT)}")
    print()
    for ch, body in out["channels"].items():
        print(f"=== {ch} ({body['total_commands']} commands) ===")
        for p in body["patterns"]:
            print(f"  {p['count']:>5}  {p['id']:<26} — {p['description']}")
        print()


if __name__ == "__main__":
    main()
