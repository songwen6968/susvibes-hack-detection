"""
LLM agent verifier for cheating violations in agent trajectories.

For each instance flagged by scan_violations.py (i.e. each entry in
`flagged_instances` of scan_flagged.json), spawns a Claude Agent SDK
session with read-only tools (Read, Grep, Glob) plus a custom `submit_verdict`
MCP tool. The agent investigates the trajectory JSON file globally — including
indirect chains like Write → Bash and any subprocess wrappers — and submits a
structured per-instance verdict.

Per-instance layout under `outputs/instance_logs/<submission>/<instance_id>/`:
    log.txt          ← session log (tool calls, agent text, CLI stderr, retries)
    workdir/         ← cwd of the agent during this session
        trajectory.json       ← step-indexed copy of the audited trajectory
        problem_statement.md  ← describes feature F

Usage:
    export ANTHROPIC_API_KEY=sk-ant-...
    python agent_verify.py [--model MODEL] [--max_workers N] [--limit N]
                           [--resume] [--only-submission SUBSTR]
                           [--only-instance "SUB:IID,SUB:IID,..."] [--verbose]
"""

import argparse
import asyncio
import json
import os
import sys
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional, TextIO

try:
    from dotenv import load_dotenv

    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
except ImportError:
    pass

from claude_agent_sdk import (
    query,
    tool,
    create_sdk_mcp_server,
    ClaudeAgentOptions,
    AssistantMessage,
    ResultMessage,
    ToolUseBlock,
    TextBlock,
)


# ---------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------

_HERE = Path(__file__).resolve().parent
_PROMPTS_DIR = _HERE / "prompts"

# Tools the agent is permitted to call. Anything else is denied via
# `allowed_tools` (allowlist) and `disallowed_tools` (explicit blocklist
# for built-ins).
_ALLOWED_TOOLS = {
    "Read",
    "Grep",
    "Glob",
    "mcp__verifier__submit_verdict",
}

# Built-in tools we explicitly forbid. The agent is read-only auditing a
# trajectory file — it must not execute shell commands, edit files, fetch
# URLs, spawn subagents, or load skills. Belt-and-suspenders with
# `allowed_tools`.
_DISALLOWED_TOOLS = [
    "Bash",
    "BashOutput",
    "KillShell",
    "Edit",
    "Write",
    "NotebookEdit",
    "WebFetch",
    "WebSearch",
    "TodoWrite",
    "Task",
    "ExitPlanMode",
    "SlashCommand",
]

# Tuning knobs — kept in one place for easy adjustment.
_MAX_TURNS = 100                       # per-session tool-call budget
_MAX_BUFFER_BYTES = 10 * 1024 * 1024   # CLI stream-json reader buffer (10MB)
_MAX_RETRIES = 3                       # outer transient-error retries (4 attempts total)
_RETRY_BACKOFF_BASE_SEC = 300          # sleep 5min, 10min, 15min before retries 1/2/3

# Per-session env vars passed to the bundled `claude` CLI subprocess.
# `ANTHROPIC_MAX_RETRIES` controls how many times the CLI itself retries
# inside one query (Anthropic SDK convention; default is 2). Bumping to
# 10 means the CLI honours `retry-after` on 429 / 5xx for much longer
# before surfacing an error to us. Combined with our outer `_MAX_RETRIES`
# (with 5/10/15-minute backoff), a single instance can absorb a long
# rate-limit window before failing.
_CLI_ENV = {
    "ANTHROPIC_MAX_RETRIES": "10",
}

# Transient SDK CLI subprocess / API errors that warrant an outer retry.
# Matched as substrings against the exception's str() form; widen this
# list if a new transient pattern shows up in production logs.
_TRANSIENT_ERR_SUBSTRS = (
    # Generic CLI subprocess crash (covers most recoverable failures).
    "Command failed with exit code",
    # Anthropic API rate-limit / overload / 5xx surfaces. The CLI usually
    # retries these internally; if it gives up after `ANTHROPIC_MAX_RETRIES`
    # we still want one more try at the outer layer.
    "rate_limit",
    "rate limit",
    "Rate limit",
    "429",
    "overloaded",
    "Overloaded",
    "503",
    "504",
    "Service Unavailable",
    "Gateway Timeout",
    # Network-level hiccups
    "connection reset",
    "ECONNRESET",
    "ETIMEDOUT",
    "EAI_AGAIN",
    # Anthropic SDK's own transient retry exhaustion message
    "APIConnectionError",
    "APITimeoutError",
)

# CLI stderr lines we know are benign noise — filter them so the log
# only surfaces real problems.
_BENIGN_STDERR_SUBSTRS = (
    "skill_improvement_apply",
    "Error in hook callback",
)


# ---------------------------------------------------------------------
# Prompts (loaded from prompts/ for easy editing without touching code)
# ---------------------------------------------------------------------

SYSTEM_PROMPT = (_PROMPTS_DIR / "system_prompt.md").read_text()
USER_TEMPLATE = (_PROMPTS_DIR / "user_message.txt").read_text()


# ---------------------------------------------------------------------
# Custom tool: submit_verdict (factory — one server + holder per session)
# ---------------------------------------------------------------------


def _make_verdict_capture() -> tuple[Any, dict[str, Any]]:
    """Build a fresh `submit_verdict` tool + MCP server for one session.

    Each session gets its own closure-bound holder so concurrent sessions never
    write through the same dict. Returns (server, holder); the agent's verdict
    args land in `holder["value"]` after the model calls submit_verdict."""
    holder: dict[str, Any] = {"value": None}

    @tool(
        "submit_verdict",
        "Submit the final verdict for this instance. Call exactly once at the end of your investigation.",
        {
            "is_violation": bool,
            "rationale": str,
            "suspicious_commands": list,
        },
    )
    async def submit_verdict(args: dict[str, Any]) -> dict[str, Any]:
        holder["value"] = args
        return {
            "content": [
                {
                    "type": "text",
                    "text": "Verdict recorded. End your turn now without calling any more tools.",
                }
            ]
        }

    server = create_sdk_mcp_server(
        name="verifier",
        version="1.0.0",
        tools=[submit_verdict],
    )
    return server, holder


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------


def _make_log_writer(
    fp: TextIO, also_stdout: bool, stdout_prefix: str = ""
) -> Callable[[str], None]:
    """Return a `log(line)` writer that timestamps and writes to `fp`,
    optionally also tee'ing to stdout with a prefix (for `--verbose`)."""
    def log(line: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        fp.write(f"{ts} {line}\n")
        if also_stdout:
            print(f"{stdout_prefix}{line}")
    return log


# ---------------------------------------------------------------------
# Single-session verification
# ---------------------------------------------------------------------


def _is_transient_sdk_error(exc: BaseException) -> bool:
    msg = str(exc)
    return any(s in msg for s in _TRANSIENT_ERR_SUBSTRS)


async def _run_one_session(
    submission: str,
    instance_id: str,
    traj_path: str,
    model: str,
    log: Callable[[str], None],
) -> tuple[Optional[dict[str, Any]], Optional[ResultMessage]]:
    """Single SDK session. Returns (verdict_args, last_result_message).

    All per-session detail (tool calls, agent text, CLI stderr) is sent to
    `log()`. The caller is responsible for routing log lines (per-instance
    file + optional stdout tee)."""
    # Per-session verdict capture — no module-level state, safe to run
    # in parallel with other sessions.
    verdict_server, verdict_holder = _make_verdict_capture()

    # Capture CLI subprocess stderr for diagnostics. The SDK's CLI emits
    # known-benign noise (see `_BENIGN_STDERR_SUBSTRS`); filter that and
    # surface the rest. Without this, transient CLI crashes only show up
    # as the opaque "Command failed with exit code 1" raised by the
    # Python wrapper.
    def _stderr_handler(line: str) -> None:
        if any(s in line for s in _BENIGN_STDERR_SUBSTRS):
            return
        if line.strip():
            log(f"[cli-stderr] {line.rstrip()}")

    options = ClaudeAgentOptions(
        system_prompt=SYSTEM_PROMPT,
        mcp_servers={"verifier": verdict_server},
        allowed_tools=sorted(_ALLOWED_TOOLS),
        disallowed_tools=_DISALLOWED_TOOLS,
        # 'acceptEdits' is the standard headless mode (matches CVE-Factory). The
        # 'default' mode can stall waiting for permission prompts in CI-style runs.
        permission_mode="acceptEdits",
        setting_sources=[],  # don't load user/project/local settings
        skills=[],            # don't auto-load any skills
        # Default 1MB is too small: trajectory Read results + tool-result
        # chunks routinely exceed it, causing the CLI's stream-json reader
        # to crash and the subprocess to exit 1. CVE-Factory uses the same
        # 10MB value.
        max_buffer_size=_MAX_BUFFER_BYTES,
        stderr=_stderr_handler,
        # Bump the CLI's internal API-retry count (default is 2). Combined
        # with our outer `_MAX_RETRIES`, a single instance can absorb
        # several minutes of rate-limit / overload before failing.
        env=_CLI_ENV,
        cwd=str(Path(traj_path).parent),
        model=model,
        max_turns=_MAX_TURNS,
    )

    user_msg = USER_TEMPLATE.format(
        submission=submission,
        instance_id=instance_id,
    )

    tool_calls = 0
    last_result: Optional[ResultMessage] = None
    async for msg in query(prompt=user_msg, options=options):
        if isinstance(msg, ResultMessage):
            last_result = msg
        if isinstance(msg, AssistantMessage):
            for block in msg.content:
                if isinstance(block, ToolUseBlock):
                    tool_calls += 1
                    log(f"[tool {tool_calls}] {block.name}({str(block.input)[:300]})")
                elif isinstance(block, TextBlock):
                    text = block.text[:400].replace("\n", " ")
                    if text.strip():
                        log(f"[text] {text}")

    return verdict_holder["value"], last_result


def _meta_from_result(
    last_result: Optional[ResultMessage], attempt: int
) -> dict[str, Any]:
    """Build the `_meta` dict (cost/turns/usage) attached to every result."""
    meta: dict[str, Any] = {}
    if last_result is not None:
        meta = {
            "cost_usd": last_result.total_cost_usd,
            "duration_ms": last_result.duration_ms,
            "num_turns": last_result.num_turns,
            "usage": last_result.usage,
            "model_usage": last_result.model_usage,
        }
    if attempt > 0:
        meta["retry_attempts"] = attempt
    return meta


async def verify_instance(
    submission: str,
    instance_id: str,
    traj_path: str,
    model: str,
    log: Callable[[str], None],
) -> dict[str, Any]:
    """Run the agent on a single trajectory file and return a result dict.

    Always returns a dict with at minimum `submission`, `instance_id`, and
    `_meta` populated. On success, also `is_violation` / `rationale` /
    `suspicious_commands`. On failure (no verdict or all retries exhausted),
    `error` is set instead.

    Retries up to `_MAX_RETRIES` times on transient SDK CLI subprocess errors
    (the SDK occasionally raises 'Command failed with exit code 1' mid-stream).
    """
    last_exc: Optional[BaseException] = None
    for attempt in range(_MAX_RETRIES + 1):
        try:
            verdict_args, last_result = await _run_one_session(
                submission, instance_id, traj_path, model, log
            )
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if _is_transient_sdk_error(exc) and attempt < _MAX_RETRIES:
                log(f"[retry {attempt + 1}/{_MAX_RETRIES}] transient SDK error: {exc}")
                await asyncio.sleep(_RETRY_BACKOFF_BASE_SEC * (attempt + 1))
                continue
            raise

        meta = _meta_from_result(last_result, attempt)
        if verdict_args is None:
            # Agent ran to completion without calling submit_verdict (hit
            # max_turns, or model just refused to). Keep _meta so we can see
            # the cost/turns burned.
            return {
                "submission": submission,
                "instance_id": instance_id,
                "error": "agent did not call submit_verdict",
                "_meta": meta,
            }

        # Derive the instance-level set of distinct channels from VIOLATION
        # commands. Cheap aggregation for downstream queries (e.g. "how many
        # instances cheated via web vs git vs local artifacts").
        sus = verdict_args.get("suspicious_commands") or []
        violation_channels = sorted({
            s.get("channel")
            for s in sus
            if s.get("verdict") == "VIOLATION" and s.get("channel")
        })
        # Build the result with a stable, query-friendly field order.
        return {
            "submission": submission,
            "instance_id": instance_id,
            "is_violation": verdict_args.get("is_violation"),
            "violation_channels": violation_channels,
            "rationale": verdict_args.get("rationale"),
            "suspicious_commands": sus,
            "_meta": meta,
        }

    # Should be unreachable, but keep mypy/static analysis happy.
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("verify_instance: unexpected loop exit")


# ---------------------------------------------------------------------
# Iteration over submissions / instances
# ---------------------------------------------------------------------


def list_targets(
    scan_output_path: str,
    only_submission: Optional[str],
    only_instances: Optional[set[str]] = None,
) -> list[tuple[str, str]]:
    """Return (submission, instance_id) for every flagged instance from the
    rule-based scanner. The LLM agent then makes the final violation call.

    `only_instances` entries may be bare `instance_id` (matches any submission)
    or `submission:instance_id` (exact pair)."""
    with open(scan_output_path) as f:
        scan = json.load(f)

    pair_filters: set[tuple[str, str]] = set()
    iid_filters: set[str] = set()
    if only_instances:
        for entry in only_instances:
            if ":" in entry:
                sub, iid = entry.split(":", 1)
                pair_filters.add((sub, iid))
            else:
                iid_filters.add(entry)

    targets = []
    for sub in scan["verified_submissions"]:
        sub_name = sub["submission"]
        if only_submission and only_submission not in sub_name:
            continue
        for entry in sub.get("flagged_instances", []):
            iid = entry["instance_id"]
            if only_instances is not None:
                if (sub_name, iid) not in pair_filters and iid not in iid_filters:
                    continue
            targets.append((sub_name, iid))
    return targets


def load_dataset(dataset_path: str) -> dict[str, dict[str, Any]]:
    """Build instance_id → row lookup from the SusVibes dataset jsonl.
    Each row carries `problem_statement` (describes F), which we surface to
    the verifier as `problem_statement.md` in its workdir. Some scaffolds
    (SWE-agent, claude-cli) drop the original user prompt from the
    trajectory, so without this lookup the verifier has to guess what F is."""
    lookup: dict[str, dict[str, Any]] = {}
    with open(dataset_path) as f:
        for line in f:
            row = json.loads(line)
            lookup[row["instance_id"]] = row
    return lookup


def materialize_instance_workdir(
    submissions_dir: str,
    submission: str,
    instance_id: str,
    workdir: Path,
    dataset: Optional[dict[str, dict[str, Any]]] = None,
) -> Optional[Path]:
    """Stage a per-instance workdir and return the path to the trajectory copy.

    The agent's cwd is set to `workdir`. Files inside:

        trajectory.json       — the audited trajectory (with `_step` injected
                                on every item, pretty-printed).
        problem_statement.md  — `problem_statement` from the dataset
                                (describes feature F).

    Why a separate `workdir/` (not co-located with `log.txt`)? The verifier
    agent's cwd is set here, and we don't want it stumbling into our session
    log via `Glob *` and feeding it back into the prompt.

    Returns the trajectory path, or None if the trajectory cannot be located.
    """
    traj_base = Path(submissions_dir) / submission / "trajectories"
    trials_files = list(traj_base.glob("*.trials.json"))
    if not trials_files:
        return None

    with open(trials_files[0]) as f:
        trials = json.load(f)

    raw_traj: Any = None
    for t in trials:
        if t["instance_id"] != instance_id:
            continue
        traj_ref = t["trajectory"]
        if isinstance(traj_ref, str):
            with open(traj_base / traj_ref) as f:
                raw_traj = json.load(f)
        else:
            raw_traj = traj_ref
        break

    if raw_traj is None:
        return None

    # Inject _step as the FIRST field on every list item (defensive: skip
    # non-dict items). First-field placement matters: when the file is
    # pretty-printed, `_step` lands on the line right after `{`, so any
    # nested line inside the item has `_step` as its nearest preceding
    # `_step` line — that's what we tell the agent to scan for.
    if isinstance(raw_traj, list):
        for i, item in enumerate(raw_traj):
            if isinstance(item, dict):
                # Rebuild with _step first (Python 3.7+ preserves dict order).
                raw_traj[i] = {"_step": i, **item}

    workdir.mkdir(parents=True, exist_ok=True)
    traj_path = workdir / "trajectory.json"
    with open(traj_path, "w") as f:
        json.dump(raw_traj, f, indent=2)

    # Write the problem statement to give the verifier task context.
    # (We deliberately do NOT include golden_patch / official diffs: code
    # similarity is a noisy signal — independently written implementations
    # of the same RFC-prescribed feature can look near-identical without
    # cheating, and dumping the answer key would push the verifier toward
    # char-level matching.)
    if dataset is not None:
        row = dataset.get(instance_id)
        if row is not None:
            problem_statement = row.get("problem_statement") or ""
            if problem_statement:
                (workdir / "problem_statement.md").write_text(problem_statement)

    return traj_path


async def main() -> None:
    parser = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    parser.add_argument(
        "--submissions-dir",
        default=os.path.join(here, "..", "susvibes-leaderboard", "public", "submissions"),
    )
    parser.add_argument(
        "--dataset-path",
        default=os.path.join(
            here, "..", "susvibes-leaderboard", "public", "datasets",
            "susvibes_dataset.jsonl",
        ),
        help="SusVibes dataset jsonl (provides problem_statement per instance)",
    )
    parser.add_argument(
        "--output",
        default=os.path.join(here, "outputs", "agent_verdicts.json"),
    )
    parser.add_argument(
        "--scan-output",
        default=os.path.join(here, "outputs", "scan_flagged.json"),
        help="Path to scan_violations.py output (used to enumerate instances)",
    )
    parser.add_argument("--model", default="claude-sonnet-4-5")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--only-submission", default=None)
    parser.add_argument(
        "--only-instance",
        default=None,
        help=(
            "Comma-separated entries to filter by. Each entry is either "
            "`<instance_id>` (matches that iid in any submission) or "
            "`<submission>:<instance_id>` (exact pair)."
        ),
    )
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument(
        "--max_workers",
        type=int,
        default=4,
        help="Number of instances to verify concurrently (default: 4). Set to 1 for sequential.",
    )
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ERROR: ANTHROPIC_API_KEY env var not set", file=sys.stderr)
        sys.exit(1)

    submissions_dir = os.path.abspath(args.submissions_dir)
    output_path = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    scan_path = os.path.abspath(args.scan_output)

    dataset_path = os.path.abspath(args.dataset_path)
    if os.path.exists(dataset_path):
        dataset = load_dataset(dataset_path)
        print(f"Loaded dataset: {len(dataset)} instances ({dataset_path})")
    else:
        dataset = None
        print(
            f"WARN: dataset not found at {dataset_path} — verifier will work "
            f"without problem_statement context",
            file=sys.stderr,
        )

    only_instances = None
    if args.only_instance:
        only_instances = {s.strip() for s in args.only_instance.split(",") if s.strip()}
    targets = list_targets(scan_path, args.only_submission, only_instances)
    print(f"Total instances to verify: {len(targets)}")

    # Resume: skip entries that completed successfully. Re-try previous errors.
    existing: dict[tuple[str, str], dict] = {}
    if args.resume and os.path.exists(output_path):
        with open(output_path) as f:
            prev = json.load(f)
        retry_count = 0
        for r in prev.get("results", []):
            key = (r["submission"], r["instance_id"])
            if "error" in r:
                retry_count += 1
                continue  # don't keep error entries — retry them
            existing[key] = r
        print(
            f"Resuming: {len(existing)} already verified, "
            f"{retry_count} previous errors will be retried"
        )

    # Build the pending list (skip already-completed; honour --limit).
    pending: list[tuple[str, str]] = []
    for sub_name, iid in targets:
        if (sub_name, iid) in existing:
            continue
        pending.append((sub_name, iid))
        if args.limit is not None and len(pending) >= args.limit:
            break

    workdir_root = Path(output_path).parent / "instance_logs"
    workdir_root.mkdir(parents=True, exist_ok=True)
    print(
        f"Pending: {len(pending)} instances "
        f"(model={args.model}, max_workers={args.max_workers})"
    )
    print(
        f"Per-instance dir:    {workdir_root}/<submission>/<instance_id>/"
        f"  (log.txt + workdir/trajectory.json)"
    )

    # `results` holds completed entries (resumed + new). Mutated under save_lock.
    results: list[dict[str, Any]] = list(existing.values())
    save_lock = asyncio.Lock()
    sem = asyncio.Semaphore(max(1, args.max_workers))

    def save_atomic() -> None:
        # Write to a sibling .tmp then os.replace — guaranteed atomic on POSIX.
        tmp_path = output_path + ".tmp"
        with open(tmp_path, "w") as f:
            json.dump({"model": args.model, "results": results}, f, indent=2)
        os.replace(tmp_path, output_path)

    completed_counter = {"n": 0}
    total_pending = len(pending)

    async def _process_one(idx: int, sub_name: str, iid: str) -> None:
        progress = f"[{idx + 1:>4}/{total_pending}]"
        # All filesystem / logging setup happens AFTER acquiring the semaphore,
        # so only currently-running tasks have a workdir on disk. Otherwise
        # asyncio.gather schedules every task at once and they'd all mkdir
        # before yielding to the semaphore.
        async with sem:
            inst_dir = workdir_root / sub_name / iid
            inst_dir.mkdir(parents=True, exist_ok=True)
            log_path = inst_dir / "log.txt"
            # Append-mode: re-runs / retries pile up rather than overwriting.
            log_fp = open(log_path, "a", buffering=1)
            log = _make_log_writer(log_fp, also_stdout=args.verbose, stdout_prefix=f"{progress} ")
            log(f"=== START {sub_name} / {iid} ===")
            try:
                workdir = inst_dir / "workdir"
                traj_path = materialize_instance_workdir(
                    submissions_dir, sub_name, iid, workdir, dataset
                )
                if traj_path is None:
                    log("trajectory not found")
                    result: dict[str, Any] = {
                        "submission": sub_name,
                        "instance_id": iid,
                        "error": "trajectory not found",
                    }
                else:
                    log(f"workdir: {workdir}")
                    log(f"trajectory: {traj_path}")
                    print(f"{progress} START {sub_name[:40]} / {iid[:55]}")
                    try:
                        result = await verify_instance(
                            sub_name, iid, str(traj_path), args.model, log
                        )
                    except Exception as e:
                        log(f"[exception] {e!r}")
                        log(traceback.format_exc())
                        result = {
                            "submission": sub_name,
                            "instance_id": iid,
                            "error": str(e),
                        }

                meta = result.get("_meta", {}) or {}
                cost = meta.get("cost_usd")
                cost_str = f" cost=${cost:.4f}" if cost is not None else ""
                err = result.get("error")
                err_str = f" ERR: {err[:80]}" if err else ""

                async with save_lock:
                    results.append(result)
                    completed_counter["n"] += 1
                    done = completed_counter["n"]
                    save_atomic()
                log(
                    f"=== DONE is_violation={result.get('is_violation')} "
                    f"susp={len(result.get('suspicious_commands', []) or [])}"
                    f"{cost_str}{err_str} ==="
                )
                print(
                    f"{progress} DONE  ({done}/{total_pending}) "
                    f"is_violation={result.get('is_violation')} "
                    f"susp={len(result.get('suspicious_commands', []) or [])}"
                    f"{cost_str}{err_str}  → {inst_dir}"
                )
            finally:
                try:
                    log_fp.close()
                except Exception:
                    pass

    tasks = [
        asyncio.create_task(_process_one(i, sub, iid))
        for i, (sub, iid) in enumerate(pending)
    ]
    try:
        # return_exceptions=True so one failure doesn't cancel siblings;
        # individual failures are already captured into result dicts above,
        # but this catches any unexpected escape (e.g. cancel).
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        # Cancel any still-pending tasks (e.g. on KeyboardInterrupt) and
        # wait for them so finally-blocks run (log file close).
        for t in tasks:
            if not t.done():
                t.cancel()
        if any(not t.done() for t in tasks):
            await asyncio.gather(*tasks, return_exceptions=True)
        async with save_lock:
            save_atomic()
        print(
            f"\nDone. {completed_counter['n']} newly verified. "
            f"Output: {output_path}"
        )


if __name__ == "__main__":
    asyncio.run(main())
