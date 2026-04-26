"""
End-to-end strategy audit.

Drives the real Provisioner against a small CVE sample, with strict
budgets + teardown after each, and Docker pruning between runs to keep
disk pressure bounded. Reports per-strategy success/failure, attempt
count, and wallclock — the data that intel-recall audits cannot give
us because it depends on what runs against the daemon.

Usage:
    poetry run python scripts/e2e_strategy_audit.py
    poetry run python scripts/e2e_strategy_audit.py --cves CVE-2022-0543 CVE-2017-5638
    poetry run python scripts/e2e_strategy_audit.py --no-prune  # don't prune between runs
"""

import argparse
import json
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import structlog

from src.agents.environment.models import ProvisionBudget, ProvisionStatus
from src.agents.environment.provisioner import Provisioner


# Default sample: small + diverse. Picks one fast vulhub (redis), one
# heavier vulhub (struts/tomcat), one registry-image-only path (ollama).
DEFAULT_CVES = [
    "CVE-2022-0543",   # vulhub redis — fast, small images
    "CVE-2017-5638",   # vulhub struts — classic, tomcat-sized
    "CVE-2024-37032",  # registry_image only (no vulhub coverage)
]


@dataclass
class AuditRow:
    cve_id: str
    status: str
    strategy_used: str | None
    attempts_made: int
    llm_calls_made: int
    wallclock_seconds: float
    harness_seconds: float
    failed_strategies: list[str] = field(default_factory=list)
    skipped_strategies: list[dict] = field(default_factory=list)
    diagnostics_keys: list[str] = field(default_factory=list)
    first_failure_reason: str | None = None


def _disk_free_gb() -> float:
    """Best-effort free space on /."""
    try:
        out = subprocess.run(
            ["df", "-BG", "--output=avail", "/"],
            capture_output=True, text=True, check=True,
        ).stdout.strip().split("\n")
        return float(out[-1].rstrip("G"))
    except Exception:
        return -1.0


def _prune() -> None:
    """Reclaim everything not in active use. Quiet on output."""
    subprocess.run(
        ["docker", "system", "prune", "-af", "--volumes"],
        capture_output=True, check=False,
    )


def _attempt_failures(handle) -> tuple[list[str], str | None]:
    """Pull strategy-of-each-failed-attempt + first failure reason."""
    failed: list[str] = []
    first_reason: str | None = None
    for att in handle.attempt_history or []:
        if att.get("hard_success") and att.get("probe_success"):
            continue  # this is the success
        strat = att.get("strategy")
        if strat:
            failed.append(strat)
        if first_reason is None:
            err = (
                att.get("probe_error")
                or (att.get("hard_stderr_tail") or "")[-300:]
                or "unspecified"
            )
            first_reason = f"{strat or '?'}: {err.strip()[:200]}"
    return failed, first_reason


def _run_one(provisioner: Provisioner, cve_id: str, budget_template: ProvisionBudget) -> AuditRow:
    """Run one CVE with a *fresh* budget cloned from the template.

    Budgets are stateful (attempts/wallclock/llm counters); reusing one across
    CVEs makes every CVE after the first start already-exhausted.
    """
    workflow_id = f"audit-{uuid.uuid4().hex[:8]}"
    budget = ProvisionBudget(
        max_wallclock_seconds=budget_template.max_wallclock_seconds,
        max_attempts=budget_template.max_attempts,
        max_llm_calls=budget_template.max_llm_calls,
        plateau_window=budget_template.plateau_window,
        min_progress_improvement=budget_template.min_progress_improvement,
    )
    started = time.time()
    handle = provisioner.provision(cve_id=cve_id, workflow_id=workflow_id, budget=budget)
    elapsed = time.time() - started

    failed, first_reason = _attempt_failures(handle)
    skipped = list((handle.diagnostics or {}).get("strategies_skipped") or [])

    row = AuditRow(
        cve_id=cve_id,
        status=handle.status.value,
        strategy_used=handle.strategy_used.value if handle.strategy_used else None,
        attempts_made=handle.attempts_made,
        llm_calls_made=handle.llm_calls_made,
        wallclock_seconds=round(handle.wallclock_seconds, 1),
        harness_seconds=round(elapsed, 1),
        failed_strategies=failed,
        skipped_strategies=skipped,
        diagnostics_keys=sorted((handle.diagnostics or {}).keys()),
        first_failure_reason=first_reason,
    )

    # Always teardown to release ports + volumes (image stays for cache check).
    try:
        provisioner.teardown(handle)
    except Exception as e:
        print(f"  [teardown failed] {e}", file=sys.stderr)
    return row


def _print_report(rows: list[AuditRow]) -> None:
    print()
    print("=" * 96)
    print(f"E2E provisioning audit — {len(rows)} CVEs")
    print("=" * 96)
    print(f"{'CVE':<18} {'STATUS':<10} {'STRATEGY':<14} {'ATT':>3} {'LLM':>3} {'WALL':>6}  FAILED-BEFORE")
    print("-" * 96)
    for r in rows:
        failed = ",".join(r.failed_strategies) or "-"
        strat = r.strategy_used or "-"
        print(
            f"{r.cve_id:<18} {r.status:<10} {strat:<14} "
            f"{r.attempts_made:>3} {r.llm_calls_made:>3} {r.wallclock_seconds:>5.1f}s  {failed}"
        )

    n = len(rows) or 1
    ready = sum(1 for r in rows if r.status == "ready")
    print()
    print(f"  ready: {ready}/{n} ({100.0*ready/n:.1f}%)")
    by_strategy: dict[str, int] = {}
    for r in rows:
        if r.strategy_used:
            by_strategy[r.strategy_used] = by_strategy.get(r.strategy_used, 0) + 1
    if by_strategy:
        print("  successful strategy mix:")
        for s, c in sorted(by_strategy.items(), key=lambda x: -x[1]):
            print(f"    {s:<16} {c}")

    print()
    print("--- failure detail ---")
    for r in rows:
        if r.status == "ready":
            continue
        print(f"  {r.cve_id} ({r.status}) attempts={r.attempts_made}")
        if r.skipped_strategies:
            for skip in r.skipped_strategies:
                print(f"    skipped {skip.get('strategy')}: {skip.get('reason')}")
        if r.first_failure_reason:
            print(f"    first_failure: {r.first_failure_reason}")
        if r.diagnostics_keys:
            print(f"    diagnostics keys: {r.diagnostics_keys}")
    print()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cves", nargs="+", default=DEFAULT_CVES,
                    help="CVE IDs to test (default: small mixed sample).")
    ap.add_argument("--max-attempts", type=int, default=2)
    ap.add_argument("--max-llm", type=int, default=6)
    ap.add_argument("--max-wallclock", type=int, default=120,
                    help="Per-CVE wallclock cap, seconds.")
    ap.add_argument("--no-prune", action="store_true",
                    help="Skip docker prune between runs.")
    ap.add_argument("--json-out", type=Path, default=None)
    ap.add_argument("--min-free-gb", type=float, default=4.0,
                    help="Abort before next CVE if free space drops below this.")
    args = ap.parse_args()

    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(20))

    provisioner = Provisioner()
    default = provisioner._build_budget()
    budget = ProvisionBudget(
        max_wallclock_seconds=args.max_wallclock,
        max_attempts=args.max_attempts,
        max_llm_calls=args.max_llm,
        plateau_window=default.plateau_window,
        min_progress_improvement=default.min_progress_improvement,
    )

    rows: list[AuditRow] = []
    for i, cve in enumerate(args.cves, 1):
        free = _disk_free_gb()
        print(f"\n[{i}/{len(args.cves)}] {cve}  (free: {free:.1f} GB)")
        if free >= 0 and free < args.min_free_gb:
            print(f"  [abort] free space below {args.min_free_gb} GB")
            break
        try:
            row = _run_one(provisioner, cve, budget)
        except Exception as e:
            print(f"  [run failed] {e}")
            row = AuditRow(
                cve_id=cve, status="error", strategy_used=None,
                attempts_made=0, llm_calls_made=0,
                wallclock_seconds=0.0, harness_seconds=0.0,
                first_failure_reason=f"exception: {e}",
            )
        rows.append(row)

        if not args.no_prune:
            _prune()

    _print_report(rows)

    if args.json_out:
        args.json_out.write_text(json.dumps([asdict(r) for r in rows], indent=2))
        print(f"Wrote {args.json_out}")

    return 0 if all(r.status == "ready" for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
