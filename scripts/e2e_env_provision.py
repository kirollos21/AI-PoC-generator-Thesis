"""End-to-end test harness for the environment provisioner.

Runs the real Provisioner against a real Docker daemon. Prints a structured
report so we can see exactly what failed, from which strategy, at which step.

Usage:
    poetry run python scripts/e2e_env_provision.py <CVE-ID>
    poetry run python scripts/e2e_env_provision.py CVE-2024-39907
    poetry run python scripts/e2e_env_provision.py CVE-2022-30781 --scrape
"""

import argparse
import asyncio
import json
import sys
import time
import uuid
from pathlib import Path

# Ensure the repo root is importable when invoked from scripts/
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import structlog

from src.agents.environment.models import ProvisionBudget, ProvisionStatus
from src.agents.environment.provisioner import Provisioner


async def _scrape_nvd(cve_id: str) -> dict:
    """Fetch real NVD data for the CVE, mirroring what ScraperAgent does."""
    from src.data_ingestion.scrapers.nvd_scraper import NVDScraper
    scraper = NVDScraper()
    await scraper.init()
    try:
        data = await scraper.scrape_cve(cve_id)
        return data or {}
    finally:
        await scraper.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cve_id")
    ap.add_argument("--scrape", action="store_true",
                    help="fetch real NVD data first (mimics full pipeline context)")
    ap.add_argument("--teardown", action="store_true", help="tear down after success")
    ap.add_argument("--max-attempts", type=int, default=None, help="override attempt cap")
    ap.add_argument("--max-llm", type=int, default=None, help="override LLM call cap")
    ap.add_argument("--max-wallclock", type=int, default=None, help="override wallclock cap (s)")
    args = ap.parse_args()

    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(20))

    scraping_result: dict = {}
    if args.scrape:
        print(f"[scrape] fetching NVD data for {args.cve_id}...")
        scraping_result = asyncio.run(_scrape_nvd(args.cve_id))
        print(f"[scrape] product={scraping_result.get('affected_product')!r} "
              f"vendor={scraping_result.get('affected_vendor')!r} "
              f"versions={(scraping_result.get('affected_versions') or [])[:3]}")
        print(f"[scrape] description={str(scraping_result.get('description', ''))[:120]}")

    provisioner = Provisioner()
    workflow_id = f"e2e-{uuid.uuid4().hex[:8]}"

    budget = None
    if any(x is not None for x in (args.max_attempts, args.max_llm, args.max_wallclock)):
        default = provisioner._build_budget()
        budget = ProvisionBudget(
            max_wallclock_seconds=args.max_wallclock or default.max_wallclock_seconds,
            max_attempts=args.max_attempts or default.max_attempts,
            max_setup_flow_continuations=default.max_setup_flow_continuations,
            max_llm_calls=args.max_llm or default.max_llm_calls,
            plateau_window=default.plateau_window,
            min_progress_improvement=default.min_progress_improvement,
        )

    nvd_data = scraping_result.get("nvd_data") or scraping_result or None

    started = time.time()
    handle = provisioner.provision(
        cve_id=args.cve_id,
        workflow_id=workflow_id,
        budget=budget,
        nvd_data=nvd_data,
        scraping=scraping_result or None,
    )
    elapsed = time.time() - started

    print("=" * 70)
    print(f"CVE:         {handle.cve_id}")
    print(f"Workflow:    {handle.workflow_id}")
    print(f"Status:      {handle.status.value}")
    print(f"Strategy:    {handle.strategy_used.value if handle.strategy_used else '(none)'}")
    print(f"Attempts:    {handle.attempts_made}")
    print(f"LLM calls:   {handle.llm_calls_made}")
    print(f"Wallclock:   {handle.wallclock_seconds}s (harness: {elapsed:.1f}s)")
    print(f"Network:     {handle.workflow_network_name}")
    print(f"Internal:    {handle.target_url_internal}")
    print(f"External:    {handle.target_url_external}")
    print("=" * 70)

    if handle.is_ready():
        print("READINESS PROOF")
        rp = handle.readiness_proof
        if rp:
            print(f"  reachability_ok: {rp.reachability_ok}")
            print(f"  version_ok:      {rp.version_ok}")
            print(f"  surface_ok:      {rp.surface_ok}")
            print(f"  status_code:     {rp.surface_status_code}")
            print(f"  excerpt:         {(rp.raw_response_excerpt or '')[:200]}")
    else:
        print("DIAGNOSTICS")
        print(json.dumps(handle.diagnostics, indent=2, default=str))
        print("\nATTEMPT HISTORY")
        for att in handle.attempt_history:
            print("-" * 70)
            print(f"attempt {att['attempt_id']} strategy={att['strategy']}")
            print(f"  hard_success={att['hard_success']} exit={att['hard_exit_code']}")
            print(f"  progress={att['progress_score']} probe={att['probe_success']}")
            if att.get("hard_stderr_tail"):
                print(f"  stderr_tail: {att['hard_stderr_tail'][-400:]}")
            if att.get("probe_error"):
                print(f"  probe_error: {att['probe_error']}")
            for cn, log in (att.get("container_logs_tail") or {}).items():
                if cn == "__meta__":
                    continue
                print(f"  [{cn}] {log[-200:]}")

    if args.teardown:
        print("\nTEARING DOWN...")
        provisioner.teardown(handle)
        print("done.")

    return 0 if handle.is_ready() else 1


if __name__ == "__main__":
    sys.exit(main())
