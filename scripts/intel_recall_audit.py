"""
Intel recall audit for the environment provisioning subsystem.

Runs `IntelGatherer.gather()` against a curated set of varied CVEs and
tallies which intel fields get populated + which strategies could viably
fire on each result.

The headline question this answers:

    "% of CVEs where >=1 high-confidence strategy (vulhub / poc_import /
     registry_image / source_build) can fire given the intel we produce."

If the number is high, strategy breadth is where to invest. If it's low,
intel recall is the bottleneck and extending strategies is premature.

Usage:
    poetry run python scripts/intel_recall_audit.py              # seed-only (free)
    poetry run python scripts/intel_recall_audit.py --with-llm   # full LLM path
    poetry run python scripts/intel_recall_audit.py --json-out results.json
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import structlog

from src.agents.environment.intel import IntelGatherer
from src.agents.environment.strategies.source_build import (
    VENDOR_REPO_HINTS,
    _looks_like_upstream,
)
from src.agents.environment.vulhub_index import VulhubIndex
from src.config.settings import settings as app_settings
from src.data_ingestion.scrapers.nvd_scraper import NVDScraper


# Curated sample: 20 CVEs spanning vendor/ecosystem/recency so we see
# where intel recall breaks down, not just where it shines.
CVES: list[tuple[str, str]] = [
    # --- major OSS likely in vulhub ---
    ("CVE-2017-5638",  "Apache Struts 2 OGNL RCE"),
    ("CVE-2017-12615", "Tomcat PUT JSP upload"),
    ("CVE-2021-44228", "Log4Shell"),
    ("CVE-2019-17558", "Solr VelocityResponseWriter RCE"),
    ("CVE-2022-22965", "Spring4Shell"),
    ("CVE-2021-41773", "Apache HTTPD path traversal"),
    ("CVE-2018-11776", "Struts 2 namespace RCE"),
    ("CVE-2020-1938",  "Tomcat Ghostcat"),
    ("CVE-2022-26134", "Confluence OGNL RCE"),
    ("CVE-2023-22527", "Confluence SSTI"),
    ("CVE-2022-22963", "Spring Cloud Function SpEL"),
    # --- non-web / infra ---
    ("CVE-2022-0543",  "Redis Lua sandbox escape (Debian)"),
    ("CVE-2017-11610", "Supervisor XML-RPC RCE"),
    # --- recent ---
    ("CVE-2024-39907", "1Panel"),
    ("CVE-2023-50164", "Struts 2 path traversal"),
    ("CVE-2019-6340",  "Drupal RESTful Web Services RCE"),
    # --- harder cases: library-level / non-OSS / infra supply-chain ---
    ("CVE-2023-34362", "MOVEit Transfer SQLi (commercial)"),
    ("CVE-2024-3094",  "xz-utils backdoor (infra lib)"),
    ("CVE-2022-42889", "Text4Shell (Apache Commons Text — library)"),
    ("CVE-2024-37032", "Ollama path traversal"),
]


def _is_github_scaffold(url: str) -> bool:
    return "github.com" in (url or "").lower()


def _vendor_map_hits(vendor: str, product: str) -> bool:
    v = (vendor or "").lower().strip()
    p = (product or "").lower().strip()
    for key in (f"{v} {p}", p, f"{v}/{p}"):
        if key and key in VENDOR_REPO_HINTS:
            return True
    return False


def _assess_strategies(intel, vulhub_index: VulhubIndex) -> dict[str, bool]:
    """Which strategies could plausibly fire given only this intel?"""
    viable: dict[str, bool] = {}

    viable["vulhub"] = bool(vulhub_index.lookup(intel.cve_id))
    viable["poc_import"] = any(
        _is_github_scaffold(s.source_url) for s in intel.public_poc_scaffolds
    )
    viable["registry_image"] = len(intel.candidate_images) > 0

    has_upstream_scaffold = any(
        _looks_like_upstream(s.source_url) for s in intel.public_poc_scaffolds
    )
    has_vendor_hint = _vendor_map_hits(
        intel.component.vendor or "", intel.component.product or ""
    )
    viable["source_build"] = has_upstream_scaffold or has_vendor_hint

    # LLM synth is always nominally available but is the last-resort; don't
    # count it toward "high confidence".
    return viable


def _row(cve_id: str, label: str, intel, vulhub_index: VulhubIndex) -> dict:
    viable = _assess_strategies(intel, vulhub_index)
    high_conf = any(viable.values())
    return {
        "cve_id": cve_id,
        "label": label,
        "vendor": intel.component.vendor,
        "product": intel.component.product,
        "ecosystem": intel.component.ecosystem,
        "vulnerable_versions": len(intel.vulnerable_versions),
        "fixed_version": intel.fixed_version is not None,
        "candidate_images": len(intel.candidate_images),
        "poc_scaffolds": len(intel.public_poc_scaffolds),
        "expected_port": intel.vuln_surface.expected_port,
        "confidence": intel.confidence,
        "viable_strategies": [k for k, v in viable.items() if v],
        "high_confidence_viable": high_conf,
    }


async def _fetch_nvd(scraper: NVDScraper, cve_id: str) -> dict | None:
    try:
        return await scraper.scrape_cve(cve_id)
    except Exception as e:
        print(f"  [nvd fetch failed] {cve_id}: {e}", file=sys.stderr)
        return None


class _NoLLMGatherer(IntelGatherer):
    """Forces the seed path without touching real LLM state."""

    def __init__(self) -> None:
        super().__init__()

    # override: refuse to initialize so `gather()` falls back to seed
    def _force_no_llm(self) -> None:
        self.llm_client.initialize = lambda: False  # type: ignore[assignment]


async def _run(with_llm: bool) -> list[dict]:
    scraper = NVDScraper()
    await scraper.init()

    vulhub_index = VulhubIndex(
        vulhub_root=app_settings.base_dir / app_settings.env_provisioning.vulhub_root,
        index_file=app_settings.env_provisioning.vulhub_index_file,
    )

    if with_llm:
        gatherer = IntelGatherer()
    else:
        g = _NoLLMGatherer()
        g._force_no_llm()
        gatherer = g

    rows: list[dict] = []
    for cve_id, label in CVES:
        print(f"[{cve_id}] {label}")
        nvd = await _fetch_nvd(scraper, cve_id)
        if nvd is None:
            continue
        intel = gatherer.gather(cve_id=cve_id, nvd_data=nvd)
        rows.append(_row(cve_id, label, intel, vulhub_index))

    await scraper.close()
    return rows


def _print_report(rows: list[dict], with_llm: bool) -> None:
    mode = "LLM" if with_llm else "SEED-ONLY"
    print()
    print("=" * 96)
    print(f"Intel recall audit — mode: {mode} | sampled {len(rows)} CVEs")
    print("=" * 96)

    header = (
        f"{'CVE':<18} {'PRODUCT':<18} {'VERS':>4} {'IMGS':>4} {'SCFS':>4} "
        f"{'PORT':>5} {'CONF':>5}  VIABLE"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        product = (r["product"] or "?")[:18]
        viable = ",".join(r["viable_strategies"]) or "-"
        port = str(r["expected_port"]) if r["expected_port"] else "-"
        print(
            f"{r['cve_id']:<18} {product:<18} "
            f"{r['vulnerable_versions']:>4} "
            f"{r['candidate_images']:>4} "
            f"{r['poc_scaffolds']:>4} "
            f"{port:>5} "
            f"{r['confidence']:>5.2f}  {viable}"
        )

    if not rows:
        return

    n = len(rows)

    def pct_field(field: str) -> float:
        return 100.0 * sum(1 for r in rows if r[field]) / n

    def avg_field(field: str) -> float:
        return sum(r[field] for r in rows) / n

    print()
    print("--- intel field population ---")
    print(f"  vendor resolved:          {pct_field('vendor'):5.1f}%")
    print(f"  product resolved:         {pct_field('product'):5.1f}%")
    print(f"  ecosystem resolved:       {pct_field('ecosystem'):5.1f}%")
    print(f"  fixed_version resolved:   {pct_field('fixed_version'):5.1f}%")
    print(f"  expected_port inferred:   {pct_field('expected_port'):5.1f}%")
    print(f"  avg vulnerable_versions:  {avg_field('vulnerable_versions'):.2f}")
    print(f"  avg candidate_images:     {avg_field('candidate_images'):.2f}")
    print(f"  avg poc_scaffolds:        {avg_field('poc_scaffolds'):.2f}")
    print(f"  avg confidence:           {avg_field('confidence'):.2f}")

    print()
    print("--- strategy viability ---")
    for k in ("vulhub", "poc_import", "registry_image", "source_build"):
        hits = sum(1 for r in rows if k in r["viable_strategies"])
        print(f"  {k:<18} {100.0 * hits / n:5.1f}%  ({hits}/{n})")
    hc = sum(1 for r in rows if r["high_confidence_viable"])
    print(f"  {'>=1 high-conf':<18} {100.0 * hc / n:5.1f}%  ({hc}/{n})")
    print()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-llm", action="store_true",
                    help="Use the LLM intel path (costs tokens).")
    ap.add_argument("--json-out", type=Path, default=None,
                    help="Write per-CVE rows as JSON.")
    args = ap.parse_args()

    # Quiet the subsystem logs so the report is readable.
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(40))

    rows = asyncio.run(_run(with_llm=args.with_llm))
    _print_report(rows, args.with_llm)

    if args.json_out:
        args.json_out.write_text(json.dumps(rows, indent=2, default=str))
        print(f"Wrote {args.json_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
