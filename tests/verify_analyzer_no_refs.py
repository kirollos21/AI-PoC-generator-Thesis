#!/usr/bin/env python3
"""
Analyzer Independence Test — CVE-2019-5418
===========================================

Question: Can the analyzer produce actionable exploit insights WITHOUT
reference content that already contains the PoC payload?

We test 4 scenarios with progressively less data:
  A) CVE description + source code + patch diff  (NO references)
  B) CVE description + patch diff only            (NO source, NO references)
  C) CVE description + source code only           (NO patch, NO references)
  D) CVE description only                         (NOTHING else)

For each scenario we check:
  1. Does it identify Accept header as the attack vector?
  2. Does it figure out the {{ template trigger on its own?
  3. Does it produce a useful exploit strategy?
  4. Can the generator build a correct exploit from this alone?

Run:  poetry run python tests/verify_analyzer_no_refs.py
"""

import asyncio
import json
import sys
import textwrap
import traceback
from typing import Any, Dict, Optional

import structlog
structlog.configure(
    processors=[structlog.dev.ConsoleRenderer(colors=True)],
    wrapper_class=structlog.BoundLogger,
    context_class=dict,
    logger_factory=structlog.PrintLoggerFactory(),
)

RESULTS: Dict[str, bool] = {}

def ok(name, detail=""):
    RESULTS[name] = True
    print(f"  \033[32mPASS\033[0m  {name}" + (f"  — {detail}" if detail else ""))

def fail(name, detail=""):
    RESULTS[name] = False
    print(f"  \033[31mFAIL\033[0m  {name}" + (f"  — {detail}" if detail else ""))

def section(title):
    print(f"\n{'='*72}\n  {title}\n{'='*72}")

def check_insight(prefix: str, analysis: dict) -> dict:
    """Run standardised quality checks on an analysis result.
    Returns a dict of {check_name: passed} for summary."""
    checks = {}

    vp = str(analysis.get("vulnerable_parameter", "")).lower()
    es = str(analysis.get("exploit_strategy", "")).lower()
    vd = str(analysis.get("vulnerability_description", "")).lower()
    av = ""
    for vec in analysis.get("attack_vectors", []):
        if isinstance(vec, dict):
            av += str(vec.get("description", "")).lower() + " "
        else:
            av += str(vec).lower() + " "
    recs = [str(r).lower() for r in analysis.get("recommendations", [])]
    all_recs = " ".join(recs)
    code_analysis = str(analysis.get("code_analysis", "")).lower()
    taint = str(analysis.get("taint_flow_summary", "")).lower()
    combined = f"{vp} {es} {vd} {av} {all_recs} {code_analysis} {taint}"

    # 1. Does it identify Accept header?
    if "accept" in combined and "header" in combined:
        ok(f"{prefix}.identifies_accept_header")
        checks["accept_header"] = True
    else:
        fail(f"{prefix}.identifies_accept_header",
             f"vulnerable_parameter='{analysis.get('vulnerable_parameter')}'")
        checks["accept_header"] = False

    # 2. Does it figure out {{ template trick independently?
    if "{{" in combined or "curly" in combined or "template" in combined:
        ok(f"{prefix}.deduces_template_trick")
        checks["template_trick"] = True
    else:
        fail(f"{prefix}.deduces_template_trick",
             "No mention of {{ or template rendering trick")
        checks["template_trick"] = False

    # 3. Does it mention file disclosure / arbitrary file read?
    if "file" in combined and ("read" in combined or "disclos" in combined or "content" in combined):
        ok(f"{prefix}.understands_file_disclosure")
        checks["file_disclosure"] = True
    else:
        fail(f"{prefix}.understands_file_disclosure")
        checks["file_disclosure"] = False

    # 4. Does it mention the formats function or MIME negotiation?
    if "format" in combined or "mime" in combined or "negotiat" in combined:
        ok(f"{prefix}.identifies_mime_negotiation")
        checks["mime_negotiation"] = True
    else:
        fail(f"{prefix}.identifies_mime_negotiation")
        checks["mime_negotiation"] = False

    # 5. Is vulnerable_parameter specifically set (not generic)?
    vp_raw = analysis.get("vulnerable_parameter", "")
    if vp_raw and "accept" in str(vp_raw).lower():
        ok(f"{prefix}.vuln_param_specific", vp_raw)
        checks["specific_param"] = True
    else:
        fail(f"{prefix}.vuln_param_specific",
             f"got '{vp_raw}' — generator needs 'Accept header' to target the right thing")
        checks["specific_param"] = False

    # 6. exploit_strategy is actionable (not just a generic "try path traversal")
    if len(es) > 100 and ("accept" in es or "header" in es or "mime" in es):
        ok(f"{prefix}.strategy_is_actionable", f"{len(es)} chars, mentions Accept/MIME")
        checks["actionable_strategy"] = True
    else:
        fail(f"{prefix}.strategy_is_actionable",
             f"strategy is {'too short' if len(es) <= 100 else 'generic'}: {es[:80]}")
        checks["actionable_strategy"] = False

    # Print key fields for manual inspection
    print(f"\n    vulnerable_parameter:  {analysis.get('vulnerable_parameter', 'N/A')}")
    print(f"    confidence:           {analysis.get('confidence_score', 'N/A')}")
    strat_preview = str(analysis.get('exploit_strategy', ''))[:200]
    print(f"    exploit_strategy:     {strat_preview}")
    recs_preview = analysis.get('recommendations', [])[:3]
    print(f"    recommendations:      {recs_preview}")

    return checks


# ═════════════════════════════════════════════════════════════════════════
# DATA — same real CVE-2019-5418 data but NO reference content
# ═════════════════════════════════════════════════════════════════════════

CVE_DATA = {
    "cve_id": "CVE-2019-5418",
    "description": (
        "There is a File Content Disclosure vulnerability in Action View "
        "<5.2.2.1, <5.1.6.2, <5.0.7.2, <4.2.11.1 and v3 where specially "
        "crafted accept headers can cause contents of arbitrary files on "
        "the target system's filesystem to be exposed."
    ),
    "vulnerability_type": "path_traversal",
    "severity": "HIGH",
    "cvss_score": "7.5",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "cwe_id": "CWE-22",
    "affected_product": "Ruby on Rails (Action View)",
    "affected_vendor": "Rails",
    "affected_versions": ["< 4.2.11.1", "< 5.0.7.2", "< 5.1.6.2", "< 5.2.2.1"],
}

MIME_NEGOTIATION_RB = textwrap.dedent("""\
    # frozen_string_literal: true
    require "active_support/core_ext/module/attribute_accessors"

    module ActionDispatch
      module Http
        module MimeNegotiation
          extend ActiveSupport::Concern

          included do
            mattr_accessor :ignore_accept_header, default: false
          end

          def content_mime_type
            fetch_header("action_dispatch.request.content_type") do |k|
              v = if get_header("CONTENT_TYPE") =~ /^([^,\\;]*)/
                Mime::Type.lookup($1.strip.downcase)
              else
                nil
              end
              set_header k, v
            end
          end

          def accepts
            fetch_header("action_dispatch.request.accepts") do |k|
              header = get_header("HTTP_ACCEPT").to_s.strip
              v = if header.empty?
                [content_mime_type]
              else
                Mime::Type.parse(header)
              end
              set_header k, v
            end
          end

          def formats
            fetch_header("action_dispatch.request.formats") do |k|
              params_readable = begin
                                  parameters[:format]
                                rescue ActionController::BadRequest
                                  false
                                end

              v = if params_readable
                Array(Mime[parameters[:format]])
              elsif use_accept_header && valid_accept_header
                accepts
              elsif extension_format = format_from_path_extension
                [extension_format]
              elsif xhr?
                [Mime[:js]]
              else
                [Mime[:html]]
              end
              set_header k, v
            end
          end

          private

            BROWSER_LIKE_ACCEPTS = /,\\s*\\*\\/\\*|\\*\\/\\*\\s*,/

            def valid_accept_header
              (xhr? && (accept.present? || content_mime_type)) ||
                (accept.present? && accept !~ BROWSER_LIKE_ACCEPTS)
            end

            def use_accept_header
              !self.class.ignore_accept_header
            end

            def format_from_path_extension
              path = get_header("action_dispatch.original_path") || get_header("PATH_INFO")
              if match = path && path.match(/\\.(\\w+)\\z/)
                Mime[match.captures.first]
              end
            end
        end
      end
    end
""")

PATCH_DIFF = [
    {
        "url": "https://github.com/rails/rails/compare/v5.2.2...v5.2.2.1",
        "commit_sha": "f4c70c2222180b8d9a2b22b07e8be3af5e582095",
        "repo_url": "https://github.com/rails/rails",
        "diff": textwrap.dedent("""\
            --- a/actionpack/lib/action_dispatch/http/mime_negotiation.rb
            +++ b/actionpack/lib/action_dispatch/http/mime_negotiation.rb
            @@ -74,6 +74,11 @@ def formats
                       else
                         [Mime[:html]]
                       end
            +
            +          v = v.select do |format|
            +            format.symbol || format.ref == "*/*"
            +          end
            +
                       set_header k, v
                     end
                   end
        """),
    }
]


# ═════════════════════════════════════════════════════════════════════════
# Agent helper (no Redis)
# ═════════════════════════════════════════════════════════════════════════

async def _build_agent():
    from src.agents.analyzer_agent import AnalyzerAgent
    agent = AnalyzerAgent(agent_id="test-independence")
    try:
        from langchain_anthropic import ChatAnthropic
        agent.llm_client = ChatAnthropic(
            model=agent.settings.llm.anthropic_model,
            temperature=0.3, max_tokens=4096,
            api_key=agent.settings.llm.anthropic_api_key,
        )
    except Exception:
        agent.llm_client = None
    if agent.settings.analyzer.enable_vffinder:
        try:
            from src.agents.specialized_exploits import VFFinderAnalyzer
            agent.vffinder = VFFinderAnalyzer(
                llm_provider=agent.settings.llm.primary_provider,
                use_taint_analysis=agent.settings.analyzer.enable_taint_analysis,
            )
        except Exception:
            agent.vffinder = None
    return agent


async def run_analysis(agent, payload: dict) -> dict:
    from src.communication.protocol import ActionType, RequestMessage
    msg = RequestMessage(
        sender="test", recipient="test-independence",
        action=ActionType.ANALYZE_VULNERABILITY, payload=payload,
    )
    resp = await agent._handle_analyze_vulnerability(msg)
    if resp.error:
        print(f"    ERROR: {resp.error}")
        return {}
    return resp.payload.get("analysis", {})


# ═════════════════════════════════════════════════════════════════════════
# Generator test — does the analysis lead to a correct exploit?
# ═════════════════════════════════════════════════════════════════════════

def test_generator_from_analysis(prefix: str, analysis: dict) -> dict:
    """Run the specialized path_traversal generator and check the output."""
    checks = {}

    from src.agents.specialized_exploits.generators import create_llm_path_traversal_exploit
    from src.agents.specialized_exploits.base_exploit_agent import AnalysisContext, SourceCodeContext

    source_code_ctx = None
    snippet = analysis.get("source_code_snippet")
    if snippet:
        source_code_ctx = SourceCodeContext(
            code_snippet=snippet,
            language=analysis.get("language"),
            framework=analysis.get("framework"),
            vulnerable_function=analysis.get("vulnerable_function"),
        )

    # Build AnalysisContext so recommendations reach the generator's LLM prompt
    analysis_ctx = AnalysisContext(
        vulnerability_type=analysis.get("vulnerability_type"),
        severity_assessment=analysis.get("severity_assessment"),
        attack_vectors=analysis.get("attack_vectors", []),
        exploitable_functions=analysis.get("exploitable_functions", []),
        input_validation_gaps=analysis.get("input_validation_gaps", []),
        exploit_strategy=analysis.get("exploit_strategy"),
        code_analysis=analysis.get("code_analysis"),
        confidence_score=analysis.get("confidence_score"),
        recommendations=analysis.get("recommendations", []),
    )

    try:
        result = create_llm_path_traversal_exploit(
            cve_id="CVE-2019-5418",
            target_url="http://target:3000",
            description=analysis.get("vulnerability_description", CVE_DATA["description"]),
            parameter=analysis.get("vulnerable_parameter", "file"),
            os_type=(analysis.get("additional_config") or {}).get("os_type", "linux"),
            use_llm=True,
            source_code=source_code_ctx,
            analysis=analysis_ctx,
        )

        code = result.get("code", "") if isinstance(result, dict) else str(result)

        if not code or len(code) < 50:
            fail(f"{prefix}.gen.exploit_generated", f"{len(code)} chars")
            return {"generated": False}

        ok(f"{prefix}.gen.exploit_generated", f"{len(code)} chars")
        code_lower = code.lower()

        # Does the exploit use Accept header?
        if "accept" in code_lower and ("header" in code_lower or "headers" in code_lower):
            ok(f"{prefix}.gen.uses_accept_header")
            checks["accept"] = True
        else:
            fail(f"{prefix}.gen.uses_accept_header",
                 "Exploit uses generic query param instead of Accept header")
            checks["accept"] = False

        # Does the exploit have {{ ?
        if "{{" in code:
            ok(f"{prefix}.gen.has_template_trigger")
            checks["template"] = True
        else:
            fail(f"{prefix}.gen.has_template_trigger",
                 "Missing {{ — generator didn't learn the Rails template trick")
            checks["template"] = False

        # Does it target /etc/passwd?
        if "/etc/passwd" in code_lower or "passwd" in code_lower:
            ok(f"{prefix}.gen.targets_sensitive_file")
            checks["file"] = True
        else:
            fail(f"{prefix}.gen.targets_sensitive_file")
            checks["file"] = False

        checks["generated"] = True

        # Print first 15 lines for inspection
        print(f"\n    Exploit preview (first 15 lines):")
        for i, line in enumerate(code.splitlines()[:15], 1):
            print(f"      {i:3d}  {line}")
        print(f"      ... ({len(code.splitlines())} total lines)")

    except Exception as e:
        fail(f"{prefix}.gen.exploit_generated", str(e)[:120])
        checks["generated"] = False

    return checks


# ═════════════════════════════════════════════════════════════════════════
# MAIN — Run all 4 scenarios
# ═════════════════════════════════════════════════════════════════════════

async def main():
    print("\n" + "#"*72)
    print("  ANALYZER INDEPENDENCE TEST — CVE-2019-5418")
    print("  Can the analyzer deduce the exploit WITHOUT reference PoCs?")
    print("#"*72)

    agent = await _build_agent()
    if not agent.vffinder or not agent.vffinder.client:
        print("\n  FATAL: VFFinder/LLM not available")
        return 1

    all_scenario_checks = {}

    # ═══════════════════════════════════════════════════════════════════
    # SCENARIO A: CVE + source code + patch diff (NO references)
    # ═══════════════════════════════════════════════════════════════════
    section("SCENARIO A: CVE + Source Code + Patch Diff (NO references)")
    a = await run_analysis(agent, {
        "cve_data": CVE_DATA,
        "source_code": MIME_NEGOTIATION_RB,
        "language": "ruby",
        "patch_diffs": PATCH_DIFF,
        # NO reference_content
    })
    if a:
        a_checks = check_insight("A", a)
        a_gen = test_generator_from_analysis("A", a)
        all_scenario_checks["A"] = {**a_checks, **a_gen}
    else:
        fail("A.analysis_returned")

    # ═══════════════════════════════════════════════════════════════════
    # SCENARIO B: CVE + patch diff only (NO source, NO references)
    # ═══════════════════════════════════════════════════════════════════
    section("SCENARIO B: CVE + Patch Diff Only (NO source, NO references)")
    b = await run_analysis(agent, {
        "cve_data": CVE_DATA,
        "patch_diffs": PATCH_DIFF,
        # NO source_code, NO reference_content
    })
    if b:
        b_checks = check_insight("B", b)
        b_gen = test_generator_from_analysis("B", b)
        all_scenario_checks["B"] = {**b_checks, **b_gen}
    else:
        fail("B.analysis_returned")

    # ═══════════════════════════════════════════════════════════════════
    # SCENARIO C: CVE + source code only (NO patch, NO references)
    # ═══════════════════════════════════════════════════════════════════
    section("SCENARIO C: CVE + Source Code Only (NO patch, NO references)")
    c = await run_analysis(agent, {
        "cve_data": CVE_DATA,
        "source_code": MIME_NEGOTIATION_RB,
        "language": "ruby",
        # NO patch_diffs, NO reference_content
    })
    if c:
        c_checks = check_insight("C", c)
        c_gen = test_generator_from_analysis("C", c)
        all_scenario_checks["C"] = {**c_checks, **c_gen}
    else:
        fail("C.analysis_returned")

    # ═══════════════════════════════════════════════════════════════════
    # SCENARIO D: CVE description only (NOTHING else)
    # ═══════════════════════════════════════════════════════════════════
    section("SCENARIO D: CVE Description Only (NO source, NO patch, NO references)")
    d = await run_analysis(agent, {
        "cve_data": CVE_DATA,
        # Nothing else
    })
    if d:
        d_checks = check_insight("D", d)
        d_gen = test_generator_from_analysis("D", d)
        all_scenario_checks["D"] = {**d_checks, **d_gen}
    else:
        fail("D.analysis_returned")

    # ═══════════════════════════════════════════════════════════════════
    # COMPARATIVE SUMMARY
    # ═══════════════════════════════════════════════════════════════════
    section("COMPARATIVE SUMMARY")

    key_checks = ["accept_header", "template_trick", "file_disclosure",
                  "specific_param", "actionable_strategy", "accept", "template"]
    labels = {
        "accept_header":      "Identifies Accept header as vector",
        "template_trick":     "Deduces {{ template trick",
        "file_disclosure":    "Understands file disclosure impact",
        "specific_param":     "Sets vulnerable_parameter correctly",
        "actionable_strategy": "Strategy is specific & actionable",
        "accept":             "Generator uses Accept header",
        "template":           "Generator includes {{ payload",
    }

    header = f"  {'Check':<42} {'A':^8} {'B':^8} {'C':^8} {'D':^8}"
    print(header)
    print("  " + "-"*66)

    for check in key_checks:
        row = f"  {labels.get(check, check):<42}"
        for scenario in ["A", "B", "C", "D"]:
            val = all_scenario_checks.get(scenario, {}).get(check)
            if val is True:
                row += f" {'PASS':^8}"
            elif val is False:
                row += f" {'FAIL':^8}"
            else:
                row += f" {'N/A':^8}"
        print(row)

    # Overall
    section("FINAL SUMMARY")
    passed = sum(1 for v in RESULTS.values() if v)
    total = len(RESULTS)
    failed_names = [k for k, v in RESULTS.items() if not v]

    print(f"\n  Total checks : {total}")
    print(f"  Passed       : \033[32m{passed}\033[0m")
    print(f"  Failed       : \033[31m{total - passed}\033[0m")

    if failed_names:
        print("\n  Failed checks:")
        for name in failed_names:
            print(f"    - {name}")

    # Key question: does scenario A (no refs) still produce a working exploit?
    a_gen_ok = all_scenario_checks.get("A", {}).get("accept", False)
    print(f"\n  KEY QUESTION: Can analyzer guide generator WITHOUT references?")
    if a_gen_ok:
        print(f"  \033[32mYES — Scenario A (patch+source, no refs) produces correct Accept-header exploit\033[0m")
    else:
        print(f"  \033[31mNO — Without references, the generator doesn't use Accept header correctly\033[0m")

    a_template = all_scenario_checks.get("A", {}).get("template", False)
    if a_template:
        print(f"  \033[32mYES — The {{ template trick is deduced from patch analysis alone\033[0m")
    else:
        print(f"  \033[33mNO — The {{ template trick is NOT deduced without references\033[0m")

    return 0 if passed / total >= 0.60 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
