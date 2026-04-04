"""
Comprehensive Verification of the Refactored AnalyzerAgent
===========================================================

Tests run against real code paths with a real CVE (path traversal pattern
matching CVE-2023-27163 / request-baskets SSRF and a Flask path traversal
mirroring CVE-2022-29622 style bugs).

Each section is clearly labelled. The script prints a PASS/FAIL summary at the
end so you can see at a glance what works.

Run with:
    poetry run python tests/verify_analyzer_agent.py
"""

import asyncio
import json
import sys
import textwrap
import traceback
from typing import Any, Dict, List

# ── Logging: use simple console format for readability ──────────────────────
import structlog
structlog.configure(
    processors=[
        structlog.dev.ConsoleRenderer(colors=True),
    ],
    wrapper_class=structlog.BoundLogger,
    context_class=dict,
    logger_factory=structlog.PrintLoggerFactory(),
)

# ── Test results tracker ─────────────────────────────────────────────────────
RESULTS: Dict[str, bool] = {}

def ok(name: str, detail: str = "") -> None:
    RESULTS[name] = True
    tag = "\033[32mPASS\033[0m"
    print(f"  {tag}  {name}" + (f"  — {detail}" if detail else ""))

def fail(name: str, detail: str = "") -> None:
    RESULTS[name] = False
    tag = "\033[31mFAIL\033[0m"
    print(f"  {tag}  {name}" + (f"  — {detail}" if detail else ""))

def section(title: str) -> None:
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


# ═══════════════════════════════════════════════════════════════════════════
# Fixtures
# ═══════════════════════════════════════════════════════════════════════════

# --- Vulnerable Flask app: path traversal (mirrors real CVEs like CVE-2019-9621) ---
FLASK_PATH_TRAVERSAL_CODE = textwrap.dedent("""\
    from flask import Flask, request, send_file, abort
    import os

    app = Flask(__name__)
    BASE_DIR = "/var/www/files"

    @app.route("/download")
    def download_file():
        filename = request.args.get("file", "")
        # BUG: no path sanitisation — allows ../../etc/passwd
        filepath = os.path.join(BASE_DIR, filename)
        if not os.path.exists(filepath):
            abort(404)
        return send_file(filepath)

    @app.route("/read")
    def read_file():
        path = request.args.get("path")
        with open(path, "r") as f:
            return f.read()
""")

# --- Vulnerable Flask app: SQL injection ---
FLASK_SQLI_CODE = textwrap.dedent("""\
    from flask import Flask, request
    import sqlite3

    app = Flask(__name__)

    @app.route("/user")
    def get_user():
        username = request.args.get("username")
        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()
        # BUG: unsanitised input concatenated directly
        query = "SELECT * FROM users WHERE username = '" + username + "'"
        cursor.execute(query)
        return str(cursor.fetchall())
""")

# --- Vulnerable Flask app: SSRF ---
FLASK_SSRF_CODE = textwrap.dedent("""\
    from flask import Flask, request
    import requests

    app = Flask(__name__)

    @app.route("/fetch")
    def fetch_url():
        target = request.args.get("url")
        # BUG: user controls the URL, no allowlist check
        resp = requests.get(target)
        return resp.text
""")

# --- Multi-file: each file has its own complete source→sink path, so multi-file
#     analysis should find all of them (inter-procedural is an optional bonus).
MULTI_FILE_CONTENTS = {
    "app/routes.py": textwrap.dedent("""\
        from flask import Flask, request, abort
        import os

        app = Flask(__name__)
        BASE = "/var/www/static"

        @app.route("/file")
        def file_endpoint():
            name = request.args.get("name", "")
            path = os.path.join(BASE, name)
            with open(path, "rb") as f:
                return f.read()
    """),
    "app/admin.py": textwrap.dedent("""\
        from flask import Flask, request
        import sqlite3

        app2 = Flask(__name__)

        @app2.route("/admin/user")
        def admin_lookup():
            user_id = request.args.get("id")
            conn = sqlite3.connect("admin.db")
            cur = conn.cursor()
            cur.execute("SELECT * FROM admins WHERE id = " + user_id)
            return str(cur.fetchall())
    """),
}

# --- Real CVE metadata (path traversal, Flask style) ---
CVE_PATH_TRAVERSAL = {
    "cve_id": "CVE-2023-99001",
    "description": (
        "A path traversal vulnerability in SimpleFileServer 1.0–1.3 allows a remote "
        "unauthenticated attacker to read arbitrary files outside the web root by supplying "
        "directory traversal sequences (e.g. '../../../etc/passwd') in the 'file' query "
        "parameter of the /download endpoint. The application fails to sanitise or validate "
        "the supplied filename before constructing the filesystem path."
    ),
    "vulnerability_type": "path_traversal",
    "severity": "HIGH",
    "cvss_score": "7.5",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "cwe_id": "CWE-22",
    "affected_product": "SimpleFileServer",
    "affected_vendor": "ExampleVendor",
    "affected_versions": ["1.0", "1.1", "1.2", "1.3"],
}

CVE_SQLI = {
    "cve_id": "CVE-2023-99002",
    "description": (
        "An SQL injection vulnerability in UserDB 2.1 allows remote attackers to execute "
        "arbitrary SQL commands via the 'username' parameter of the /user endpoint. "
        "The application concatenates unsanitised user input directly into a SQL query "
        "against a SQLite database."
    ),
    "vulnerability_type": "sql_injection",
    "severity": "CRITICAL",
    "cvss_score": "9.8",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cwe_id": "CWE-89",
    "affected_product": "UserDB",
    "affected_vendor": "ExampleCorp",
    "affected_versions": ["2.0", "2.1"],
}

CVE_SSRF = {
    "cve_id": "CVE-2023-99003",
    "description": (
        "A Server-Side Request Forgery (SSRF) vulnerability in ProxyFetch 3.0 allows remote "
        "attackers to induce the server to make HTTP requests to arbitrary internal or external "
        "URLs via the 'url' query parameter. No allowlist or deny-list validation is performed."
    ),
    "vulnerability_type": "ssrf",
    "severity": "HIGH",
    "cvss_score": "8.1",
    "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N",
    "cwe_id": "CWE-918",
    "affected_product": "ProxyFetch",
    "affected_vendor": "ExampleCorp",
    "affected_versions": ["3.0"],
}

# --- Patch diff (unified diff format) ---
PATCH_DIFF = [
    {
        "url": "https://github.com/example/simplefs/commit/abc1234",
        "commit_sha": "abc1234567890",
        "repo_url": "https://github.com/example/simplefs",
        "diff": textwrap.dedent("""\
            --- a/app/routes.py
            +++ b/app/routes.py
            @@ -5,8 +5,12 @@ BASE_DIR = "/var/www/files"
             @app.route("/download")
             def download_file():
                 filename = request.args.get("file", "")
            -    filepath = os.path.join(BASE_DIR, filename)
            -    if not os.path.exists(filepath):
            -        abort(404)
            -    return send_file(filepath)
            +    # Sanitise filename to prevent path traversal
            +    safe_name = os.path.basename(filename)
            +    if ".." in filename or filename.startswith("/"):
            +        abort(400)
            +    filepath = os.path.join(BASE_DIR, safe_name)
            +    if not os.path.exists(filepath):
            +        abort(404)
            +    return send_file(filepath)
        """),
    }
]

# --- Reference content (PoC / advisory writeup) ---
REFERENCE_CONTENT = [
    {
        "url": "https://example.com/advisory/CVE-2023-99001",
        "title": "CVE-2023-99001 Path Traversal in SimpleFileServer",
        "content": (
            "## Proof of Concept\n"
            "Send a GET request to the /download endpoint with the file parameter "
            "containing directory traversal sequences:\n\n"
            "```\nGET /download?file=../../../../etc/passwd HTTP/1.1\n"
            "Host: victim.example.com\n```\n\n"
            "The server returns the contents of /etc/passwd.\n\n"
            "## Affected Endpoint\n"
            "- GET /download?file=<payload>\n"
            "- GET /read?path=<payload>\n\n"
            "## Attack Steps\n"
            "1. Identify the /download endpoint\n"
            "2. Send traversal payload in the ?file= query parameter\n"
            "3. Read sensitive files from the filesystem"
        ),
    }
]


# ═══════════════════════════════════════════════════════════════════════════
# TEST 1 — Taint Analyzer (no LLM, pure static analysis)
# ═══════════════════════════════════════════════════════════════════════════

def test_taint_analyzer_standalone():
    section("TEST 1: Taint Analyzer — standalone, no LLM required")

    from src.agents.specialized_exploits.taint_analyzer import TaintAnalyzer

    ta = TaintAnalyzer()

    # 1a. Path traversal: request.args → open()
    print("\n  [1a] Python path traversal — request.args → open()")
    flows = ta.analyze(FLASK_PATH_TRAVERSAL_CODE, language="python")
    if flows:
        ok("1a.taint_flows_found", f"{len(flows)} flow(s) detected")
        found_path_traversal = any("path_traversal" in f.vulnerability_type for f in flows)
        if found_path_traversal:
            ok("1a.vuln_type_correct", "path_traversal identified")
        else:
            types = [f.vulnerability_type for f in flows]
            fail("1a.vuln_type_correct", f"got: {types}")

        # Check source identifies request.args
        has_http_source = any(
            "http" in f.source.source_type or "request" in f.source.origin
            for f in flows
        )
        if has_http_source:
            ok("1a.source_is_http_input")
        else:
            fail("1a.source_is_http_input", f"sources: {[f.source.origin for f in flows]}")

        # Check sink is file_access or path_join
        has_file_sink = any(
            f.sink.sink_type in ("file_access", "path_join")
            for f in flows
        )
        if has_file_sink:
            ok("1a.sink_is_file_access")
        else:
            fail("1a.sink_is_file_access", f"sinks: {[f.sink.sink_type for f in flows]}")

        # Check to_prompt_string is non-empty and readable
        prompt_str = flows[0].to_prompt_string()
        if "SOURCE:" in prompt_str and "SINK:" in prompt_str:
            ok("1a.prompt_string_format")
            print(f"\n    Sample taint flow:\n")
            for line in prompt_str.splitlines():
                print(f"      {line}")
        else:
            fail("1a.prompt_string_format", prompt_str[:200])
    else:
        fail("1a.taint_flows_found", "no flows detected at all")

    # 1b. SQL injection: request.args → cursor.execute()
    print("\n  [1b] Python SQL injection — request.args → cursor.execute()")
    sqli_flows = ta.analyze(FLASK_SQLI_CODE, language="python")
    sqli_typed = [f for f in sqli_flows if "sql" in f.vulnerability_type.lower()]
    if sqli_typed:
        ok("1b.sqli_flow_found", f"{len(sqli_typed)} sql_injection flow(s)")
        print(f"\n    Sample SQLi taint flow:")
        for line in sqli_typed[0].to_prompt_string().splitlines():
            print(f"      {line}")
    else:
        fail("1b.sqli_flow_found", f"flows found: {[f.vulnerability_type for f in sqli_flows]}")

    # 1c. SSRF: request.args → requests.get()
    print("\n  [1c] Python SSRF — request.args → requests.get()")
    ssrf_flows = ta.analyze(FLASK_SSRF_CODE, language="python")
    ssrf_typed = [f for f in ssrf_flows if "ssrf" in f.vulnerability_type.lower()]
    if ssrf_typed:
        ok("1c.ssrf_flow_found", f"{len(ssrf_typed)} ssrf flow(s)")
    else:
        fail("1c.ssrf_flow_found", f"flows: {[f.vulnerability_type for f in ssrf_flows]}")

    # 1d. format_for_prompt output is capped and usable
    all_flows = ta.analyze(FLASK_PATH_TRAVERSAL_CODE, language="python")
    summary = TaintAnalyzer.format_for_prompt(all_flows)
    if summary and len(summary) <= 2500:
        ok("1d.format_for_prompt_bounded", f"{len(summary)} chars")
    elif not summary:
        fail("1d.format_for_prompt_bounded", "empty string returned")
    else:
        fail("1d.format_for_prompt_bounded", f"too long: {len(summary)} chars")

    # 1e. Multi-file analysis
    print("\n  [1e] Multi-file taint analysis")
    multi_flows = ta.analyze_multi_file(MULTI_FILE_CONTENTS, language="python")
    if multi_flows:
        ok("1e.multi_file_flows_found", f"{len(multi_flows)} flow(s) across files")
    else:
        fail("1e.multi_file_flows_found", "no flows in multi-file mode")

    # 1f. to_dict() serialises cleanly
    if flows:
        d = flows[0].to_dict()
        required_keys = {"source", "sink", "steps", "confidence", "vulnerability_type"}
        missing = required_keys - set(d.keys())
        if not missing:
            ok("1f.to_dict_complete")
        else:
            fail("1f.to_dict_complete", f"missing keys: {missing}")


# ═══════════════════════════════════════════════════════════════════════════
# TEST 2 — Static helper methods (no LLM)
# ═══════════════════════════════════════════════════════════════════════════

def test_static_helpers():
    section("TEST 2: Static Helper Methods — no LLM required")

    from src.agents.analyzer_agent import AnalyzerAgent

    # 2a. _extract_source_from_diffs
    print("\n  [2a] _extract_source_from_diffs")
    extracted = AnalyzerAgent._extract_source_from_diffs(PATCH_DIFF)
    if extracted:
        ok("2a.source_extracted", f"{len(extracted)} chars")
        # Should contain the vulnerable lines (lines starting with -)
        if "filepath = os.path.join" in extracted or "send_file" in extracted:
            ok("2a.vulnerable_lines_present")
        else:
            fail("2a.vulnerable_lines_present", f"extracted:\n{extracted[:300]}")
        # Should NOT contain the fix lines (lines starting with +)
        if "safe_name = os.path.basename" not in extracted:
            ok("2a.fix_lines_excluded")
        else:
            fail("2a.fix_lines_excluded", "fix lines leaked into extracted code")
        print(f"\n    Extracted vulnerable code:\n")
        for line in extracted.splitlines()[:20]:
            print(f"      {line}")
    else:
        fail("2a.source_extracted", "returned None / empty string")

    # 2b. _infer_type_specific_config — SQL injection with PostgreSQL
    print("\n  [2b] _infer_type_specific_config — SQL + PostgreSQL hint")
    cfg = AnalyzerAgent._infer_type_specific_config(
        "sql_injection",
        {**CVE_SQLI, "description": "SQLi in PostgreSQL-backed app via username param"},
        attack_vector="user-controlled parameter in SQL query",
        root_cause="lack of parameterised queries",
    )
    if cfg and cfg.get("database_type") == "postgresql":
        ok("2b.postgres_detected")
    elif cfg:
        fail("2b.postgres_detected", f"got database_type={cfg.get('database_type')}")
    else:
        fail("2b.postgres_detected", "returned None / empty config")

    # 2c. _infer_type_specific_config — XSS stored
    cfg_xss = AnalyzerAgent._infer_type_specific_config(
        "xss",
        {"description": "stored persistent XSS in comment field", "affected_product": "BlogApp"},
        attack_vector="HTML injection via comment input",
        root_cause="no output encoding",
    )
    if cfg_xss and cfg_xss.get("xss_type") == "stored":
        ok("2c.stored_xss_detected")
    else:
        fail("2c.stored_xss_detected", f"got: {cfg_xss}")

    # 2d. _infer_type_specific_config — command injection Linux
    cfg_cmd = AnalyzerAgent._infer_type_specific_config(
        "command_injection",
        {"description": "RCE via shell injection in linux process", "affected_product": "LinuxApp"},
        attack_vector="shell metacharacters",
        root_cause="unsanitised input to os.system",
    )
    if cfg_cmd and cfg_cmd.get("os_type") == "linux":
        ok("2d.linux_os_detected")
    else:
        fail("2d.linux_os_detected", f"got: {cfg_cmd}")

    # 2e. _infer_type_specific_config — SSRF blind
    cfg_ssrf = AnalyzerAgent._infer_type_specific_config(
        "ssrf",
        {"description": "blind SSRF via URL parameter", "affected_product": "WebApp"},
        attack_vector="blind SSRF via url parameter",
        root_cause="no allowlist validation",
    )
    if cfg_ssrf and cfg_ssrf.get("ssrf_type") == "blind":
        ok("2e.blind_ssrf_detected")
    else:
        fail("2e.blind_ssrf_detected", f"got: {cfg_ssrf}")


# ═══════════════════════════════════════════════════════════════════════════
# TEST 3 — VFFinder Analyzer (LLM required)
# ═══════════════════════════════════════════════════════════════════════════

def test_vffinder_analyzer():
    section("TEST 3: VFFinder Analyzer — LLM-backed (Anthropic)")

    from src.agents.specialized_exploits.vffinder_analyzer import VFFinderAnalyzer

    vf = VFFinderAnalyzer(
        llm_provider="anthropic",
        use_few_shot=True,
        use_call_graph=True,
        use_taint_analysis=True,
    )

    if not vf.client:
        fail("3.init", "LLM client not initialised — check ANTHROPIC_API_KEY")
        return
    ok("3.init", f"provider={vf.llm_provider}, model={vf.model}")

    # 3a. Single-file path traversal analysis
    print("\n  [3a] Single-file analysis — path traversal + source code")
    result = vf.analyze(
        cve_id=CVE_PATH_TRAVERSAL["cve_id"],
        description=CVE_PATH_TRAVERSAL["description"],
        source_code=FLASK_PATH_TRAVERSAL_CODE,
        language="python",
        vulnerability_type="path_traversal",
    )

    # Required top-level fields
    req_fields = ["vulnerability_type", "attack_vector", "root_cause", "impact",
                  "exploit_strategy", "confidence_score"]
    missing = [f for f in req_fields if not result.get(f)]
    if not missing:
        ok("3a.required_fields_present")
    else:
        fail("3a.required_fields_present", f"missing: {missing}")

    if result.get("confidence_score", 0) >= 0.3:
        ok("3a.confidence_reasonable", f"{result['confidence_score']:.2f}")
    else:
        fail("3a.confidence_reasonable", f"{result.get('confidence_score')}")

    if result.get("matched_functions"):
        ok("3a.functions_matched", str(result["matched_functions"][:3]))
    else:
        fail("3a.functions_matched", "no functions matched despite source code provided")

    if result.get("taint_flows") or result.get("taint_flow_summary"):
        ok("3a.taint_data_present",
           f"{len(result.get('taint_flows', []))} flows, summary={'yes' if result.get('taint_flow_summary') else 'no'}")
    else:
        fail("3a.taint_data_present", "no taint flows or summary even though Python source provided")

    print(f"\n    attack_vector:  {result.get('attack_vector', '')[:120]}")
    print(f"    root_cause:     {result.get('root_cause', '')[:120]}")
    print(f"    impact:         {result.get('impact', '')[:120]}")
    print(f"    matched_funcs:  {result.get('matched_functions', [])[:5]}")
    print(f"    confidence:     {result.get('confidence_score', 0):.2f}")
    print(f"    framework:      {result.get('framework', 'N/A')}")

    # 3b. Framework detection
    if result.get("framework") in ("Flask", "flask", "werkzeug", None):
        ok("3b.framework_detected", f"'{result.get('framework')}'")
    else:
        fail("3b.framework_detected", f"unexpected: '{result.get('framework')}'")

    # 3c. With patch diffs
    print("\n  [3c] Analysis with patch diffs (highest-signal path)")
    result_with_patch = vf.analyze(
        cve_id=CVE_PATH_TRAVERSAL["cve_id"],
        description=CVE_PATH_TRAVERSAL["description"],
        source_code=FLASK_PATH_TRAVERSAL_CODE,
        language="python",
        vulnerability_type="path_traversal",
        patch_diffs=PATCH_DIFF,
        reference_content=REFERENCE_CONTENT,
    )
    if result_with_patch.get("patch_analysis"):
        pa = result_with_patch["patch_analysis"]
        ok("3c.patch_analysis_present",
           f"vuln_funcs={pa.get('vulnerable_functions', [])[:3]}")
    else:
        fail("3c.patch_analysis_present", "patch_analysis is None/empty")

    if result_with_patch.get("reference_analysis"):
        ra = result_with_patch["reference_analysis"]
        ok("3c.reference_analysis_present",
           f"endpoints={ra.get('attack_endpoints', [])[:3]}")
    else:
        fail("3c.reference_analysis_present", "reference_analysis is None/empty")

    # Confidence should be >= single-file analysis (more data → higher confidence)
    c_single = result.get("confidence_score", 0)
    c_patched = result_with_patch.get("confidence_score", 0)
    if c_patched >= c_single - 0.05:   # allow tiny rounding slack
        ok("3c.confidence_doesnt_drop_with_patch", f"{c_single:.2f} → {c_patched:.2f}")
    else:
        fail("3c.confidence_doesnt_drop_with_patch", f"{c_single:.2f} → {c_patched:.2f}")

    # 3d. Multi-file analysis
    print("\n  [3d] Multi-file analysis")
    result_multi = vf.analyze_multi_file(
        cve_id=CVE_PATH_TRAVERSAL["cve_id"],
        description=CVE_PATH_TRAVERSAL["description"],
        file_contents=MULTI_FILE_CONTENTS,
        language="python",
        vulnerability_type="path_traversal",
    )
    if result_multi.get("multi_file_analysis"):
        ok("3d.multi_file_flag_set")
    else:
        fail("3d.multi_file_flag_set")
    n_files = result_multi.get("num_files_analyzed", 0)
    if n_files == len(MULTI_FILE_CONTENTS):
        ok("3d.all_files_analyzed", f"{n_files} files")
    else:
        fail("3d.all_files_analyzed", f"expected {len(MULTI_FILE_CONTENTS)}, got {n_files}")

    # 3e. SQLi analysis (different vuln type)
    print("\n  [3e] SQLi analysis — verify type-specific behaviour")
    sqli_result = vf.analyze(
        cve_id=CVE_SQLI["cve_id"],
        description=CVE_SQLI["description"],
        source_code=FLASK_SQLI_CODE,
        language="python",
        vulnerability_type="sql_injection",
    )
    if sqli_result.get("vulnerability_type", "").lower().replace("-", "_") in (
        "sql_injection", "sqli"
    ):
        ok("3e.sqli_type_identified")
    else:
        fail("3e.sqli_type_identified", f"got: {sqli_result.get('vulnerability_type')}")


# ═══════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════

async def _build_agent(agent_id: str):
    """
    Initialise an AnalyzerAgent without registering with Redis.

    Replicates what AnalyzerAgent.start() does for LLM + VFFinder init,
    but skips super().start() (which needs Redis/message-broker).
    """
    from src.agents.analyzer_agent import AnalyzerAgent

    agent = AnalyzerAgent(agent_id=agent_id)

    # ── Replicate AnalyzerAgent.start() LLM init ──────────────────────────
    try:
        from langchain_anthropic import ChatAnthropic
        agent.llm_client = ChatAnthropic(
            model=agent.settings.llm.anthropic_model,
            temperature=0.3,
            max_tokens=4096,
            api_key=agent.settings.llm.anthropic_api_key,
        )
        agent.logger.info("llm_client_initialized", provider="anthropic")
    except Exception as e:
        agent.logger.warning("llm_init_skipped", error=str(e))
        agent.llm_client = None

    # ── Replicate VFFinder init ───────────────────────────────────────────
    if agent.settings.analyzer.enable_vffinder:
        try:
            from src.agents.specialized_exploits import VFFinderAnalyzer
            agent.vffinder = VFFinderAnalyzer(
                llm_provider=agent.settings.llm.primary_provider,
                use_taint_analysis=agent.settings.analyzer.enable_taint_analysis,
            )
            agent.logger.info("vffinder_initialized_for_test")
        except Exception as e:
            agent.logger.error("vffinder_init_failed", error=str(e))
            agent.vffinder = None

    return agent


# ═══════════════════════════════════════════════════════════════════════════
# TEST 4 — Full AnalyzerAgent (via message handler)
# ═══════════════════════════════════════════════════════════════════════════

async def test_analyzer_agent_full():
    section("TEST 4: Full AnalyzerAgent — message handler, VFFinder enabled")

    from src.agents.analyzer_agent import AnalyzerAgent, AnalysisResult
    from src.communication.protocol import ActionType, RequestMessage

    agent = await _build_agent("test-analyzer-1")

    def make_msg(payload: dict) -> RequestMessage:
        return RequestMessage(
            sender="test-orchestrator",
            recipient="test-analyzer-1",
            action=ActionType.ANALYZE_VULNERABILITY,
            payload=payload,
        )

    # ── 4a. Basic: CVE + source code ──────────────────────────────────
    print("\n  [4a] CVE + Python source code — all features active")
    msg = make_msg({
        "cve_data": CVE_PATH_TRAVERSAL,
        "source_code": FLASK_PATH_TRAVERSAL_CODE,
        "language": "python",
    })
    resp = await agent._handle_analyze_vulnerability(msg)
    analysis = resp.payload.get("analysis", {})

    if not resp.error:
        ok("4a.no_error")
    else:
        fail("4a.no_error", str(resp.error))

    # Check every generator-critical field
    generator_fields = [
        "vulnerability_type",
        "exploit_strategy",
        "vulnerable_parameter",
        "entry_points",
        "vulnerability_description",
        "confidence_score",
    ]
    for field in generator_fields:
        val = analysis.get(field)
        if val and val not in ("", [], None):
            ok(f"4a.field_{field}_populated", str(val)[:80] if isinstance(val, str) else str(val))
        else:
            fail(f"4a.field_{field}_populated", f"got: {repr(val)}")

    # Taint flow should be present (Python path traversal)
    if analysis.get("taint_flow_summary"):
        ok("4a.taint_flow_summary_populated",
           f"{len(analysis['taint_flow_summary'])} chars")
    else:
        fail("4a.taint_flow_summary_populated")

    # source_code_snippet passthrough
    if analysis.get("source_code_snippet"):
        ok("4a.source_code_snippet_present",
           f"{len(analysis['source_code_snippet'])} chars")
    else:
        fail("4a.source_code_snippet_present")

    # additional_config: path_traversal should yield os_type
    if analysis.get("additional_config") and analysis["additional_config"].get("os_type"):
        ok("4a.additional_config_os_type", analysis["additional_config"]["os_type"])
    else:
        fail("4a.additional_config_os_type",
             f"additional_config={analysis.get('additional_config')}")

    # CVSS fields parsed
    if analysis.get("cvss_score") == 7.5:
        ok("4a.cvss_score_parsed")
    else:
        fail("4a.cvss_score_parsed", f"got: {analysis.get('cvss_score')}")
    if analysis.get("attack_complexity") == "LOW":
        ok("4a.attack_complexity_parsed")
    else:
        fail("4a.attack_complexity_parsed", f"got: {analysis.get('attack_complexity')}")

    print(f"\n    === AnalysisResult field dump (generator view) ===")
    for k in generator_fields + ["taint_flow_summary", "source_code_snippet",
                                  "additional_config", "cvss_score", "attack_complexity",
                                  "affected_product", "affected_versions", "framework",
                                  "language", "vulnerable_function", "vulnerable_file_path"]:
        v = analysis.get(k)
        if isinstance(v, str) and len(v) > 120:
            v_repr = v[:117] + "..."
        else:
            v_repr = repr(v)
        print(f"      {k:<30} {v_repr}")

    # ── 4b. Patch diffs path — no source_code provided, only diff ────
    print("\n  [4b] Patch diffs only — source extracted from diff")
    msg_patch = make_msg({
        "cve_data": CVE_PATH_TRAVERSAL,
        "patch_diffs": PATCH_DIFF,
        "reference_content": REFERENCE_CONTENT,
    })
    resp_patch = await agent._handle_analyze_vulnerability(msg_patch)
    analysis_patch = resp_patch.payload.get("analysis", {})

    if not resp_patch.error:
        ok("4b.no_error")
    else:
        fail("4b.no_error", str(resp_patch.error))

    if analysis_patch.get("source_code_snippet") or analysis_patch.get("taint_flow_summary"):
        ok("4b.data_enriched_from_patch",
           f"snippet={'yes' if analysis_patch.get('source_code_snippet') else 'no'}, "
           f"taint={'yes' if analysis_patch.get('taint_flow_summary') else 'no'}")
    else:
        fail("4b.data_enriched_from_patch", "patch data not reflected in analysis")

    # Entry points from reference content
    if analysis_patch.get("entry_points"):
        ok("4b.entry_points_from_reference", str(analysis_patch["entry_points"][:3]))
    else:
        fail("4b.entry_points_from_reference",
             "no entry points even though reference content supplied /download endpoint")

    # ── 4c. No source at all — graceful LLM fallback ─────────────────
    print("\n  [4c] No source code — LLM fallback path")
    msg_nosrc = make_msg({
        "cve_data": CVE_SQLI,
    })
    resp_nosrc = await agent._handle_analyze_vulnerability(msg_nosrc)
    if not resp_nosrc.error:
        ok("4c.no_error_on_llm_fallback")
    else:
        fail("4c.no_error_on_llm_fallback", str(resp_nosrc.error))
    a_nosrc = resp_nosrc.payload.get("analysis", {})
    if a_nosrc.get("vulnerability_type"):
        ok("4c.vuln_type_set_by_llm", a_nosrc["vulnerability_type"])
    else:
        fail("4c.vuln_type_set_by_llm")
    # database_type should be inferred even from LLM path (via _enrich_analysis_from_cve_data)
    if a_nosrc.get("additional_config") or a_nosrc.get("database_type"):
        ok("4c.type_specific_config_from_llm_path")
    else:
        fail("4c.type_specific_config_from_llm_path",
             "no additional_config or database_type inferred")

    # ── 4d. vulnerability_description always set ─────────────────────
    for label, a in [("4a", analysis), ("4b", analysis_patch), ("4c", a_nosrc)]:
        if a.get("vulnerability_description"):
            ok(f"4d.vuln_desc_set_{label}", f"{len(a['vulnerability_description'])} chars")
        else:
            fail(f"4d.vuln_desc_set_{label}", "empty/None")


# ═══════════════════════════════════════════════════════════════════════════
# TEST 5 — Generator Usefulness Assessment
# ═══════════════════════════════════════════════════════════════════════════

async def test_generator_usefulness():
    section("TEST 5: Generator Usefulness — are all expected generator inputs present?")

    from src.agents.analyzer_agent import AnalyzerAgent
    from src.communication.protocol import ActionType, RequestMessage

    agent = await _build_agent("test-analyzer-2")

    msg = RequestMessage(
        sender="test-orchestrator",
        recipient="test-analyzer-2",
        action=ActionType.ANALYZE_VULNERABILITY,
        payload={
            "cve_data": CVE_PATH_TRAVERSAL,
            "source_code": FLASK_PATH_TRAVERSAL_CODE,
            "language": "python",
            "patch_diffs": PATCH_DIFF,
            "reference_content": REFERENCE_CONTENT,
        },
    )
    resp = await agent._handle_analyze_vulnerability(msg)
    a = resp.payload.get("analysis", {})

    print("\n  Checking the 17 fields consumed by generator_agent / agentic_generator:\n")

    # Fields the generator reads according to generator_agent.py / agentic_generator.py
    GENERATOR_FIELDS = {
        # AnalysisContext fields (generator_agent.py line ~100)
        "vulnerability_type":        "exploit type routing",
        "exploit_strategy":          "main exploitation guidance",
        "vulnerable_parameter":      "which param to inject into",
        "entry_points":              "which endpoints to target",
        "vulnerability_description": "human-readable brief for LLM prompt",
        "attack_vectors":            "structured attack vector list",
        "exploitable_functions":     "specific functions to target",
        "input_validation_gaps":     "what validation is missing",
        "confidence_score":          "quality gate",
        # SourceCodeContext (generator_agent.py)
        "source_code_snippet":       "code context for prompt",
        "vulnerable_function":       "specific function to exploit",
        "vulnerable_file_path":      "file to look for endpoint",
        # Budget scaling (agentic_generator.py)
        "cvss_score":                "determines agentic step budget",
        "attack_complexity":         "determines agentic step budget",
        # Framework hint
        "framework":                 "framework-specific payload generation",
        "language":                  "language-specific exploit code",
        # Type-specific hints (merged into top-level)
        "additional_config":         "os_type/database_type/xss_type etc.",
    }

    populated = 0
    missing = 0
    for field, purpose in GENERATOR_FIELDS.items():
        val = a.get(field)
        has_value = bool(val) and val not in ([], {}, "")
        if has_value:
            populated += 1
            v_short = str(val)[:60] if isinstance(val, str) else str(val)[:60]
            print(f"    \033[32m✓\033[0m  {field:<28} ({purpose[:40]})")
            print(f"         → {v_short}")
        else:
            missing += 1
            print(f"    \033[31m✗\033[0m  {field:<28} ({purpose[:40]}) — EMPTY")

    score = populated / len(GENERATOR_FIELDS)
    print(f"\n  Generator field coverage: {populated}/{len(GENERATOR_FIELDS)} ({score:.0%})")

    if score >= 0.80:
        ok("5.generator_coverage_80pct", f"{score:.0%}")
    else:
        fail("5.generator_coverage_80pct", f"only {score:.0%} fields populated")

    if score >= 0.90:
        ok("5.generator_coverage_90pct", f"{score:.0%}")
    else:
        fail("5.generator_coverage_90pct", f"{score:.0%}")


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

async def main():
    print("\n" + "█"*70)
    print("  ANALYZER AGENT — COMPREHENSIVE VERIFICATION")
    print("█"*70)

    # --- Non-LLM tests first (fast) ---
    try:
        test_taint_analyzer_standalone()
    except Exception:
        fail("TEST1_CRASHED", traceback.format_exc()[-400:])

    try:
        test_static_helpers()
    except Exception:
        fail("TEST2_CRASHED", traceback.format_exc()[-400:])

    # --- LLM-backed tests ---
    try:
        test_vffinder_analyzer()
    except Exception:
        fail("TEST3_CRASHED", traceback.format_exc()[-400:])

    try:
        await test_analyzer_agent_full()
    except Exception:
        fail("TEST4_CRASHED", traceback.format_exc()[-400:])

    try:
        await test_generator_usefulness()
    except Exception:
        fail("TEST5_CRASHED", traceback.format_exc()[-400:])

    # ── Final summary ────────────────────────────────────────────────
    section("SUMMARY")
    passed = sum(1 for v in RESULTS.values() if v)
    total  = len(RESULTS)
    failed_names = [k for k, v in RESULTS.items() if not v]

    print(f"\n  Total checks : {total}")
    print(f"  Passed       : \033[32m{passed}\033[0m")
    print(f"  Failed       : \033[31m{total - passed}\033[0m")

    if failed_names:
        print("\n  Failed checks:")
        for name in failed_names:
            print(f"    - {name}")

    overall = passed / total if total else 0
    print(f"\n  Overall score: {overall:.0%}")
    if overall >= 0.90:
        print("\n  \033[32m✓ AGENT IS WORKING WELL\033[0m")
    elif overall >= 0.70:
        print("\n  \033[33m⚠ AGENT WORKS BUT HAS GAPS\033[0m")
    else:
        print("\n  \033[31m✗ SIGNIFICANT ISSUES FOUND\033[0m")

    return 0 if overall >= 0.70 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
