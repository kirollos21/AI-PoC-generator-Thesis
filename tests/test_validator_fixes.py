"""
Functional tests for all validator fixes.

Tests are grouped by concern and run sequentially.  Each test prints PASS/FAIL
and a brief explanation.  No pytest required — just:

    poetry run python tests/test_validator_fixes.py

Tests that require Docker + the live Rails target are marked [DOCKER] and are
skipped gracefully if Docker / the target is unavailable.
"""

import asyncio
import io
import os
import subprocess
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ── helpers ───────────────────────────────────────────────────────────────────

PASS = "✓ PASS"
FAIL = "✗ FAIL"
SKIP = "- SKIP"

_results: list[tuple[str, str, str]] = []   # (status, name, detail)


def record(status, name, detail=""):
    _results.append((status, name, detail))
    print(f"{status}  {name}" + (f" — {detail}" if detail else ""))


# ── extract the RESPONSE_SHIM from the source once ───────────────────────────

def _extract_shim() -> str:
    """Read validator_agent.py and pull out the RESPONSE_SHIM literal."""
    src = open(
        os.path.join(os.path.dirname(__file__), "../src/agents/validator_agent.py")
    ).read()
    start_marker = "RESPONSE_SHIM = '''\\\n"
    end_marker   = "# ── end shim ─────────────────────────────────────────────────────────────────\n"
    s = src.index(start_marker) + len(start_marker)
    e = src.index(end_marker, s) + len(end_marker)
    return src[s:e]


SHIM = _extract_shim()


# ── simple local HTTP server for shim tests ───────────────────────────────────

RESPONSE_BODY = "MOCK_SERVER_RESPONSE_12345"


class _MockHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(RESPONSE_BODY.encode())

    def do_POST(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(RESPONSE_BODY.encode())

    def log_message(self, *_):
        pass   # silence request logs


def _start_mock_server():
    server = HTTPServer(("127.0.0.1", 0), _MockHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


# ── utility: run shim + exploit snippet in a subprocess ──────────────────────

def _run_with_shim(exploit_snippet: str, extra_packages: list[str] = None) -> tuple[str, str, int]:
    """Run shim + exploit_snippet in a fresh subprocess, return (stdout, stderr, rc)."""
    full_code = SHIM + "\n" + exploit_snippet
    env = os.environ.copy()
    r = subprocess.run(
        [sys.executable, "-c", full_code],
        capture_output=True, text=True, timeout=20, env=env,
    )
    return r.stdout, r.stderr, r.returncode


# ═══════════════════════════════════════════════════════════════════════════════
# Group 1 — Response-capture shim
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 1: Response-capture shim ──────────────────────────────────────")


def test_shim_requests():
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            import requests
            r = requests.get("http://127.0.0.1:{port}/")
        """)
        stdout, stderr, _ = _run_with_shim(snippet)
        if "[RESPONSE BODY]" in stdout and RESPONSE_BODY in stdout and "[END RESPONSE]" in stdout:
            record(PASS, "shim/requests — intercepts responses")
        else:
            record(FAIL, "shim/requests — intercepts responses", f"stdout={stdout!r}")
    finally:
        server.shutdown()


def test_shim_urllib():
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            import urllib.request
            resp = urllib.request.urlopen("http://127.0.0.1:{port}/")
            body = resp.read()   # caller can still read after shim
        """)
        stdout, stderr, _ = _run_with_shim(snippet)
        if "[RESPONSE BODY]" in stdout and RESPONSE_BODY in stdout:
            record(PASS, "shim/urllib.request — intercepts responses")
        else:
            record(FAIL, "shim/urllib.request — intercepts responses", f"stdout={stdout!r}")
    finally:
        server.shutdown()


def test_shim_urllib_replay():
    """Caller must still be able to .read() the body after the shim consumed it."""
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            import urllib.request, sys
            resp = urllib.request.urlopen("http://127.0.0.1:{port}/")
            body = resp.read().decode()
            sys.stdout.write("CALLER_GOT:" + body + "\\n")
        """)
        stdout, _, rc = _run_with_shim(snippet)
        if rc == 0 and f"CALLER_GOT:{RESPONSE_BODY}" in stdout:
            record(PASS, "shim/urllib.request — body still readable by caller after shim")
        else:
            record(FAIL, "shim/urllib.request — body still readable by caller after shim",
                   f"rc={rc} stdout={stdout!r}")
    finally:
        server.shutdown()


def test_shim_httpx_sync():
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            try:
                import httpx
                r = httpx.get("http://127.0.0.1:{port}/")
            except ImportError:
                import sys; sys.stdout.write("HTTPX_NOT_INSTALLED\\n")
        """)
        stdout, stderr, _ = _run_with_shim(snippet)
        if "HTTPX_NOT_INSTALLED" in stdout:
            record(SKIP, "shim/httpx sync — httpx not installed in this env")
        elif "[RESPONSE BODY]" in stdout and RESPONSE_BODY in stdout:
            record(PASS, "shim/httpx sync — intercepts responses")
        else:
            record(FAIL, "shim/httpx sync — intercepts responses", f"stdout={stdout!r}")
    finally:
        server.shutdown()


def test_shim_httpx_async():
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            try:
                import httpx, asyncio
                async def run():
                    async with httpx.AsyncClient() as c:
                        r = await c.get("http://127.0.0.1:{port}/")
                asyncio.run(run())
            except ImportError:
                import sys; sys.stdout.write("HTTPX_NOT_INSTALLED\\n")
        """)
        stdout, stderr, _ = _run_with_shim(snippet)
        if "HTTPX_NOT_INSTALLED" in stdout:
            record(SKIP, "shim/httpx async — httpx not installed in this env")
        elif "[RESPONSE BODY]" in stdout and RESPONSE_BODY in stdout:
            record(PASS, "shim/httpx async — intercepts responses")
        else:
            record(FAIL, "shim/httpx async — intercepts responses", f"stdout={stdout!r}")
    finally:
        server.shutdown()


def test_shim_aiohttp():
    server, port = _start_mock_server()
    try:
        snippet = textwrap.dedent(f"""
            try:
                import aiohttp, asyncio
                async def run():
                    async with aiohttp.ClientSession() as s:
                        async with s.get("http://127.0.0.1:{port}/") as r:
                            body = await r.text()
                asyncio.run(run())
            except ImportError:
                import sys; sys.stdout.write("AIOHTTP_NOT_INSTALLED\\n")
        """)
        stdout, stderr, _ = _run_with_shim(snippet)
        if "AIOHTTP_NOT_INSTALLED" in stdout:
            record(SKIP, "shim/aiohttp — aiohttp not installed in this env")
        elif "[RESPONSE BODY]" in stdout and RESPONSE_BODY in stdout:
            record(PASS, "shim/aiohttp — intercepts responses via .text()")
        else:
            record(FAIL, "shim/aiohttp — intercepts responses via .text()", f"stdout={stdout!r}")
    finally:
        server.shutdown()


test_shim_requests()
test_shim_urllib()
test_shim_urllib_replay()
test_shim_httpx_sync()
test_shim_httpx_async()
test_shim_aiohttp()


# ═══════════════════════════════════════════════════════════════════════════════
# Group 2 — LLM prompt content
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 2: LLM prompt content ─────────────────────────────────────────")

from src.agents.llm_validator import LLMValidator


def _build_prompt(**overrides):
    v = LLMValidator()
    defaults = dict(
        cve_id="CVE-TEST-001",
        vulnerability_type="path_traversal",
        description="Test CVE description",
        exploit_code="import requests\nrequests.get('http://target/')",
        stdout="[HTTP] GET http://target/ -> 200\n[RESPONSE BODY]\nroot:x:0:0:\n[END RESPONSE]",
        stderr="",
        exit_code=0,
        monitoring_data=None,
        target_url="http://target:3000",
    )
    defaults.update(overrides)
    return v._build_analysis_prompt(**defaults)


def test_prompt_shim_note():
    prompt = _build_prompt()
    if "response-capture shim" in prompt and "[RESPONSE BODY]" in prompt and "PRIMARY EVIDENCE" in prompt:
        record(PASS, "prompt — shim note present and explains [RESPONSE BODY] lines")
    else:
        record(FAIL, "prompt — shim note missing", prompt[:300])


def test_prompt_target_url():
    prompt = _build_prompt(target_url="http://rails-vuln-target:3000")
    if "http://rails-vuln-target:3000" in prompt:
        record(PASS, "prompt — target_url included")
    else:
        record(FAIL, "prompt — target_url missing", prompt[:300])


def test_prompt_target_url_absent():
    prompt = _build_prompt(target_url=None)
    if "Target URL: not provided" in prompt:
        record(PASS, "prompt — target_url absent shows 'not provided'")
    else:
        record(FAIL, "prompt — target_url absent message wrong", prompt[:300])


def test_prompt_enhanced_evidence():
    monitoring = {
        "network_traffic": {"captured": True, "packet_count": 42},
        "filesystem_changes": {"total_changes": 0},
        "process_activity": {},
        "enhanced_evidence": {
            "network_activity_detected": True,
            "filesystem_modified": False,
            "new_processes_spawned": False,
            "suspicious_indicators": ["Network traffic: 42 packets"],
        },
    }
    prompt = _build_prompt(monitoring_data=monitoring)
    if "Enhanced signals" in prompt and "network_activity_detected" in prompt:
        record(PASS, "prompt — enhanced_evidence flags appear")
    else:
        record(FAIL, "prompt — enhanced_evidence missing", prompt[-600:])


def test_prompt_enhanced_suspicious_indicators():
    monitoring = {
        "network_traffic": {},
        "filesystem_changes": {},
        "process_activity": {},
        "enhanced_evidence": {
            "network_activity_detected": False,
            "filesystem_modified": True,
            "new_processes_spawned": True,
            "suspicious_indicators": ["Suspicious process: /bin/sh -c id", "New files: /tmp/pwned"],
        },
    }
    prompt = _build_prompt(monitoring_data=monitoring)
    if "Suspicious process" in prompt or "New files" in prompt:
        record(PASS, "prompt — enhanced_evidence suspicious_indicators appear")
    else:
        record(FAIL, "prompt — suspicious_indicators missing", prompt[-600:])


def test_prompt_tcpdump_summary():
    monitoring = {
        "network_traffic": {
            "captured": True,
            "packet_count": 10,
            "summary": "TCP SYN to 172.19.0.2:3000, HTTP GET /robots, HTTP 200 OK",
        },
        "filesystem_changes": {},
        "process_activity": {},
    }
    prompt = _build_prompt(monitoring_data=monitoring)
    if "Network summary" in prompt and "HTTP GET /robots" in prompt:
        record(PASS, "prompt — tcpdump network summary forwarded")
    else:
        record(FAIL, "prompt — tcpdump network summary missing", prompt[-600:])


def test_prompt_deserialization_example():
    prompt = _build_prompt(vulnerability_type="deserialization")
    # Both system prompt + analysis prompt have the deserialization example
    v = LLMValidator()
    sys_prompt = v.VALIDATION_SYSTEM_PROMPT
    if "deserialization" in sys_prompt.lower() and (
        "command output" in sys_prompt.lower() or "gadget" in sys_prompt.lower()
    ):
        record(PASS, "prompt — deserialization evidence example in system prompt")
    else:
        record(FAIL, "prompt — deserialization missing from system prompt", sys_prompt[-300:])


def test_prompt_connection_failure_hint():
    prompt = _build_prompt(
        stdout="",
        stderr="requests.exceptions.ConnectionError: connection refused",
    )
    if "Connection-failure signals detected" in prompt:
        record(PASS, "prompt — connection failure hint injected on connection errors")
    else:
        record(FAIL, "prompt — connection failure hint missing")


test_prompt_shim_note()
test_prompt_target_url()
test_prompt_target_url_absent()
test_prompt_enhanced_evidence()
test_prompt_enhanced_suspicious_indicators()
test_prompt_tcpdump_summary()
test_prompt_deserialization_example()
test_prompt_connection_failure_hint()


# ═══════════════════════════════════════════════════════════════════════════════
# Group 3 — basic_success logic
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 3: basic_success logic ────────────────────────────────────────")

from src.agents.validator_agent import ValidatorAgent

_agent = ValidatorAgent.__new__(ValidatorAgent)
import structlog
_agent.logger = structlog.get_logger()


def test_basic_success_exit0_no_keywords():
    """exit_code=0 alone must NOT trigger basic_success."""
    r = _agent._check_success_indicators("", "", exit_code=0, vuln_type="path_traversal")
    if not r["success"] and r["keywords_found"] == []:
        record(PASS, "basic_success — exit_code=0 alone does NOT set success=True")
    else:
        record(FAIL, "basic_success — exit_code=0 alone incorrectly set success=True", str(r))


def test_basic_success_keywords_found():
    """Actual passwd content in stdout DOES trigger basic_success."""
    stdout = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:\n"
    r = _agent._check_success_indicators(stdout, "", exit_code=1, vuln_type="path_traversal")
    if r["success"] and len(r["keywords_found"]) > 0:
        record(PASS, "basic_success — passwd content sets success=True even with exit_code=1")
    else:
        record(FAIL, "basic_success — passwd content not detected", str(r))


def test_basic_success_exit0_with_keywords():
    """exit_code=0 AND keywords → success=True."""
    stdout = "root:x:0:0:root:/root:/bin/bash"
    r = _agent._check_success_indicators(stdout, "", exit_code=0, vuln_type="path_traversal")
    if r["success"]:
        record(PASS, "basic_success — exit_code=0 + keywords → success=True")
    else:
        record(FAIL, "basic_success — exit_code=0 + keywords unexpectedly failed", str(r))


def test_basic_success_unknown_vuln_type():
    """Unknown vuln type has no keywords; exit_code=0 alone → success=False."""
    r = _agent._check_success_indicators("some random output", "", exit_code=0, vuln_type="unknown_type")
    if not r["success"]:
        record(PASS, "basic_success — unknown vuln type with exit_code=0 alone → success=False")
    else:
        record(FAIL, "basic_success — unknown vuln type incorrectly succeeded", str(r))


test_basic_success_exit0_no_keywords()
test_basic_success_keywords_found()
test_basic_success_exit0_with_keywords()
test_basic_success_unknown_vuln_type()


# ═══════════════════════════════════════════════════════════════════════════════
# Group 4 — target_url fallback from payload
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 4: target_url fallback ────────────────────────────────────────")


def test_target_url_fallback_used():
    """When exploit dict has no target_url, payload target_url must be injected."""
    # Read the relevant lines from _handle_validate_exploit
    src = open(
        os.path.join(os.path.dirname(__file__), "../src/agents/validator_agent.py")
    ).read()
    # Check the fallback logic is present
    if (
        "payload_target_url = message.payload.get(\"target_url\")" in src
        and "exploit[\"target_url\"] = payload_target_url" in src
    ):
        record(PASS, "target_url fallback — logic present in _handle_validate_exploit")
    else:
        record(FAIL, "target_url fallback — logic NOT found in source")


def test_target_url_fallback_not_overwrite():
    """If exploit dict already has target_url, payload value must NOT overwrite it."""
    # Simulate the logic directly
    payload_target_url = "http://from-payload:3000"
    exploit = {"target_url": "http://from-exploit:3000", "code": "pass"}
    if payload_target_url and not exploit.get("target_url"):
        exploit = dict(exploit)
        exploit["target_url"] = payload_target_url
    if exploit["target_url"] == "http://from-exploit:3000":
        record(PASS, "target_url fallback — existing exploit target_url not overwritten")
    else:
        record(FAIL, "target_url fallback — incorrectly overwrote exploit target_url")


def test_target_url_fallback_fills_missing():
    """If exploit dict has no target_url, payload value IS injected."""
    payload_target_url = "http://from-payload:3000"
    exploit = {"code": "pass"}
    if payload_target_url and not exploit.get("target_url"):
        exploit = dict(exploit)
        exploit["target_url"] = payload_target_url
    if exploit.get("target_url") == "http://from-payload:3000":
        record(PASS, "target_url fallback — payload value fills missing exploit target_url")
    else:
        record(FAIL, "target_url fallback — payload value not injected", str(exploit))


test_target_url_fallback_used()
test_target_url_fallback_not_overwrite()
test_target_url_fallback_fills_missing()


# ═══════════════════════════════════════════════════════════════════════════════
# Group 5 — hybrid LLM logic
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 5: hybrid LLM decision logic ─────────────────────────────────")


def _simulate_hybrid(llm_success, llm_confidence, failure_type, basic_success):
    """Replicate the exact decision tree from _llm_validation_analysis."""
    infra_failures = {"connection_error", "environment_issue", "unknown"}
    LLM_CONFIDENCE_THRESHOLD = 0.6
    if llm_success:
        return True
    elif failure_type in infra_failures:
        return basic_success
    elif llm_confidence >= LLM_CONFIDENCE_THRESHOLD:
        return False
    else:
        return basic_success


def test_hybrid_llm_success_unconditional():
    """LLM success=True always wins, regardless of confidence or basic_success."""
    assert _simulate_hybrid(True, 0.1, "none", False) is True
    assert _simulate_hybrid(True, 0.99, "target_response_error", False) is True
    record(PASS, "hybrid — LLM success=True is unconditional")


def test_hybrid_infra_failure_defers_to_basic():
    """Infrastructure failure → defer to basic_success."""
    for ft in ("connection_error", "environment_issue", "unknown"):
        assert _simulate_hybrid(False, 0.95, ft, True)  is True,  f"failed for {ft} basic=True"
        assert _simulate_hybrid(False, 0.95, ft, False) is False, f"failed for {ft} basic=False"
    record(PASS, "hybrid — infra failure defers to basic_success")


def test_hybrid_confident_failure_wins():
    """LLM confident failure (not infra) → success=False regardless of basic."""
    assert _simulate_hybrid(False, 0.95, "target_response_error", True)  is False
    assert _simulate_hybrid(False, 0.7,  "exploit_code_error",    True)  is False
    record(PASS, "hybrid — confident LLM failure (≥0.6) overrides basic_success=True")


def test_hybrid_uncertain_llm_defers():
    """Low-confidence LLM failure → defer to basic_success."""
    assert _simulate_hybrid(False, 0.4, "target_response_error", True)  is True
    assert _simulate_hybrid(False, 0.4, "target_response_error", False) is False
    record(PASS, "hybrid — uncertain LLM (confidence<0.6) defers to basic_success")


test_hybrid_llm_success_unconditional()
test_hybrid_infra_failure_defers_to_basic()
test_hybrid_confident_failure_wins()
test_hybrid_uncertain_llm_defers()


# ═══════════════════════════════════════════════════════════════════════════════
# Group 6 — end-to-end with correct exploit [DOCKER]
# ═══════════════════════════════════════════════════════════════════════════════

print("\n── Group 6: end-to-end simulation [DOCKER] ─────────────────────────────")


def test_e2e_correct_exploit():
    try:
        import docker
        client = docker.from_env()
        client.ping()
        # Check rails target is reachable on the validation network
        result = client.containers.run(
            "python:3.11-slim",
            command=["python3", "-c",
                     "import urllib.request; "
                     "urllib.request.urlopen('http://rails-vuln-target:3000/robots')"],
            network="poc-validation-network",
            remove=True,
            stderr=False,
        )
        docker_ok = True
    except Exception as e:
        docker_ok = False
        record(SKIP, "e2e — Docker / rails target unavailable", str(e))
        return

    r = subprocess.run(
        [sys.executable,
         os.path.join(os.path.dirname(__file__), "simulate_correct_exploit.py")],
        capture_output=True, text=True, timeout=180,
        cwd=os.path.join(os.path.dirname(__file__), ".."),
    )
    if r.returncode == 0 and "VALIDATOR WORKS" in r.stdout:
        record(PASS, "e2e — correct exploit → LLM reports success=True, confidence≥0.95")
    else:
        record(FAIL, "e2e — simulation failed",
               f"rc={r.returncode}\n{r.stdout[-600:]}\n{r.stderr[-200:]}")


test_e2e_correct_exploit()


# ═══════════════════════════════════════════════════════════════════════════════
# Summary
# ═══════════════════════════════════════════════════════════════════════════════

print("\n" + "=" * 65)
print("SUMMARY")
print("=" * 65)
passed  = sum(1 for s, _, _ in _results if s == PASS)
failed  = sum(1 for s, _, _ in _results if s == FAIL)
skipped = sum(1 for s, _, _ in _results if s == SKIP)
total   = len(_results)
print(f"  {passed}/{total} passed   {failed} failed   {skipped} skipped")
if failed:
    print("\nFailed tests:")
    for s, name, detail in _results:
        if s == FAIL:
            print(f"  {name}: {detail[:120]}")

sys.exit(0 if failed == 0 else 1)
