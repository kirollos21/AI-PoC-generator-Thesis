"""
HTTP sidecar client for setup flows.

Runs each HTTP / WaitForHttp step inside an ephemeral python:3.11-alpine
container on the workflow network. This lets the runner resolve DNS
names of workflow services (e.g. `odoo`, `postgres`) directly, without
relying on host-side port mappings (which only publish the primary).

Why a container per step (not one long-running shell with a stdio
protocol):

- The per-step container launch overhead is ~300-500ms; a 10-step flow
  adds ~5s, which is noise against the 600s setup-flow budget.
- Simpler code + simpler tests — each step is a single subprocess call.
- Stateless between steps (cookie jar + variables live in the host-side
  runner), so no partial-failure recovery headache inside a long runner.

Cookie continuity: the host-side runner threads a `CookieJar` between
calls; each HTTP step is handed the current jar, updates it, and
returns the full post-request jar.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional, Union

import structlog

from src.agents.environment.setup_flow.models import (
    HttpRequest,
    SetupFlowError,
    WaitForHttp,
)


logger = structlog.get_logger()


# Default sidecar image — urllib in stdlib is enough, no pip install needed.
DEFAULT_SIDECAR_IMAGE = "python:3.11-alpine"


@dataclass
class HttpStepResult:
    """In-memory result returned by HttpClient after each step."""

    ok: bool  # expect_status / expect_body_regex matched
    status_code: Optional[int] = None
    body: str = ""  # captured up to _MAX_BODY_BYTES
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)  # full jar after this step
    final_url: Optional[str] = None
    attempts: int = 0
    error_message: Optional[str] = None
    duration_seconds: float = 0.0


# The embedded script that runs inside the sidecar.
#
# Contract: reads a single JSON spec from PROBE_STEP_JSON (yes, reusing
# the env-var name prefix for consistency with the probe), runs the
# step, and prints a single `__STEP_RESULT__<json>` line to stdout.
# The jar is round-tripped as a list of Morsel-ish dicts via PROBE_COOKIE_JAR_JSON.
_HTTP_STEP_SCRIPT = r"""
import json, os, re, socket, sys, time, urllib.request, urllib.error
from http.cookiejar import CookieJar
from http.cookies import SimpleCookie

step = json.loads(os.environ["SETUP_STEP_JSON"])
jar_in = json.loads(os.environ.get("SETUP_COOKIE_JAR_JSON", "[]"))

MAX_BODY = 32 * 1024

def _serialize_jar(jar):
    out = {}
    for c in jar:
        out[c.name] = c.value
    return out

def _inject_cookies_header(headers, jar_dict):
    if jar_dict:
        cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar_dict.items())
        # Only set if caller didn't explicitly provide Cookie.
        low = {k.lower(): k for k in headers}
        if "cookie" not in low:
            headers["Cookie"] = cookie_hdr
    return headers

def _update_jar_from_response(jar_dict, resp_headers):
    # Accept multiple Set-Cookie headers. urllib exposes them via get_all.
    set_cookies = []
    try:
        set_cookies = resp_headers.get_all("Set-Cookie") or []
    except AttributeError:
        sc = resp_headers.get("Set-Cookie")
        if sc:
            set_cookies = [sc]
    for raw in set_cookies:
        sc = SimpleCookie()
        try:
            sc.load(raw)
        except Exception:
            continue
        for name, morsel in sc.items():
            jar_dict[name] = morsel.value
    return jar_dict

def _build_body(step):
    if step.get("body_form") is not None:
        from urllib.parse import urlencode
        return urlencode(step["body_form"]).encode("utf-8"), "application/x-www-form-urlencoded"
    if step.get("body_json") is not None:
        return json.dumps(step["body_json"]).encode("utf-8"), "application/json"
    if step.get("body_raw") is not None:
        return step["body_raw"].encode("utf-8"), None
    return None, None

def _do_request(url, method, headers, body, timeout, follow_redirects):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    if follow_redirects:
        opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler())
    else:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw): return None
        opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(MAX_BODY).decode("utf-8", errors="replace")
            return r.getcode(), body, dict(r.headers.items()), r.headers, r.geturl(), None
    except urllib.error.HTTPError as e:
        try:
            b = e.read(MAX_BODY).decode("utf-8", errors="replace")
        except Exception:
            b = ""
        return e.code, b, dict(e.headers.items()) if e.headers else {}, e.headers, url, None
    except (urllib.error.URLError, socket.timeout) as e:
        return None, "", {}, None, url, f"{type(e).__name__}: {e}"
    except Exception as e:
        return None, "", {}, None, url, f"{type(e).__name__}: {e}"

def _expect_status_ok(got, expect):
    if expect is None:
        if got is None: return False
        return 200 <= got < 400
    if isinstance(expect, list):
        return got in expect
    return got == expect

started = time.time()

kind = step.get("_kind")  # "http_request" or "wait_for_http"
method = step.get("method", "GET").upper()
host = step["host"]
port = step["port"]
path = step.get("path", "/")
url = f"http://{host}:{port}{path}"

headers = dict(step.get("headers") or {})
headers = _inject_cookies_header(headers, dict(jar_in))

body, content_type = _build_body(step)
if body is not None and content_type and not any(k.lower() == "content-type" for k in headers):
    headers["Content-Type"] = content_type

timeout = float(step.get("timeout_seconds", 30.0))
follow_redirects = bool(step.get("follow_redirects", True))
expect_status = step.get("expect_status")
expect_body_regex = step.get("expect_body_regex")

out = {
    "ok": False, "status_code": None, "body": "", "headers": {},
    "cookies": dict(jar_in), "final_url": url, "attempts": 0,
    "error_message": None, "duration_seconds": 0.0,
}

if kind == "wait_for_http":
    poll = float(step.get("poll_interval_seconds", 3.0))
    deadline = started + timeout
    last_code = None
    last_body = ""
    last_err = None
    while time.time() < deadline:
        # TCP pre-check: skip the HTTP request if the port isn't listening yet.
        # This avoids flooding the log with URLError/EAI_AGAIN while the
        # container is still starting, and makes the real blocker obvious.
        tcp_ok = False
        try:
            with socket.create_connection((host, int(port)), timeout=3.0):
                tcp_ok = True
        except OSError:
            pass
        if not tcp_ok:
            time.sleep(poll)
            continue
        out["attempts"] += 1
        code, b, hdrs, raw_headers, final_url, err = _do_request(
            url, method, dict(headers), body, min(10.0, poll + 5.0), follow_redirects
        )
        if err is None:
            last_code, last_body = code, b
            out["final_url"] = final_url
            if raw_headers is not None:
                _update_jar_from_response(out["cookies"], raw_headers)
            status_ok = _expect_status_ok(code, expect_status)
            body_ok = True
            if expect_body_regex:
                try:
                    body_ok = bool(re.search(expect_body_regex, b))
                except re.error:
                    body_ok = False
            if status_ok and body_ok:
                out["ok"] = True
                out["status_code"] = code
                out["body"] = b
                out["headers"] = hdrs
                break
        else:
            last_err = err
        time.sleep(poll)
    if not out["ok"]:
        out["status_code"] = last_code
        out["body"] = last_body
        out["error_message"] = last_err or f"wait_for_http timeout; last_status={last_code}"
else:
    retries = max(0, int(step.get("max_retries", 2)))
    retry_delay = float(step.get("retry_delay_seconds", 2.0))
    attempt = 0
    while True:
        attempt += 1
        out["attempts"] = attempt
        code, b, hdrs, raw_headers, final_url, err = _do_request(
            url, method, dict(headers), body, timeout, follow_redirects
        )
        out["final_url"] = final_url
        if raw_headers is not None:
            _update_jar_from_response(out["cookies"], raw_headers)
        if err is None:
            status_ok = _expect_status_ok(code, expect_status) if expect_status is not None else (200 <= code < 400)
            body_ok = True
            if expect_body_regex:
                try:
                    body_ok = bool(re.search(expect_body_regex, b))
                except re.error:
                    body_ok = False
            if status_ok and body_ok:
                out["ok"] = True
                out["status_code"] = code
                out["body"] = b
                out["headers"] = hdrs
                break
            # Retry on 5xx only; 4xx is a real error (bad credentials, etc.)
            if attempt > retries or (code is not None and code < 500):
                out["status_code"] = code
                out["body"] = b
                out["headers"] = hdrs
                out["error_message"] = (
                    f"status_mismatch: got {code}, expected {expect_status}"
                    + ("; body_regex not matched" if expect_body_regex and not body_ok else "")
                )
                break
        else:
            if attempt > retries:
                out["error_message"] = err
                break
        time.sleep(retry_delay)

out["duration_seconds"] = round(time.time() - started, 3)
print("__STEP_RESULT__" + json.dumps(out), flush=True)
"""


class HttpClient:
    """Host-side wrapper that shells a sidecar container per HTTP step."""

    def __init__(
        self,
        *,
        workflow_network: str,
        image: str = DEFAULT_SIDECAR_IMAGE,
        default_host: Optional[str] = None,
        default_port: Optional[int] = None,
        cookie_jar: Optional[dict[str, str]] = None,
    ):
        self.workflow_network = workflow_network
        self.image = image
        self.default_host = default_host
        self.default_port = default_port
        self.cookie_jar: dict[str, str] = dict(cookie_jar or {})
        self._logger = logger.bind(component="setup_flow_http", network=workflow_network)

    def execute(self, action: Union[HttpRequest, WaitForHttp]) -> HttpStepResult:
        """Run one HTTP-family action. Updates self.cookie_jar in place."""
        step_json = self._build_step_json(action)

        name = f"poc-setup-http-{uuid.uuid4().hex[:8]}"
        cmd = [
            "docker", "run", "--rm",
            "--name", name,
            "--network", self.workflow_network,
            "-e", f"SETUP_STEP_JSON={json.dumps(step_json)}",
            "-e", f"SETUP_COOKIE_JAR_JSON={json.dumps(self.cookie_jar)}",
            "--label", "poc-generator.component=setup_flow",
            self.image,
            "python", "-c", _HTTP_STEP_SCRIPT,
        ]

        # docker run itself has ~400ms overhead; pad the wall budget.
        container_timeout = float(action.timeout_seconds) + 30.0
        started = time.time()

        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=container_timeout
            )
        except subprocess.TimeoutExpired:
            # Best-effort cleanup; tolerate any failure here (including test mocks
            # that raise for every subprocess.run call).
            try:
                subprocess.run(
                    ["docker", "rm", "-f", name],
                    capture_output=True, check=False, timeout=5,
                )
            except Exception:
                pass
            return HttpStepResult(
                ok=False,
                error_message=f"http sidecar timeout after {container_timeout:.0f}s",
                duration_seconds=time.time() - started,
            )
        except Exception as e:
            return HttpStepResult(
                ok=False,
                error_message=f"http sidecar invocation failed: {e}",
                duration_seconds=time.time() - started,
            )

        if "__STEP_RESULT__" not in proc.stdout:
            return HttpStepResult(
                ok=False,
                error_message=(
                    f"http sidecar produced no structured result; "
                    f"rc={proc.returncode}; stderr={proc.stderr[-300:]}"
                ),
                duration_seconds=time.time() - started,
            )

        parsed = self._parse_script_output(proc.stdout)
        if parsed is None:
            return HttpStepResult(
                ok=False,
                error_message="http sidecar: could not parse result line",
                duration_seconds=time.time() - started,
            )

        # Update our cookie jar from the sidecar's post-request state.
        new_jar = parsed.get("cookies") or {}
        if isinstance(new_jar, dict):
            self.cookie_jar = {str(k): str(v) for k, v in new_jar.items()}

        return HttpStepResult(
            ok=bool(parsed.get("ok")),
            status_code=parsed.get("status_code"),
            body=parsed.get("body") or "",
            headers={str(k): str(v) for k, v in (parsed.get("headers") or {}).items()},
            cookies=dict(self.cookie_jar),
            final_url=parsed.get("final_url"),
            attempts=int(parsed.get("attempts") or 0),
            error_message=parsed.get("error_message"),
            duration_seconds=float(parsed.get("duration_seconds") or (time.time() - started)),
        )

    # -------- internal --------

    def _build_step_json(self, action: Union[HttpRequest, WaitForHttp]) -> dict:
        host = action.host or self.default_host
        port = action.port or self.default_port
        if not host or not port:
            raise SetupFlowError(
                "http action missing host/port and runner has no defaults"
            )
        base = {
            "host": host,
            "port": int(port),
            "path": action.path or "/",
            "expect_status": action.expect_status,
            "expect_body_regex": action.expect_body_regex,
            "timeout_seconds": float(action.timeout_seconds),
        }
        if isinstance(action, HttpRequest):
            base.update({
                "_kind": "http_request",
                "method": action.method,
                "headers": dict(action.headers),
                "body_form": action.body_form,
                "body_json": action.body_json,
                "body_raw": action.body_raw,
                "follow_redirects": bool(action.follow_redirects),
                "max_retries": int(action.max_retries),
                "retry_delay_seconds": float(action.retry_delay_seconds),
            })
        else:  # WaitForHttp
            base.update({
                "_kind": "wait_for_http",
                "method": "GET",
                "headers": {},
                "follow_redirects": True,
                "poll_interval_seconds": float(action.poll_interval_seconds),
            })
        return base

    @staticmethod
    def _parse_script_output(stdout: str) -> Optional[dict]:
        marker = "__STEP_RESULT__"
        for line in stdout.splitlines():
            if marker in line:
                payload = line.split(marker, 1)[1].strip()
                try:
                    return json.loads(payload)
                except json.JSONDecodeError:
                    continue
        return None
