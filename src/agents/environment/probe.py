"""
Dynamic readiness probe.

Runs *from a runner container on the workflow network* so the check proves
that the path the real validator/exploit runner will take is working.

Four checks, all derived from CVEEnvIntel.probe_spec:

1. Reachability — TCP connect to service_name:port. Universal.
2. Version — For HTTP/HTTPS, GET matches version regex. For other
   protocols (redis, mongo, ssh, grpc, raw tcp) the version signal comes
   from the host-side config_check (docker exec + regex match on stdout),
   since an HTTP GET against RESP/binary services only returns garbage.
3. Surface — For HTTP, the CVE endpoint returns the expected baseline.
   For non-HTTP, TCP reachability + (optional) config_check is the surface.
4. Config — optional `docker exec` check. Runs host-side because the probe
   container has no Docker socket. Its output pattern also gates the
   version_match signal for non-HTTP services.

Output drives the progress score and becomes the `readiness_proof` on the
handle so downstream refinement has a "known good baseline".
"""

import json
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Optional

import structlog

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    ProbeResult,
    ProbeSpec,
    StrategyName,
)
from src.agents.environment.probe_verdict import LLMProbeVerdict
from src.agents.environment.topology import workflow_container_name

logger = structlog.get_logger()


# The probe runner is a tiny Python script shipped into an ephemeral container
# on the same workflow network as the target. We use python:3.11-alpine which
# is ~50MB and has urllib in stdlib — no pip installs needed.
PROBE_RUNNER_IMAGE = "python:3.11-alpine"
PROBE_SCRIPT = r"""
import json, os, re, socket, sys, time, urllib.request, urllib.error

spec = json.loads(os.environ["PROBE_SPEC_JSON"])
require_version = bool(spec.get("require_version_match"))
protocol = (spec.get("protocol") or "http").lower()
is_http = protocol in ("http", "https")

out = {
    "passed": False,
    "reachability_ok": False,
    "version_ok": False,
    "surface_ok": False,
    "config_ok": True,
    "version_observed": None,
    "surface_status_code": None,
    "raw_response_excerpt": None,
    "error_message": None,
    "probe_duration_seconds": 0.0,
    "version_match_required": require_version,
    "version_match_satisfied": False,
    "protocol": protocol,
}

start = time.time()

def write_out():
    out["probe_duration_seconds"] = round(time.time() - start, 3)
    print("__PROBE_RESULT__" + json.dumps(out), flush=True)

host = spec.get("reachability_host")
port = spec.get("reachability_port")

if not host or not port:
    out["error_message"] = "missing host/port"
    write_out(); sys.exit(0)

# 1. Reachability with retries (container may still be binding). Universal.
deadline = start + 90
reachable = False
last_err = None
while time.time() < deadline:
    try:
        with socket.create_connection((host, int(port)), timeout=5):
            reachable = True
            break
    except OSError as e:
        last_err = str(e)
        time.sleep(2)

out["reachability_ok"] = reachable
if not reachable:
    out["error_message"] = f"TCP connect failed: {last_err}"
    write_out(); sys.exit(0)

if not is_http:
    # Non-HTTP protocol: an HTTP GET against a RESP / binary / SSH /
    # gRPC socket would return garbage or 400 and we'd misreport a
    # healthy target as broken. Trust TCP reachability as the surface
    # signal and let the host-side config_check (run by ProbeRunner)
    # supply the version/surface evidence that needs exec access.
    out["surface_ok"] = True
    # version_ok defaults to "not required". If the CVE demands a
    # version match, only the host-side config_check can satisfy it;
    # ProbeRunner patches version_match_satisfied in post if the
    # config output matches version_check_pattern.
    out["version_ok"] = not require_version
    out["passed"] = out["reachability_ok"] and out["version_ok"] and out["surface_ok"]
    if require_version:
        out["error_message"] = (
            "non-http protocol requires version evidence from config_check_cmd"
        )
    write_out(); sys.exit(0)

def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "poc-env-probe/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), r.read(8192).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(4096).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return e.code, body
    except Exception as e:
        return None, str(e)

# 2. Version check (HTTP only past this point)
vurl = spec.get("version_check_url")
vpat = spec.get("version_check_pattern")
pattern_matched = False
if vurl:
    code, body = http_get(vurl)
    out["version_observed"] = (body or "")[:200]
    if code and 200 <= code < 500:
        if vpat:
            try:
                m = re.search(vpat, body or "", re.IGNORECASE)
                pattern_matched = bool(m)
                out["version_ok"] = pattern_matched
            except re.error:
                # Bad regex from LLM: only honor pass when version match isn't required.
                out["version_ok"] = not require_version
        else:
            out["version_ok"] = not require_version
    else:
        out["version_ok"] = False
        out["error_message"] = f"version check HTTP {code}"
else:
    # No version URL configured — only a free pass when version match isn't required.
    out["version_ok"] = not require_version
    if require_version:
        out["error_message"] = (
            "version match required but probe_spec has no version_check_url"
        )

out["version_match_satisfied"] = pattern_matched

# 3. Surface check
surl = spec.get("surface_check_url")
sexp = spec.get("surface_check_expected_status") or 200
if surl:
    code, body = http_get(surl)
    out["surface_status_code"] = code
    out["raw_response_excerpt"] = (body or "")[:500]
    out["surface_ok"] = bool(code == sexp or (sexp < 500 and code and 200 <= code < 400))
    if not out["surface_ok"]:
        out["error_message"] = (out["error_message"] or "") + f"; surface check HTTP {code} (want {sexp})"
else:
    # If no surface URL, fall back to a root GET on the reachable host:port.
    code, body = http_get(f"http://{host}:{port}/")
    out["surface_status_code"] = code
    out["raw_response_excerpt"] = (body or "")[:500]
    out["surface_ok"] = bool(code is not None and 200 <= code < 500)

out["passed"] = bool(
    out["reachability_ok"] and out["version_ok"] and out["surface_ok"] and out["config_ok"]
)
if require_version and not pattern_matched:
    out["passed"] = False
    if not out.get("error_message"):
        out["error_message"] = (
            "version_check_pattern did not match — generic target rejected "
            "as probable false-ready"
        )
write_out()
"""


class ProbeRunner:
    """
    Run the dynamic probe in an ephemeral container on the workflow network.

    Host-side Docker CLI is used so we don't need to mount the socket.
    """

    def __init__(
        self,
        image: str = PROBE_RUNNER_IMAGE,
        llm_verdict: Optional[LLMProbeVerdict] = None,
    ):
        self.image = image
        self.llm_verdict = llm_verdict or LLMProbeVerdict()
        self.logger = logger.bind(component="env_probe")

    def run(
        self,
        *,
        spec: EnvironmentSpec,
        intel: CVEEnvIntel,
        workflow_network: str,
        timeout_seconds: int = 120,
        budget_llm_call_cb=None,
    ) -> ProbeResult:
        """
        Execute the probe and return a structured result.

        Parameters are pulled from intel.probe_spec, but the primary
        target's service_name/port always override reachability.
        """
        probe_spec = self._build_probe_spec_json(spec=spec, intel=intel)
        started = time.time()

        cmd = [
            "docker", "run", "--rm",
            "--network", workflow_network,
            "-e", f"PROBE_SPEC_JSON={json.dumps(probe_spec)}",
            "--label", "poc-generator.component=probe",
            self.image,
            "python", "-c", PROBE_SCRIPT,
        ]

        self.logger.info(
            "running_probe",
            workflow_network=workflow_network,
            reachability_host=probe_spec.get("reachability_host"),
            reachability_port=probe_spec.get("reachability_port"),
        )

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return ProbeResult(
                passed=False,
                error_message=f"probe timeout after {timeout_seconds}s",
                probe_duration_seconds=time.time() - started,
            )
        except Exception as e:
            return ProbeResult(
                passed=False,
                error_message=f"probe invocation failed: {e}",
                probe_duration_seconds=time.time() - started,
            )

        if proc.returncode != 0 and "__PROBE_RESULT__" not in proc.stdout:
            return ProbeResult(
                passed=False,
                error_message=f"probe exit {proc.returncode}: {proc.stderr[-500:]}",
                probe_duration_seconds=time.time() - started,
            )

        result = self._parse_probe_output(
            proc.stdout, proc.stderr, time.time() - started
        )
        # Host-side config check: runs `docker exec` against the primary
        # container. Skipped on unreachable target (nothing useful to ask)
        # and when no command is configured.
        if result.reachability_ok:
            self._apply_config_check(
                result=result, spec=spec, intel=intel, probe_spec=probe_spec
            )
        # LLM verdict: when reachability is OK but the heuristic decided the
        # surface is unhealthy, ask the LLM to re-judge against the actual
        # response body. The verdict is upgrade-only — it can flip a heuristic
        # FAIL into a PASS but never the other way around.
        if (
            result.reachability_ok
            and not result.passed
            and not result.surface_ok
            and (result.surface_status_code is not None or result.raw_response_excerpt)
        ):
            self._apply_llm_verdict(
                result=result,
                intel=intel,
                probe_spec=probe_spec,
                budget_llm_call_cb=budget_llm_call_cb,
            )
        return result

    # ------ helpers ------

    def _build_probe_spec_json(
        self,
        *,
        spec: EnvironmentSpec,
        intel: CVEEnvIntel,
    ) -> dict:
        host = spec.primary_target.service_name
        port = spec.primary_target.container_port
        probe = intel.probe_spec

        overrides = spec.probe_overrides or {}

        version_url = overrides.get("version_check_url") or probe.version_check_url
        # If the override's pattern is trivial it will be stripped to None by
        # _clean_version_pattern. In that case fall back to the intel pattern
        # so a require_version_match probe isn't guaranteed to fail.
        _override_pat = overrides.get("version_check_pattern")
        version_pat = _override_pat or probe.version_check_pattern
        version_pat_cleaned = _clean_version_pattern(version_pat)
        if version_pat_cleaned is None and _override_pat is not None:
            # Override was present but trivial; try intel's pattern instead.
            version_pat_cleaned = _clean_version_pattern(probe.version_check_pattern)

        surface_url = overrides.get("surface_check_url") or probe.surface_check_url
        surface_status = (
            overrides.get("surface_check_expected_status")
            or probe.surface_check_expected_status
        )

        # Protocol: surface -> primary_target -> default http. Sanitized so
        # anything unrecognizable doesn't crash the in-script branch.
        protocol = _normalize_protocol(
            overrides.get("protocol")
            or intel.vuln_surface.protocol
            or spec.primary_target.protocol
        )

        out = {
            "reachability_host": host,
            "reachability_port": port,
            "protocol": protocol,
            "version_check_url": _resolve_url(version_url, host, port),
            "version_check_pattern": version_pat_cleaned,
            "surface_check_url": _resolve_url(surface_url, host, port),
            "surface_check_expected_status": surface_status,
            # Strategies that can synthesize a generic/decoy service must prove
            # the vulnerable component is actually running; vulhub is trusted
            # (its compose files are curated) so a matching pattern is optional.
            "require_version_match": _strategy_requires_version_match(
                spec.strategy, intel
            ),
        }
        return out

    def _apply_config_check(
        self,
        *,
        result: ProbeResult,
        spec: EnvironmentSpec,
        intel: CVEEnvIntel,
        probe_spec: dict,
    ) -> None:
        """
        Host-side `docker exec` check. Mutates `result` in place:

        - config_ok / config output captured in raw_response_excerpt fallback
        - version_match_satisfied populated for non-HTTP protocols when
          the expected pattern matches stdout (HTTP has already done this
          inside the script)
        - passed downgraded if config is required but failed

        Skipped silently when no cmd is configured.
        """
        overrides = spec.probe_overrides or {}
        cmd = overrides.get("config_check_cmd") or intel.probe_spec.config_check_cmd
        expected = (
            overrides.get("config_check_expected_output")
            or intel.probe_spec.config_check_expected_output
        )
        # Non-HTTP + required-version: fall back to the HTTP version
        # pattern as the match target, since that's the only hint intel
        # has for "is this the vulnerable build".
        protocol = probe_spec.get("protocol") or "http"
        is_http = protocol in ("http", "https")
        version_pat = probe_spec.get("version_check_pattern")
        if not is_http and not expected and version_pat:
            expected = version_pat

        if not cmd:
            return

        container = workflow_container_name(spec.workflow_id, spec.primary_target.service_name)
        exec_cmd = ["docker", "exec", container] + list(cmd)
        try:
            proc = subprocess.run(
                exec_cmd, capture_output=True, text=True, timeout=20
            )
            stdout = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired:
            result.config_ok = False
            result.error_message = (
                (result.error_message or "") + "; config_check timeout"
            ).lstrip("; ")
            result.passed = False
            return
        except Exception as e:
            result.config_ok = False
            result.error_message = (
                (result.error_message or "") + f"; config_check error: {e}"
            ).lstrip("; ")
            result.passed = False
            return

        # Record a tail for refinement context; don't clobber HTTP surface
        # body when it was already set.
        if not result.raw_response_excerpt:
            result.raw_response_excerpt = stdout[:500]

        if expected:
            try:
                matched = bool(re.search(expected, stdout, re.IGNORECASE))
            except re.error:
                matched = False
            result.config_ok = matched
            # For non-HTTP, the config match IS the version signal.
            if not is_http and result.version_match_required:
                result.version_match_satisfied = matched
                result.version_ok = matched
            if not matched:
                result.error_message = (
                    (result.error_message or "")
                    + f"; config_check stdout did not match {expected!r}"
                ).lstrip("; ")
        else:
            # No expected pattern — successful exec with 0 return is enough.
            result.config_ok = proc.returncode == 0
            # Non-HTTP + required version but no pattern: unchanged. Not
            # enough evidence; require_version stays blocking.

        # Final passed status: recompute with updated flags.
        result.passed = bool(
            result.reachability_ok
            and result.version_ok
            and result.surface_ok
            and result.config_ok
        )
        if result.version_match_required and not result.version_match_satisfied:
            result.passed = False

    def _apply_llm_verdict(
        self,
        *,
        result: ProbeResult,
        intel: CVEEnvIntel,
        probe_spec: dict,
        budget_llm_call_cb,
    ) -> None:
        """Re-judge a heuristic FAIL via the LLM and upgrade if confident.

        Only runs when the heuristic decided the surface was unhealthy but
        we have evidence (status code / body) that the LLM can read. We
        only upgrade — never downgrade — to keep the safety contract
        (heuristic PASS means real PASS) and bound the cost.
        """
        if self.llm_verdict is None:
            return
        # version_match_required cases (synth/source_build) need explicit
        # proof of the vulnerable component; the LLM can be fooled by a
        # generic landing page so we don't let it override that gate.
        if result.version_match_required and not result.version_match_satisfied:
            return
        try:
            verdict = self.llm_verdict.judge(
                cve_id=intel.cve_id,
                intel=intel,
                result=result,
                probe_spec=probe_spec,
                budget_llm_call_cb=budget_llm_call_cb,
            )
        except Exception as e:
            self.logger.warning("llm_verdict_invocation_failed", error=str(e))
            return
        if verdict is None or not verdict.healthy:
            return
        # Only trust strong verdicts; weak confidence can paper over real
        # broken environments.
        if verdict.confidence < 0.6:
            self.logger.info(
                "llm_verdict_low_confidence_ignored",
                confidence=verdict.confidence,
                reason=verdict.reason[:120],
            )
            return
        prior_error = result.error_message or ""
        result.surface_ok = True
        result.passed = bool(
            result.reachability_ok
            and result.version_ok
            and result.surface_ok
            and result.config_ok
        )
        if result.version_match_required and not result.version_match_satisfied:
            result.passed = False
        # Annotate the error_message so downstream logs / handles record
        # that the upgrade happened and why.
        upgrade_note = f"surface upgraded by LLM verdict: {verdict.reason[:160]}"
        result.error_message = (
            f"{upgrade_note} | prior: {prior_error[:200]}"
            if prior_error else upgrade_note
        )

    def _parse_probe_output(
        self,
        stdout: str,
        stderr: str,
        duration: float,
    ) -> ProbeResult:
        for line in stdout.splitlines():
            marker = "__PROBE_RESULT__"
            if marker in line:
                try:
                    data = json.loads(line.split(marker, 1)[1].strip())
                    return ProbeResult(
                        passed=bool(data.get("passed")),
                        reachability_ok=bool(data.get("reachability_ok")),
                        version_ok=bool(data.get("version_ok")),
                        surface_ok=bool(data.get("surface_ok")),
                        config_ok=bool(data.get("config_ok", True)),
                        version_observed=data.get("version_observed"),
                        surface_status_code=data.get("surface_status_code"),
                        raw_response_excerpt=data.get("raw_response_excerpt"),
                        error_message=data.get("error_message"),
                        probe_duration_seconds=float(
                            data.get("probe_duration_seconds", duration)
                        ),
                        version_match_required=bool(data.get("version_match_required")),
                        version_match_satisfied=bool(data.get("version_match_satisfied")),
                    )
                except json.JSONDecodeError:
                    continue
        return ProbeResult(
            passed=False,
            error_message=f"probe produced no structured result; stderr={stderr[-300:]}",
            probe_duration_seconds=duration,
        )


_PROTOCOL_ALIASES = {
    "http": "http", "https": "https",
    "tcp": "tcp", "raw_tcp": "tcp", "raw-tcp": "tcp",
    "redis": "tcp", "resp": "tcp",
    "memcached": "tcp", "memcache": "tcp",
    "mongo": "tcp", "mongodb": "tcp",
    "mysql": "tcp", "postgres": "tcp", "postgresql": "tcp", "sql": "tcp",
    "ssh": "tcp", "ftp": "tcp", "smtp": "tcp", "ldap": "tcp",
    "grpc": "grpc",
    "amqp": "tcp", "mqtt": "tcp",
}


def _normalize_protocol(raw: Optional[str]) -> str:
    """
    Map free-form intel protocol strings to one of {http, https, tcp, grpc}.

    The intel LLM frequently picks the application name (`redis`, `mongodb`,
    `mysql`) instead of a protocol. Collapsing those into `tcp` lets the
    probe branch correctly: TCP-reachability + docker-exec config check,
    not HTTP GET.
    """
    if not raw:
        return "http"
    key = raw.strip().lower()
    return _PROTOCOL_ALIASES.get(key, "tcp" if key else "http")


_TRIVIAL_VERSION_PATTERNS = {
    "", ".*", ".+", ".", "*", ".*.*", "(.|\\s)*", "[\\s\\S]*",
}


def _clean_version_pattern(pattern: Optional[str]) -> Optional[str]:
    """
    Strip patterns that match everything — they provide zero signal and
    would trivially "satisfy" a required version match.
    """
    if not pattern:
        return None
    stripped = pattern.strip()
    if stripped in _TRIVIAL_VERSION_PATTERNS:
        return None
    return pattern


def _strategy_requires_version_match(
    strategy: StrategyName, intel: CVEEnvIntel
) -> bool:
    """
    Return True when the probe must refuse to declare readiness solely on
    reachability + surface. Synth strategies can easily produce a generic
    service that passes a plain HTTP 200 check without hosting the vulnerable
    component; registry images for low-confidence intel have the same risk.
    """
    if strategy in (StrategyName.LLM_SYNTH, StrategyName.SOURCE_BUILD):
        return True
    if strategy == StrategyName.REGISTRY_IMAGE and (intel.confidence or 0.0) < 0.7:
        return True
    return False


def _resolve_url(maybe_url: Optional[str], host: str, port: int) -> Optional[str]:
    """
    Accept absolute URLs or path fragments and produce an absolute URL.

    The LLM sometimes emits "/api/v1/users" instead of a full URL. Rewrite
    path-only strings against the workflow-network service.
    """
    if not maybe_url:
        return None
    s = maybe_url.strip()
    if s.startswith("http://") or s.startswith("https://"):
        # Replace any 'localhost' or '127.0.0.1' with the service name, since
        # inside a container those point at itself, not the target.
        for bad in ("http://localhost", "http://127.0.0.1", "https://localhost", "https://127.0.0.1"):
            if s.startswith(bad):
                # Preserve the port if the LLM emitted one.
                tail = s[len(bad):]
                # If bad URL has no port, add ours.
                if tail.startswith(":"):
                    return f"http://{host}{tail}"
                return f"http://{host}:{port}{tail}"
        return s
    if s.startswith("/"):
        return f"http://{host}:{port}{s}"
    return f"http://{host}:{port}/{s}"
