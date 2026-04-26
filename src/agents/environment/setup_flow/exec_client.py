"""
Host-side `docker exec` client for setup flows.

Keeps the blast radius small:

- The target service name is verified against an explicit `allowed_services`
  set (typically the compose's parsed service list) *before* shelling out.
- The workflow-scoped container name is derived via `workflow_container_name`;
  arbitrary container names can't be injected.
- argv is always passed as a list to subprocess.run — no shell evaluation
  unless the caller explicitly placed `sh -c` in cmd[0:2].
- `expect_stdout_regex` is a re.search, never eval'd.

Polling (for WaitForExec) is in-process: run, check, sleep, repeat. That
avoids spinning up a watchdog container per step.
"""

from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

import structlog

from src.agents.environment.setup_flow.models import (
    DockerExec,
    SetupFlowError,
    WaitForExec,
    WriteFile,
)
from src.agents.environment.topology import workflow_container_name


logger = structlog.get_logger()


@dataclass
class ExecStepResult:
    """In-memory result returned by ExecClient after each step."""

    ok: bool
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    attempts: int = 0
    duration_seconds: float = 0.0
    error_message: Optional[str] = None


_MAX_CAPTURE_BYTES = 32 * 1024


class ExecClient:
    """Host-side docker exec runner with service whitelist."""

    def __init__(
        self,
        *,
        workflow_id: str,
        allowed_services: set[str],
    ):
        if not allowed_services:
            raise SetupFlowError("exec client requires a non-empty allowed_services set")
        self.workflow_id = workflow_id
        self.allowed_services = set(allowed_services)
        self._logger = logger.bind(component="setup_flow_exec", workflow_id=workflow_id)

    def execute_once(self, action: DockerExec) -> ExecStepResult:
        """Run a single docker exec and check expectations."""
        self._assert_service(action.service)
        argv = self._build_argv(
            service=action.service,
            cmd=action.cmd,
            env=action.env,
            workdir=action.workdir,
            user=action.user,
        )
        started = time.time()
        try:
            proc = subprocess.run(
                argv,
                capture_output=True, text=True,
                timeout=float(action.timeout_seconds),
            )
        except subprocess.TimeoutExpired:
            return ExecStepResult(
                ok=False, attempts=1,
                duration_seconds=time.time() - started,
                error_message=f"docker exec timeout after {action.timeout_seconds:.0f}s",
            )
        except Exception as e:
            return ExecStepResult(
                ok=False, attempts=1,
                duration_seconds=time.time() - started,
                error_message=f"docker exec invocation failed: {e}",
            )

        stdout = (proc.stdout or "")[:_MAX_CAPTURE_BYTES]
        stderr = (proc.stderr or "")[:_MAX_CAPTURE_BYTES]
        ok, msg = self._check_expectations(
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            expect_exit_code=action.expect_exit_code,
            expect_stdout_regex=action.expect_stdout_regex,
        )
        return ExecStepResult(
            ok=ok,
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            attempts=1,
            duration_seconds=time.time() - started,
            error_message=msg if not ok else None,
        )

    def wait_for(self, action: WaitForExec) -> ExecStepResult:
        """Poll `docker exec` until expectations match or timeout."""
        self._assert_service(action.service)
        deadline = time.time() + float(action.timeout_seconds)
        poll = max(0.5, float(action.poll_interval_seconds))
        last: Optional[ExecStepResult] = None
        attempts = 0

        while time.time() < deadline:
            attempts += 1
            single = DockerExec(
                service=action.service,
                cmd=list(action.cmd),
                timeout_seconds=min(30.0, float(action.timeout_seconds)),
                expect_exit_code=action.expect_exit_code,
                expect_stdout_regex=action.expect_stdout_regex,
            )
            r = self.execute_once(single)
            r.attempts = attempts
            last = r
            if r.ok:
                return r
            time.sleep(poll)

        if last is None:
            return ExecStepResult(
                ok=False, attempts=attempts,
                error_message=f"wait_for_exec timeout after {action.timeout_seconds:.0f}s",
            )
        last.ok = False
        last.error_message = (
            f"wait_for_exec timeout after {action.timeout_seconds:.0f}s; "
            f"last error: {last.error_message or 'unmatched expectations'}"
        )
        return last

    def write_file(self, action: WriteFile) -> ExecStepResult:
        """Write `action.content` into `action.path` inside the service container.

        Pipes content through stdin to `sh -c 'cat > <path>'` so no temp
        file is created on the host. The parent directory must already exist.
        """
        self._assert_service(action.service)
        container = workflow_container_name(self.workflow_id, action.service)
        argv = ["docker", "exec", "-i", container, "sh", "-c", f"cat > {action.path}"]
        started = time.time()
        try:
            proc = subprocess.run(
                argv,
                input=action.content,
                capture_output=True,
                text=True,
                timeout=float(action.timeout_seconds),
            )
        except subprocess.TimeoutExpired:
            return ExecStepResult(
                ok=False, attempts=1,
                duration_seconds=time.time() - started,
                error_message=f"write_file timeout after {action.timeout_seconds:.0f}s",
            )
        except Exception as e:
            return ExecStepResult(
                ok=False, attempts=1,
                duration_seconds=time.time() - started,
                error_message=f"write_file invocation failed: {e}",
            )
        ok = proc.returncode == 0
        return ExecStepResult(
            ok=ok,
            exit_code=proc.returncode,
            stdout=(proc.stdout or "")[:_MAX_CAPTURE_BYTES],
            stderr=(proc.stderr or "")[:_MAX_CAPTURE_BYTES],
            attempts=1,
            duration_seconds=time.time() - started,
            error_message=(
                None if ok else
                f"write_file exit_code={proc.returncode}; "
                f"stderr: {(proc.stderr or '').strip()[:200]!r}"
            ),
        )

    # -------- internal --------

    def _assert_service(self, service: str) -> None:
        if service not in self.allowed_services:
            raise SetupFlowError(
                f"docker exec to service {service!r} refused "
                f"(not in compose services {sorted(self.allowed_services)})"
            )

    def _build_argv(
        self,
        *,
        service: str,
        cmd: list[str],
        env: dict[str, str],
        workdir: Optional[str],
        user: Optional[str],
    ) -> list[str]:
        container = workflow_container_name(self.workflow_id, service)
        argv = ["docker", "exec"]
        for k, v in env.items():
            argv.extend(["-e", f"{k}={v}"])
        if workdir:
            argv.extend(["-w", workdir])
        if user:
            argv.extend(["-u", user])
        argv.append(container)
        argv.extend(cmd)
        return argv

    @staticmethod
    def _check_expectations(
        *,
        exit_code: int,
        stdout: str,
        stderr: str,
        expect_exit_code: int,
        expect_stdout_regex: Optional[str],
    ) -> tuple[bool, Optional[str]]:
        if exit_code != expect_exit_code:
            tail = (stderr or stdout)[-300:]
            return False, (
                f"exit_code {exit_code} != expected {expect_exit_code}; "
                f"tail: {tail.strip()[:200]!r}"
            )
        if expect_stdout_regex:
            try:
                if not re.search(expect_stdout_regex, stdout):
                    return False, (
                        f"stdout did not match expected regex {expect_stdout_regex!r}; "
                        f"tail: {stdout[-200:]!r}"
                    )
            except re.error as e:
                return False, f"invalid expect_stdout_regex: {e}"
        return True, None
