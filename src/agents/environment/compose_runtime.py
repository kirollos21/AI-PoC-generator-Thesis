"""
Low-level compose runtime.

Knows nothing about strategies, intel, or budgets — it only knows how to:

- Create/remove the per-workflow Docker network.
- `docker compose up -d` a spec's compose file.
- Collect container IDs, names, exit codes, logs.
- Find the host-side published port (so we can set target_url_external).
- `docker compose down -v --remove-orphans` when torn down.

Everything else is policy and belongs in the provisioner or strategies.
"""

import hashlib
import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import structlog

from src.agents.environment.models import EnvironmentSpec

logger = structlog.get_logger()


@dataclass
class ComposeRunResult:
    """Outcome of a `docker compose up` call."""

    success: bool
    duration_seconds: float
    stdout: str
    stderr: str
    exit_code: int
    container_names: list[str]
    container_ids: list[str]
    container_exit_codes: dict[str, int]
    container_logs: dict[str, str]
    primary_host_port: Optional[int] = None


class ComposeRuntime:
    """Host-side Docker CLI wrapper."""

    def __init__(self, log_tail_lines: int = 200):
        self.log_tail_lines = log_tail_lines
        self.logger = logger.bind(component="compose_runtime")

    # ----- Network lifecycle -----

    def ensure_network(self, network_name: str, labels: Optional[dict[str, str]] = None) -> None:
        """Create the external network if it doesn't exist."""
        # docker network ls is cheaper than docker network inspect
        existing = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}", "--filter", f"name=^{network_name}$"],
            capture_output=True,
            text=True,
        )
        if network_name in (existing.stdout or "").splitlines():
            return

        cmd = ["docker", "network", "create", "--driver", "bridge"]
        for k, v in (labels or {}).items():
            cmd.extend(["--label", f"{k}={v}"])
        cmd.append(network_name)
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0 and "already exists" not in (r.stderr or ""):
            raise RuntimeError(f"docker network create failed: {r.stderr}")

    def remove_network(self, network_name: str) -> None:
        subprocess.run(
            ["docker", "network", "rm", network_name],
            capture_output=True,
            text=True,
        )

    # ----- Compose up/down -----

    def compose_up(
        self,
        *,
        spec: EnvironmentSpec,
        timeout_seconds: int = 600,
    ) -> ComposeRunResult:
        """Run `docker compose up -d` for the spec's workflow_dir."""
        # Pre-clean any containers from prior attempts on this workflow.
        # compose_down only tears down the current project/strategy; if a
        # previous attempt used a different strategy (different compose file /
        # project name), its containers linger on their old internal network.
        # When the new compose_up reuses the same container names but attaches
        # them to a fresh internal bridge, Docker DNS resolves the service
        # hostname to the old IP — causing ECONNREFUSED inside the container.
        self._reap_workflow_containers(spec.workflow_id)

        workflow_dir = Path(spec.workflow_dir)
        if not (workflow_dir / "docker-compose.yml").is_file():
            return ComposeRunResult(
                success=False,
                duration_seconds=0.0,
                stdout="",
                stderr="docker-compose.yml missing in workflow dir",
                exit_code=-1,
                container_names=[],
                container_ids=[],
                container_exit_codes={},
                container_logs={},
            )

        project_name = f"poc-wf-{_slug(spec.workflow_id)}-{spec.strategy.value}"[:55]
        project_name = project_name.replace("_", "-")

        started = time.time()
        r = subprocess.run(
            [
                "docker", "compose",
                "-p", project_name,
                "-f", str(workflow_dir / "docker-compose.yml"),
                "up", "-d", "--remove-orphans",
            ],
            cwd=str(workflow_dir),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        duration = time.time() - started

        names, ids, exit_codes, logs = self._collect_project_state(workflow_dir, project_name)
        primary_host_port = self._primary_host_port(
            workflow_dir, project_name, spec.primary_target.service_name, spec.primary_target.container_port
        )

        return ComposeRunResult(
            success=(r.returncode == 0),
            duration_seconds=duration,
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.returncode,
            container_names=names,
            container_ids=ids,
            container_exit_codes=exit_codes,
            container_logs=logs,
            primary_host_port=primary_host_port,
        )

    def compose_down(self, spec: EnvironmentSpec) -> None:
        workflow_dir = Path(spec.workflow_dir)
        if not (workflow_dir / "docker-compose.yml").is_file():
            return
        project_name = f"poc-wf-{_slug(spec.workflow_id)}-{spec.strategy.value}"[:55]
        project_name = project_name.replace("_", "-")
        subprocess.run(
            [
                "docker", "compose",
                "-p", project_name,
                "-f", str(workflow_dir / "docker-compose.yml"),
                "down", "-v", "--remove-orphans",
            ],
            cwd=str(workflow_dir),
            capture_output=True,
            text=True,
        )

    # ----- Collecting state -----

    def _collect_project_state(
        self,
        workflow_dir: Path,
        project_name: str,
    ) -> tuple[list[str], list[str], dict[str, int], dict[str, str]]:
        ps = subprocess.run(
            [
                "docker", "compose",
                "-p", project_name,
                "-f", str(workflow_dir / "docker-compose.yml"),
                "ps", "--format", "json",
            ],
            cwd=str(workflow_dir),
            capture_output=True,
            text=True,
        )

        names: list[str] = []
        ids: list[str] = []
        exit_codes: dict[str, int] = {}

        # `docker compose ps --format json` can output either a JSON array or
        # newline-delimited JSON depending on version.
        raw = (ps.stdout or "").strip()
        entries = []
        if raw.startswith("["):
            try:
                entries = json.loads(raw)
            except json.JSONDecodeError:
                entries = []
        else:
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        for entry in entries:
            name = entry.get("Name") or entry.get("Service") or ""
            cid = entry.get("ID") or entry.get("ContainerID") or ""
            state = entry.get("State") or ""
            exit_code = entry.get("ExitCode")
            if name:
                names.append(name)
            if cid:
                ids.append(cid)
            if state in ("exited", "dead") and name:
                try:
                    exit_codes[name] = int(exit_code) if exit_code is not None else -1
                except (TypeError, ValueError):
                    exit_codes[name] = -1

        # Collect logs per container
        logs: dict[str, str] = {}
        for name in names:
            log_r = subprocess.run(
                ["docker", "logs", "--tail", str(self.log_tail_lines), name],
                capture_output=True,
                text=True,
            )
            logs[name] = (log_r.stdout or "") + (log_r.stderr or "")

        return names, ids, exit_codes, logs

    def _primary_host_port(
        self,
        workflow_dir: Path,
        project_name: str,
        service: str,
        container_port: int,
    ) -> Optional[int]:
        try:
            r = subprocess.run(
                [
                    "docker", "compose",
                    "-p", project_name,
                    "-f", str(workflow_dir / "docker-compose.yml"),
                    "port", service, str(container_port),
                ],
                cwd=str(workflow_dir),
                capture_output=True,
                text=True,
            )
            line = (r.stdout or "").strip().splitlines()[-1:] or [""]
            mapping = line[0]
            if ":" in mapping:
                port_str = mapping.rsplit(":", 1)[-1]
                return int(port_str)
        except Exception:
            return None
        return None

    # ----- Built-artifact cache (docker commit) -----

    @staticmethod
    def artifact_cache_tag(cve_id: str, spec_hash: str) -> str:
        """Canonical image tag for a cached post-setup snapshot."""
        safe_cve = "".join(
            ch if ch.isalnum() or ch in "-._" else "-" for ch in cve_id.lower()
        ).strip("-") or "cve"
        return f"poc-env-cache:{safe_cve}-{spec_hash[:12]}"

    def commit_primary_container(
        self,
        *,
        spec: EnvironmentSpec,
        cache_tag: str,
        labels: Optional[dict[str, str]] = None,
    ) -> Optional[str]:
        """
        `docker commit` the primary service container into `cache_tag`.

        Returns the created image ID or None if the container couldn't be
        located / commit failed. Failures are non-fatal — caching is an
        optimization, not a correctness requirement.
        """
        container_name = self._find_primary_container(spec)
        if not container_name:
            self.logger.debug(
                "artifact_cache_no_primary_container",
                cve_id=spec.cve_id,
                service=spec.primary_target.service_name,
            )
            return None

        cmd = ["docker", "commit"]
        for k, v in (labels or {}).items():
            cmd.extend(["--change", f'LABEL "{k}"="{v}"'])
        cmd.extend([container_name, cache_tag])
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            self.logger.warning(
                "artifact_cache_commit_failed",
                cve_id=spec.cve_id,
                tag=cache_tag,
                stderr=(r.stderr or "")[:400],
            )
            return None
        image_id = (r.stdout or "").strip()
        self.logger.info(
            "artifact_cache_committed",
            cve_id=spec.cve_id,
            tag=cache_tag,
            image_id=image_id,
        )
        return image_id

    def artifact_cache_exists(self, cache_tag: str) -> bool:
        """True if a local image tagged `cache_tag` is available."""
        r = subprocess.run(
            ["docker", "image", "inspect", cache_tag],
            capture_output=True,
            text=True,
        )
        return r.returncode == 0

    def reap_artifact_cache(self, label_key: str, label_value: str) -> None:
        """Prune cached images that match `label_key=label_value`."""
        r = subprocess.run(
            [
                "docker", "images", "--format", "{{.ID}}",
                "--filter", f"label={label_key}={label_value}",
            ],
            capture_output=True,
            text=True,
        )
        ids = sorted(set((r.stdout or "").split()))
        if ids:
            subprocess.run(
                ["docker", "rmi", "-f", *ids], capture_output=True, text=True
            )

    def _find_primary_container(self, spec: EnvironmentSpec) -> Optional[str]:
        """Locate the running container name for `spec.primary_target.service_name`."""
        # Use workflow-scoped naming convention from topology.workflow_container_name.
        from src.agents.environment.topology import workflow_container_name

        primary_name = workflow_container_name(
            spec.workflow_id,
            spec.primary_target.service_name,
        )
        r = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}", "--filter", f"name=^{primary_name}$"],
            capture_output=True,
            text=True,
        )
        found = [line.strip() for line in (r.stdout or "").splitlines() if line.strip()]
        return found[0] if found else None

    # ----- Reaper (all workflow resources) -----

    def _reap_workflow_containers(self, workflow_id: str) -> None:
        """Force-remove all containers whose name starts with the workflow prefix.

        Called at the start of every compose_up so that containers from a
        previous strategy attempt (different compose project, different internal
        network) don't leave stale IPs that the new attempt would resolve via
        Docker DNS — which causes ECONNREFUSED inside the new containers.
        Does NOT touch networks; the external poc_wf_network is preserved.
        """
        prefix = f"poc-wf-{_slug(workflow_id)}-"
        r = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"name={prefix}"],
            capture_output=True,
            text=True,
        )
        ids = [i for i in (r.stdout or "").split() if i]
        if ids:
            subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, text=True)
            self.logger.debug(
                "compose_up_pre_cleanup",
                workflow_id=workflow_id,
                removed_count=len(ids),
            )

    def reap_by_label(self, label_key: str, label_value: str) -> None:
        """Force-remove containers and networks matching label=value."""
        # Containers
        r = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"label={label_key}={label_value}"],
            capture_output=True,
            text=True,
        )
        ids = (r.stdout or "").split()
        if ids:
            subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, text=True)

        # Networks
        r = subprocess.run(
            ["docker", "network", "ls", "-q", "--filter", f"label={label_key}={label_value}"],
            capture_output=True,
            text=True,
        )
        net_ids = (r.stdout or "").split()
        if net_ids:
            subprocess.run(["docker", "network", "rm", *net_ids], capture_output=True, text=True)


def _slug(s: str) -> str:
    return "".join(ch if ch.isalnum() else "-" for ch in s.lower()).strip("-") or "x"
