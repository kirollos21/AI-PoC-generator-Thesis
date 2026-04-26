"""
Compose rewriting + per-workflow network topology.

This is the module that kills the "validator runner can't reach target"
class of errors. Every compose produced by any strategy goes through
`rewrite_compose` so that:

- Service/container names are workflow-scoped (no cross-workflow collisions).
- The primary target is attached to the workflow's external network, so
  the validator runner joining that same network resolves it by DNS.
- Every published port has its host side stripped — Compose v2 picks an
  ephemeral host port. This kills the whole class of "host port already
  in use" failures (local Postgres on 5432, dev Redis on 6379, etc.)
  that the validator never cared about anyway, since it routes via the
  workflow network. The actual ephemeral port is recovered post-up via
  `docker compose port` for `target_url_external` (reporting only).
- poc-generator labels are applied so orphan reaping is trivial.
"""

import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import yaml
import structlog

logger = structlog.get_logger()


@dataclass
class RewriteResult:
    """Output of rewrite_compose()."""

    compose_yaml: str
    primary_service_name: str
    primary_container_port: int
    workflow_network_name: str
    container_names: list[str]


class TopologyError(Exception):
    """Raised when a compose cannot be safely rewritten."""


def workflow_network_name(workflow_id: str, prefix: str = "poc-wf") -> str:
    """Deterministic workflow-scoped network name."""
    sanitized = _slugify(workflow_id)
    return f"{prefix}-{sanitized}"[:63]  # docker network name limit


def workflow_container_name(workflow_id: str, service_name: str, prefix: str = "poc-wf") -> str:
    """Deterministic container name (readable + unique per workflow)."""
    return f"{prefix}-{_slugify(workflow_id)}-{_slugify(service_name)}"[:63]


def _slugify(value: str) -> str:
    """Lowercase, replace unsafe chars with '-'."""
    out = []
    for ch in value.lower():
        if ch.isalnum() or ch in "-_":
            out.append(ch)
        else:
            out.append("-")
    return "".join(out).strip("-") or "x"


def rewrite_compose(
    *,
    compose_yaml: str,
    workflow_id: str,
    cve_id: str,
    primary_service_hint: Optional[str] = None,
    primary_port_hint: Optional[int] = None,
    network_prefix: str = "poc-wf",
    labels: Optional[dict[str, str]] = None,
    inject_host_docker_internal: bool = True,
) -> RewriteResult:
    """
    Rewrite a compose file so every service:

    - Has workflow-scoped container_name and DNS alias on the external network.
    - Is attached to the workflow network in addition to any internal networks.
    - Drops any explicit `network_mode: host` (breaks service-name DNS).
    - Has poc-generator labels applied.
    - Primary service has its target port exposed (host port 0 = ephemeral).
    """
    try:
        parsed = yaml.safe_load(compose_yaml) or {}
    except yaml.YAMLError as e:
        raise TopologyError(f"compose yaml parse failed: {e}")

    if not isinstance(parsed, dict):
        raise TopologyError("compose must be a mapping at the top level")

    services = parsed.get("services")
    if not isinstance(services, dict) or not services:
        raise TopologyError("compose has no services section")

    wf_network = workflow_network_name(workflow_id, prefix=network_prefix)
    base_labels = dict(labels or {})

    # Choose primary service
    primary = _choose_primary_service(services, primary_service_hint, primary_port_hint)
    if primary is None:
        raise TopologyError("could not determine primary service from compose")
    primary_name, primary_port = primary

    # Ensure top-level networks block declares our workflow network as external
    networks_block = parsed.setdefault("networks", {}) or {}
    if not isinstance(networks_block, dict):
        raise TopologyError("top-level 'networks' is not a mapping")

    wf_alias_key = "poc_wf_network"  # internal alias name used within the compose
    networks_block[wf_alias_key] = {
        "name": wf_network,
        "external": True,
    }
    parsed["networks"] = networks_block

    container_names: list[str] = []

    for svc_name, svc in list(services.items()):
        if not isinstance(svc, dict):
            raise TopologyError(f"service '{svc_name}' is not a mapping")

        # Network_mode: host breaks service DNS. Drop it.
        if svc.get("network_mode") == "host":
            svc.pop("network_mode", None)

        # Strip fixed host bindings from every published port so concurrent
        # workflows + host services can't collide. Compose v2 will allocate
        # an ephemeral host port; the runtime reads it back via `compose port`.
        _strip_host_ports(svc)

        # Rewrite container_name (unique per workflow, but preserve service DNS name)
        cname = workflow_container_name(workflow_id, svc_name, prefix=network_prefix)
        svc["container_name"] = cname
        container_names.append(cname)

        # Apply poc-generator labels
        existing_labels = svc.get("labels") or {}
        if isinstance(existing_labels, list):
            # list form → convert to dict
            as_dict = {}
            for item in existing_labels:
                if isinstance(item, str) and "=" in item:
                    k, v = item.split("=", 1)
                    as_dict[k] = v
            existing_labels = as_dict
        elif not isinstance(existing_labels, dict):
            existing_labels = {}
        merged_labels = {**existing_labels, **base_labels}
        if merged_labels:
            svc["labels"] = merged_labels

        # Attach to the workflow network (preserving any internal networks)
        svc_networks = svc.get("networks")
        if svc_networks is None:
            svc["networks"] = {
                wf_alias_key: {
                    "aliases": [svc_name],
                },
            }
        elif isinstance(svc_networks, list):
            # list of network names — convert to dict form to attach aliases
            as_dict = {n: {} for n in svc_networks}
            as_dict[wf_alias_key] = {"aliases": [svc_name]}
            svc["networks"] = as_dict
        elif isinstance(svc_networks, dict):
            svc_networks[wf_alias_key] = {"aliases": [svc_name]}
        else:
            raise TopologyError(f"unexpected networks shape on service '{svc_name}'")

        # Host-publish the primary port on an ephemeral high port (port 0 is not
        # universally honored, so we omit the host side of the mapping which
        # achieves the same effect in Compose v2).
        if svc_name == primary_name:
            ports = svc.get("ports") or []
            if not isinstance(ports, list):
                ports = []
            # If the primary port is not yet published, add it.
            already_published = any(_port_matches(p, primary_port) for p in ports)
            if not already_published:
                ports.append(f"{primary_port}")
            svc["ports"] = ports

        # Host-gateway add-host for OOB callbacks
        if inject_host_docker_internal:
            extra_hosts = svc.get("extra_hosts") or []
            host_rule = "host.docker.internal:host-gateway"
            if isinstance(extra_hosts, list):
                if host_rule not in extra_hosts:
                    extra_hosts.append(host_rule)
                svc["extra_hosts"] = extra_hosts

    # Ensure the compose declares Compose spec version (Compose v2 ignores
    # version, but older tooling and consumers may read it).
    parsed.setdefault("version", "3.8")

    rewritten = yaml.safe_dump(parsed, sort_keys=False, default_flow_style=False)

    return RewriteResult(
        compose_yaml=rewritten,
        primary_service_name=primary_name,
        primary_container_port=primary_port,
        workflow_network_name=wf_network,
        container_names=container_names,
    )


def _choose_primary_service(
    services: dict,
    hint_name: Optional[str],
    hint_port: Optional[int],
) -> Optional[tuple[str, int]]:
    """
    Pick the service that the exploit targets.

    Priority:
    1. Explicit hint_name.
    2. Service whose `ports` publishes hint_port.
    3. Service that looks like an HTTP app (exposes 80, 8080, 3000, 5000, 8000, 8443).
    4. First service with any `ports` entry.
    5. None.
    """
    known_web_ports = {80, 8080, 3000, 5000, 8000, 8443, 443, 8888, 9000, 4848}

    # 1. explicit hint
    if hint_name and hint_name in services:
        svc = services[hint_name] or {}
        port = _first_container_port(svc) or hint_port or 80
        return hint_name, port

    # 2. hint port match
    if hint_port is not None:
        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            if any(_port_matches(p, hint_port) for p in (svc.get("ports") or [])):
                return name, hint_port
            if hint_port in _exposed_ports(svc):
                return name, hint_port

    # 3. known web ports (prefer port 80)
    for web_port in (80, 8080, 3000, 5000, 8000, 8443, 443, 8888, 9000, 4848):
        for name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            ports = svc.get("ports") or []
            for p in ports:
                cp = _container_port_of(p)
                if cp == web_port:
                    return name, cp

    # 4. any service with ports
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        ports = svc.get("ports") or []
        if ports:
            cp = _container_port_of(ports[0])
            if cp is not None:
                return name, cp
            if isinstance(ports[0], str) and ports[0].isdigit():
                return name, int(ports[0])

    # 5. exposed port only, pick first
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        exposed = _exposed_ports(svc)
        if exposed:
            return name, sorted(exposed)[0]

    return None


def _port_matches(port_entry: Any, target_port: int) -> bool:
    cp = _container_port_of(port_entry)
    return cp == target_port


def _container_port_of(port_entry: Any) -> Optional[int]:
    """Extract the container-side port from a Compose ports entry."""
    if isinstance(port_entry, int):
        return port_entry
    if isinstance(port_entry, str):
        # Forms: "8080", "8080:80", "127.0.0.1:8080:80", "8080:80/tcp"
        spec = port_entry.split("/", 1)[0]
        parts = spec.split(":")
        try:
            return int(parts[-1])
        except (ValueError, IndexError):
            return None
    if isinstance(port_entry, dict):
        target = port_entry.get("target")
        if isinstance(target, int):
            return target
        if isinstance(target, str) and target.isdigit():
            return int(target)
    return None


def _protocol_of(port_entry: Any) -> Optional[str]:
    """Extract the protocol suffix (e.g. 'tcp', 'udp') from a port entry."""
    if isinstance(port_entry, str) and "/" in port_entry:
        proto = port_entry.split("/", 1)[1].strip().lower()
        return proto or None
    if isinstance(port_entry, dict):
        proto = port_entry.get("protocol")
        if isinstance(proto, str) and proto.strip():
            return proto.strip().lower()
    return None


def _strip_host_ports(svc: dict) -> None:
    """Rewrite svc['ports'] so no entry binds a fixed host port.

    Each entry is normalized to `"<container_port>"` (or `"<port>/<proto>"`).
    Compose v2 publishes container_port on a kernel-assigned host port,
    eliminating host-side conflicts. Unparseable entries are dropped to
    avoid leaving a stale fixed binding through.
    """
    ports = svc.get("ports")
    if not ports or not isinstance(ports, list):
        return

    rewritten: list[str] = []
    seen: set[str] = set()
    for entry in ports:
        cp = _container_port_of(entry)
        if cp is None:
            continue
        proto = _protocol_of(entry)
        normalized = f"{cp}/{proto}" if proto else f"{cp}"
        if normalized in seen:
            continue
        seen.add(normalized)
        rewritten.append(normalized)

    svc["ports"] = rewritten


def _first_container_port(svc: dict) -> Optional[int]:
    for p in svc.get("ports") or []:
        cp = _container_port_of(p)
        if cp is not None:
            return cp
    exposed = _exposed_ports(svc)
    if exposed:
        return sorted(exposed)[0]
    return None


def _exposed_ports(svc: dict) -> set[int]:
    out: set[int] = set()
    for e in svc.get("expose") or []:
        try:
            out.add(int(e))
        except (ValueError, TypeError):
            continue
    return out


def write_workflow_files(
    *,
    workflow_dir: Path,
    compose_yaml: str,
    extra_files: Optional[dict[str, str]] = None,
) -> Path:
    """
    Write the rewritten compose + any extra build context files.

    Returns the compose file path.
    """
    workflow_dir.mkdir(parents=True, exist_ok=True)

    compose_path = workflow_dir / "docker-compose.yml"
    compose_path.write_text(compose_yaml, encoding="utf-8")

    for rel, content in (extra_files or {}).items():
        fp = workflow_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")

    return compose_path


def quote_for_shell(value: str) -> str:
    """Safe shell-escape for building exec commands."""
    return shlex.quote(value)
