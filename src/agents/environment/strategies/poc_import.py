"""
PoC-import strategy — adopt setup artifacts already published by the
security community.

Many CVE write-ups ship a ready-to-run `docker-compose.yml` or a
`Dockerfile` inside the PoC repo. Those are the best cold-start signals
we can get short of the upstream project's own reproducer: someone
already validated the shape of a vulnerable environment. This strategy:

1. Iterates `CVEEnvIntel.public_poc_scaffolds`.
2. Fetches the declared `compose_path` / `dockerfile_path` via
   `SourceCodeFetcher`. Falls back to probing conventional paths
   (`docker-compose.yml`, `Dockerfile`, `docker/docker-compose.yml`, ...).
3. Sanitizes the pulled YAML — drops privileged/host-namespace flags,
   rewrites bind mounts that leak the host FS, normalizes build contexts.
4. Hands the sanitized compose to `rewrite_compose` so our workflow
   network + labels + port publishing rules apply.

Confidence sits above `registry_image` but below `vulhub`: artifacts
work often, but quality varies.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable, Optional

import structlog
import yaml

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    PoCScaffold,
    PrimaryTarget,
    StrategyName,
)
from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.topology import (
    TopologyError,
    rewrite_compose,
    write_workflow_files,
)
from src.agents.specialized_exploits.source_code_fetcher import (
    GitHubFile,
    SourceCodeFetcher,
    _parse_gitlab_namespace,
)

logger = structlog.get_logger()


# Common path conventions in PoC repos (ordered by prevalence).
CANDIDATE_COMPOSE_PATHS: tuple[str, ...] = (
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "docker/docker-compose.yml",
    "docker/docker-compose.yaml",
    "environment/docker-compose.yml",
    "env/docker-compose.yml",
    "vuln/docker-compose.yml",
)

CANDIDATE_DOCKERFILE_PATHS: tuple[str, ...] = (
    "Dockerfile",
    "docker/Dockerfile",
    "environment/Dockerfile",
    "env/Dockerfile",
)

# Support files usually referenced by the compose/Dockerfile that we should
# attempt to fetch alongside. Purely additive — failures are silent.
CANDIDATE_SUPPORT_FILES: tuple[str, ...] = (
    "Dockerfile",
    "entrypoint.sh",
    "start.sh",
    "init.sql",
    "nginx.conf",
    "default.conf",
    "requirements.txt",
    "package.json",
    "supervisord.conf",
)


_DANGEROUS_SVC_KEYS = {
    "privileged",
    "cap_add",
    "cap_drop",
    "security_opt",
    "pid",
    "ipc",
    "userns_mode",
    "devices",
    "sysctls",
    "cgroup_parent",
}


class PoCImportStrategy(Strategy):
    """Adopt a compose/Dockerfile published alongside a PoC."""

    name = StrategyName.POC_IMPORT

    def __init__(self, fetcher: Optional[SourceCodeFetcher] = None):
        self.fetcher = fetcher or SourceCodeFetcher()
        self.logger = logger.bind(component="strategy_poc_import")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        scaffolds = self._select_scaffolds(intel, context)
        if not scaffolds:
            self.logger.debug("no_poc_scaffolds", cve_id=intel.cve_id)
            return None

        for scaffold in scaffolds:
            spec = self._try_scaffold(scaffold, intel, context)
            if spec is not None:
                return spec
        return None

    # ------ scaffold iteration ------

    def _select_scaffolds(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> list[PoCScaffold]:
        skip = self._previously_failed_sources(context)

        scored: list[tuple[float, PoCScaffold]] = []
        for scaffold in intel.public_poc_scaffolds or []:
            if not scaffold.source_url or scaffold.source_url in skip:
                continue
            # Prefer scaffolds that self-advertise docker artifacts; still
            # keep others so we can probe conventional paths.
            score = 0.0
            if scaffold.has_compose:
                score += 2.0
            if scaffold.has_dockerfile:
                score += 1.0
            if scaffold.compose_path:
                score += 0.5
            if scaffold.dockerfile_path:
                score += 0.25
            scored.append((score, scaffold))

        scored.sort(key=lambda pair: -pair[0])
        return [s for _, s in scored]

    def _previously_failed_sources(self, context: StrategyContext) -> set[str]:
        if not context.previous_spec:
            return set()
        desc = context.previous_spec.source_description or ""
        # Source description embeds the origin URL; split on "from " for robustness.
        m = re.search(r"from\s+(https?://\S+)", desc)
        return {m.group(1)} if m else set()

    def _try_scaffold(
        self,
        scaffold: PoCScaffold,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        vcs = _classify_vcs(scaffold.source_url)
        if vcs not in ("github", "gitlab"):
            self.logger.debug(
                "poc_import_unsupported_source_host",
                cve_id=intel.cve_id,
                url=scaffold.source_url,
                vcs=vcs,
            )
            return None

        compose_file = self._fetch_compose(scaffold)
        extra_files: dict[str, str] = {}

        if compose_file is not None:
            sanitized, referenced_paths = self._sanitize_compose(compose_file.content)
            if not sanitized:
                self.logger.debug(
                    "poc_import_compose_rejected",
                    cve_id=intel.cve_id,
                    url=scaffold.source_url,
                )
                return None

            compose_yaml_src = sanitized
            context_root = _dir_of(compose_file.path)
            for rel in referenced_paths:
                support = self._fetch_support(scaffold.source_url, context_root, rel)
                if support is not None:
                    extra_files[rel] = support

            # Always try to pull an adjacent Dockerfile too.
            if "Dockerfile" not in extra_files:
                adjacent_df = self._fetch_support(
                    scaffold.source_url, context_root, "Dockerfile"
                )
                if adjacent_df is not None:
                    extra_files["Dockerfile"] = adjacent_df

            source_label = (
                f"compose imported from {scaffold.source_url} "
                f"(path={compose_file.path})"
            )
        else:
            dockerfile = self._fetch_dockerfile(scaffold)
            if dockerfile is None:
                return None
            compose_yaml_src = self._compose_from_dockerfile(dockerfile, intel)
            extra_files["Dockerfile"] = dockerfile.content
            # Best-effort companion files in the same directory.
            context_root = _dir_of(dockerfile.path)
            for support_rel in CANDIDATE_SUPPORT_FILES:
                if support_rel == "Dockerfile":
                    continue
                support = self._fetch_support(
                    scaffold.source_url, context_root, support_rel
                )
                if support is not None:
                    extra_files[support_rel] = support
            source_label = (
                f"Dockerfile imported from {scaffold.source_url} "
                f"(path={dockerfile.path})"
            )

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_yaml_src,
                workflow_id=context.workflow_id,
                cve_id=intel.cve_id,
                primary_service_hint=None,
                primary_port_hint=(
                    intel.vuln_surface.expected_port
                    or intel.probe_spec.reachability_port
                ),
                network_prefix=context.network_prefix,
                labels=context.labels,
                inject_host_docker_internal=context.inject_host_docker_internal,
            )
        except TopologyError as e:
            self.logger.warning(
                "poc_import_rewrite_failed",
                cve_id=intel.cve_id,
                error=str(e),
            )
            return None

        workflow_dir = context.workflow_dir / "poc_import"
        write_workflow_files(
            workflow_dir=workflow_dir,
            compose_yaml=rewrite.compose_yaml,
            extra_files=extra_files,
        )

        return EnvironmentSpec(
            cve_id=intel.cve_id,
            strategy=self.name,
            workflow_id=context.workflow_id,
            workflow_dir=str(workflow_dir),
            compose_yaml=rewrite.compose_yaml,
            primary_target=PrimaryTarget(
                service_name=rewrite.primary_service_name,
                container_port=rewrite.primary_container_port,
                protocol=intel.vuln_surface.protocol or "http",
            ),
            expected_startup_seconds=60,
            extra_files=extra_files,
            source_description=source_label,
            confidence=0.7,
            refinement_rationale=(
                "poc-import after prior strategy failure"
                if context.previous_diagnosis
                else None
            ),
        )

    # ------ VCS fetch helpers ------

    def _fetch_file(self, scaffold: PoCScaffold, path: str) -> Optional[GitHubFile]:
        """Route a file fetch to the correct VCS backend."""
        vcs = _classify_vcs(scaffold.source_url)
        if vcs == "gitlab":
            return self.fetcher.fetch_file_gitlab(scaffold.source_url, path)
        return self.fetcher.fetch_file(scaffold.source_url, path)

    def _fetch_compose(self, scaffold: PoCScaffold) -> Optional[GitHubFile]:
        candidates: list[str] = []
        if scaffold.compose_path:
            candidates.append(scaffold.compose_path)
        candidates.extend(CANDIDATE_COMPOSE_PATHS)

        seen: set[str] = set()
        for path in candidates:
            norm = path.lstrip("./")
            if not norm or norm in seen:
                continue
            seen.add(norm)
            fetched = self._fetch_file(scaffold, norm)
            if fetched and fetched.content.strip():
                return fetched
        return None

    def _fetch_dockerfile(self, scaffold: PoCScaffold) -> Optional[GitHubFile]:
        candidates: list[str] = []
        if scaffold.dockerfile_path:
            candidates.append(scaffold.dockerfile_path)
        candidates.extend(CANDIDATE_DOCKERFILE_PATHS)

        seen: set[str] = set()
        for path in candidates:
            norm = path.lstrip("./")
            if not norm or norm in seen:
                continue
            seen.add(norm)
            fetched = self._fetch_file(scaffold, norm)
            if fetched and fetched.content.strip():
                return fetched
        return None

    def _fetch_support(
        self,
        repo_url: str,
        context_root: str,
        relative_path: str,
    ) -> Optional[str]:
        if ".." in Path(relative_path).parts or Path(relative_path).is_absolute():
            return None
        full = _join(context_root, relative_path)
        vcs = _classify_vcs(repo_url)
        try:
            if vcs == "gitlab":
                fetched = self.fetcher.fetch_file_gitlab(repo_url, full)
            else:
                fetched = self.fetcher.fetch_file(repo_url, full)
        except Exception:
            return None
        if fetched and fetched.content:
            return fetched.content
        return None

    # ------ compose sanitization ------

    def _sanitize_compose(self, raw_yaml: str) -> tuple[Optional[str], list[str]]:
        """
        Strip dangerous directives and collect referenced in-repo paths.

        Returns `(sanitized_yaml, support_paths)`; `None` if the compose
        is unparseable or empty.
        """
        try:
            parsed = yaml.safe_load(raw_yaml)
        except yaml.YAMLError as e:
            self.logger.warning("poc_import_yaml_parse_failed", error=str(e))
            return None, []

        if not isinstance(parsed, dict):
            return None, []

        services = parsed.get("services")
        if not isinstance(services, dict) or not services:
            return None, []

        support_paths: list[str] = []

        for svc_name, svc in list(services.items()):
            if not isinstance(svc, dict):
                # Drop malformed service rather than failing the whole compose.
                services.pop(svc_name, None)
                continue

            for bad in list(svc.keys()):
                if bad in _DANGEROUS_SVC_KEYS:
                    svc.pop(bad, None)

            if svc.get("network_mode") in ("host", "container"):
                svc.pop("network_mode", None)

            svc.pop("user", None)  # avoid `user: root` assumptions failing
            svc.pop("tmpfs", None)

            # Volume normalization: keep named volumes and relative bind mounts;
            # drop anything that pokes at host paths.
            cleaned_vols: list = []
            for vol in svc.get("volumes") or []:
                keep, rel = _sanitize_volume(vol)
                if keep is not None:
                    cleaned_vols.append(keep)
                if rel:
                    support_paths.append(rel)
            if cleaned_vols:
                svc["volumes"] = cleaned_vols
            elif "volumes" in svc:
                svc.pop("volumes", None)

            # Build context: keep only relative contexts; track Dockerfile + context dir.
            build = svc.get("build")
            if isinstance(build, str):
                ctx = build.strip()
                if ctx.startswith("/") or ctx.startswith(".."):
                    svc.pop("build", None)
                else:
                    support_paths.append(ctx.strip("./") or ".")
            elif isinstance(build, dict):
                ctx = build.get("context")
                if isinstance(ctx, str):
                    if ctx.startswith("/") or ctx.startswith(".."):
                        svc.pop("build", None)
                    else:
                        support_paths.append(ctx.strip("./") or ".")
                        df = build.get("dockerfile")
                        if isinstance(df, str) and not df.startswith("/"):
                            support_paths.append(df.strip("./"))

            # env_file entries — try to pull these so the built container
            # gets its config; strip if path is absolute.
            env_files = svc.get("env_file")
            if isinstance(env_files, str):
                env_files = [env_files]
            if isinstance(env_files, list):
                kept: list[str] = []
                for ef in env_files:
                    if isinstance(ef, str) and not ef.startswith("/"):
                        kept.append(ef)
                        support_paths.append(ef.strip("./"))
                if kept:
                    svc["env_file"] = kept
                else:
                    svc.pop("env_file", None)

        # Top-level x-* fields are harmless but bloat context; drop secrets/configs
        # that reference host files we won't have.
        for top_key in ("secrets", "configs"):
            block = parsed.get(top_key)
            if isinstance(block, dict):
                for k, v in list(block.items()):
                    if isinstance(v, dict) and "file" in v:
                        fpath = v.get("file")
                        if isinstance(fpath, str) and (
                            fpath.startswith("/") or fpath.startswith("..")
                        ):
                            block.pop(k, None)
                        elif isinstance(fpath, str):
                            support_paths.append(fpath.strip("./"))

        out_yaml = yaml.safe_dump(parsed, sort_keys=False, default_flow_style=False)
        # Dedup preserving order.
        seen: set[str] = set()
        dedup_paths: list[str] = []
        for p in support_paths:
            if p and p not in seen:
                seen.add(p)
                dedup_paths.append(p)
        return out_yaml, dedup_paths

    # ------ Dockerfile-only fallback ------

    def _compose_from_dockerfile(
        self,
        dockerfile: GitHubFile,
        intel: CVEEnvIntel,
    ) -> str:
        """
        Wrap a standalone Dockerfile in a minimal compose so the rest of
        the pipeline (topology rewrite, probe, runner attach) is uniform.
        """
        port = (
            intel.vuln_surface.expected_port
            or intel.probe_spec.reachability_port
            or _detect_expose_port(dockerfile.content)
            or 80
        )
        service_name = _service_name_from_intel(intel)
        # The Dockerfile is written adjacent to the compose, so build context is ".".
        lines = [
            "services:",
            f"  {service_name}:",
            "    build:",
            "      context: .",
            '    restart: "no"',
            "    expose:",
            f"      - \"{port}\"",
        ]
        return "\n".join(lines) + "\n"


# ------ module helpers ------


def _classify_vcs(url: str) -> Optional[str]:
    """Return 'github', 'gitlab', or None for unsupported hosts."""
    lower = (url or "").lower()
    if "github.com" in lower:
        return "github"
    if "gitlab.com" in lower:
        return "gitlab"
    return None


def _dir_of(path: str) -> str:
    parent = os.path.dirname(path or "")
    return parent.strip("./") or ""


def _join(root: str, rel: str) -> str:
    if not root:
        return rel
    if not rel:
        return root
    return f"{root.rstrip('/')}/{rel.lstrip('/')}"


def _sanitize_volume(vol) -> tuple[Optional[object], Optional[str]]:
    """
    Keep named volumes + relative bind mounts. Drop host-path mounts.

    Returns (kept_entry_or_None, referenced_relative_path_or_None).
    """
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) < 2:
            return vol, None
        src = parts[0]
        if src.startswith("/") or src.startswith(".."):
            return None, None
        if src.startswith("./") or not src.startswith("/"):
            rel = src.strip("./")
            return vol, rel if rel else None
        return vol, None
    if isinstance(vol, dict):
        if vol.get("type") == "bind":
            src = vol.get("source") or ""
            if isinstance(src, str) and (src.startswith("/") or src.startswith("..")):
                return None, None
            if isinstance(src, str):
                rel = src.strip("./")
                return vol, rel if rel else None
        return vol, None
    return vol, None


def _detect_expose_port(dockerfile_content: str) -> Optional[int]:
    for line in dockerfile_content.splitlines():
        stripped = line.strip()
        if stripped.upper().startswith("EXPOSE"):
            tokens = stripped.split()[1:]
            for tok in tokens:
                tok = tok.split("/")[0]
                if tok.isdigit():
                    return int(tok)
    return None


def _service_name_from_intel(intel: CVEEnvIntel) -> str:
    base = (intel.component.product or intel.cve_id or "app").lower()
    safe = "".join(ch if ch.isalnum() else "-" for ch in base).strip("-")
    return (safe or "app")[:40]
