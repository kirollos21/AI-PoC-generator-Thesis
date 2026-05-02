"""
LLM prompt templates for the environment provisioning subsystem.

Three prompt families:

- intel: gather structured CVEEnvIntel from scraped sources.
- synth: produce an EnvironmentSpec (compose + probe spec) from intel.
- diagnose: classify a failed attempt and propose a refinement.

Prompts are plain strings; they expect structured JSON back so we
parse deterministically without regex mining.
"""

import json
from typing import Any, Optional

# -------- Intel gathering --------

INTEL_SYSTEM = """You are a security-engineering researcher.
Your job: given a CVE and its scraped metadata, output a structured JSON spec
of what is needed to deploy the *vulnerable* version of the affected component
in Docker.

Output MUST be a single JSON object matching this schema exactly:

{
  "component": {
    "vendor": "string|null",
    "product": "string|null",
    "ecosystem": "npm|pypi|maven|gem|go|rust|php|ruby|node|java|python|other|null",
    "language": "string|null"
  },
  "vulnerable_versions": ["string", ...],
  "fixed_version": "string|null",
  "install_methods": ["docker_image", "docker_compose", "git_tag", "tarball"],
  "candidate_images": [
    {"registry": "docker.io|ghcr.io|quay.io", "repo": "string", "tag": "string",
     "confidence": 0.0, "notes": "string|null"}
  ],
  "required_deps": ["mysql", "redis", ...],
  "vuln_surface": {
    "protocol": "http|tcp|grpc|sql|other",
    "endpoint": "string|null",
    "method": "GET|POST|PUT|DELETE|null",
    "params": ["string", ...],
    "auth_required": false,
    "preconditions": ["string", ...],
    "expected_port": 0
  },
  "public_poc_scaffolds": [
    {"source_url": "string", "has_dockerfile": false, "has_compose": false,
     "dockerfile_path": "string|null", "compose_path": "string|null",
     "setup_steps": ["string", ...]}
  ],
  "setup_flow": ["string", ...],
  "dockerfile_hints": {
    "base_image": "string|null",
    "build_command": "string|null",
    "run_command": "string|null",
    "entrypoint": "string|null",
    "required_env": {"KEY": "value", ...},
    "expose_port": 0
  },
  "probe_spec": {
    "reachability_host": "string|null",
    "reachability_port": 0,
    "version_check_url": "string|null",
    "version_check_pattern": "string|null",
    "surface_check_url": "string|null",
    "surface_check_expected_status": 200,
    "config_check_cmd": null,
    "config_check_expected_output": null
  },
  "notes": "string",
  "confidence": 0.0
}

Rules:
- Confidence values between 0.0 and 1.0. Be honest; don't invent images.
- Prefer official registries and vendor-published images; vulhub/* images are
  also high-confidence for known CVEs.
- For `candidate_images`, list up to 5 in descending confidence. Each entry
  must reference a tag you have *direct* evidence for (vulhub README, vendor
  changelog, NVD reference). Do not pad with guessed semver bumps — invented
  tags will be culled by a registry pre-flight check before they reach a
  strategy, costing both an attempt slot and an LLM call.
- `dockerfile_hints` is optional but valuable for ecosystems where a known
  build pattern exists (e.g. Java apps with a single fat JAR + `java -jar`,
  PHP apps copied into `php:7.4-apache`'s docroot). Leave fields null when
  unknown; never invent an `entrypoint` you haven't seen in upstream docs.
- `required_deps`: use lowercase, singular service-key names matching Docker
  image conventions — "mysql", "postgresql", "redis", "mongodb", "rabbitmq",
  "elasticsearch", "memcached". Do NOT use "MySQL", "Postgres", "PostgreSQL",
  or any other capitalisation; the provisioner does an exact lowercase lookup.
- `setup_flow`: natural-language list of post-boot steps the human operator
  would take to reach the vulnerable state — e.g. "complete the web install
  wizard", "create an admin account via the API", "enable the plugin from the
  admin panel". Leave empty when the image is ready on first boot with no
  interaction. These steps are handed to a setup-flow generator that produces
  executable HTTP/exec actions; precision matters.
- If you do not know, set the field to null or an empty list rather than guessing.
- No prose outside the JSON. No markdown fences.

probe_spec rules:
- `version_check_pattern` MUST be a non-trivial regex fragment — never `.*`,
  `.+`, or empty. It should uniquely match a string the vulnerable product
  emits (HTML title, header, banner, favicon path, known CSS class).
- Set `version_check_url` to an unauthenticated path that reveals the
  fingerprint; prefer login pages, health pages, or the product's public
  landing page.
- `surface_check_url`: ALWAYS set to `"/"` with `surface_check_expected_status: 200`.
  Never use: setup/install wizard paths (`/setup/...`, `/install/...`), the
  CVE vulnerability endpoint, versioned admin API paths
  (`/api/v1/admin/...`, `/rest/api/...`), or authentication endpoints. These
  return 404 or 401/403 when the app state changes and will cause false probe
  failures. The surface check confirms the HTTP server is responding — not
  that the vulnerability endpoint is accessible. Leave `surface_check_url` as
  `"/"` even when root redirects to a setup wizard; a 302 redirect passes the
  surface check.

- For non-HTTP components (Redis, MongoDB, Memcached, MySQL, Postgres,
  RabbitMQ, SSH, gRPC, raw TCP, ...):
  * Set `vuln_surface.protocol` accordingly ("tcp" for RESP/binary,
    "grpc", "sql", or "other"). Do NOT set "http" for these.
  * Leave `version_check_url` and `surface_check_url` as null.
  * MUST provide `config_check_cmd`: a `docker exec`-style argv list that
    the probe can run *inside the primary container* to prove the service
    answers on its native protocol. Use client tools shipped with the
    image (no pip install). Examples:
        Redis:      ["redis-cli", "INFO", "server"]
        Memcached:  ["sh","-c","echo stats | nc -q 1 127.0.0.1 11211"]
        MongoDB:    ["mongosh","--quiet","--eval","db.runCommand({ping:1}).ok"]
        Postgres:   ["pg_isready","-h","127.0.0.1"]
        MySQL:      ["sh","-c","mysqladmin ping -h 127.0.0.1 --silent || echo MYSQL_UP"]
  * Set `config_check_expected_output` to a regex that matches a signal in
    that command's output. Prefer a pattern that pins the vulnerable
    version when possible (e.g. `redis_version:6\\.0\\.` for Redis 6.0.x),
    otherwise a liveness marker (e.g. `PONG`, `imok`, `accepting
    connections`, `1\\n`). Never `.*`.
"""


def build_intel_user_prompt(
    cve_id: str,
    nvd_summary: str,
    affected_products: list[str],
    references: list[str],
    patch_excerpt: Optional[str] = None,
    poc_excerpts: Optional[list[str]] = None,
) -> str:
    """Render the user prompt for intel gathering."""
    poc_block = ""
    if poc_excerpts:
        # Per-excerpt cap kept at 2KB so any single noisy PoC can't crowd out
        # the others; combined header + 5 excerpts stays well under 12KB.
        trimmed = [e[:2500] for e in poc_excerpts[:5]]
        poc_block = "\n\n## Public PoC excerpts\n" + "\n---\n".join(trimmed)

    patch_block = ""
    if patch_excerpt:
        patch_block = (
            "\n\n## Patch diff (excerpt)\n```\n"
            + _trim_patch_excerpt(patch_excerpt, max_chars=8000)
            + "\n```"
        )

    refs = "\n".join(f"- {r}" for r in references[:25]) or "(none)"
    products = "\n".join(f"- {p}" for p in affected_products[:25]) or "(none)"

    return f"""## CVE
{cve_id}

## NVD description
{nvd_summary}

## Affected products / CPE matches
{products}

## References
{refs}
{patch_block}
{poc_block}

Return the JSON spec now."""


def _trim_patch_excerpt(text: str, max_chars: int) -> str:
    """Trim a patch diff to ``max_chars`` while preserving complete hunks.

    Diff hunks (``@@`` lines and their bodies) are the load-bearing signal
    for synthesis; cutting one mid-line leaves the LLM with garbage. We
    walk hunks greedily and stop at the boundary that fits.
    """
    if not text or len(text) <= max_chars:
        return text or ""
    # Split by hunk markers but keep them attached to their bodies.
    lines = text.splitlines(keepends=True)
    chunks: list[list[str]] = []
    current: list[str] = []
    for ln in lines:
        if ln.startswith("@@") and current:
            chunks.append(current)
            current = [ln]
        else:
            current.append(ln)
    if current:
        chunks.append(current)
    if not chunks:
        return text[:max_chars]
    out: list[str] = []
    used = 0
    for chunk in chunks:
        body = "".join(chunk)
        if used + len(body) > max_chars:
            if not out:
                # First hunk already too big — fall back to simple slice.
                return body[:max_chars]
            out.append(f"\n... [{len(chunks) - len(out)} hunks omitted] ...\n")
            break
        out.append(body)
        used += len(body)
    return "".join(out)


# -------- Synthesis (LLM strategy + refinement) --------

SYNTH_SYSTEM = """You are a Docker Compose author for a security-research lab.
Given a CVE intelligence spec, produce a minimal Docker Compose file that
deploys the *vulnerable* version of the affected component, together with any
dependencies it needs to start.

Output MUST be a single JSON object with this schema:

{
  "compose_yaml": "string (full docker-compose.yml body, YAML)",
  "primary_service": "string (the service in the compose that hosts the vuln)",
  "primary_container_port": 0,
  "expected_startup_seconds": 30,
  "extra_files": {"path/relative/to/compose/dir": "file content", ...},
  "probe_overrides": {
     "version_check_url": "string|null",
     "version_check_pattern": "string|null",
     "surface_check_url": "string|null",
     "surface_check_expected_status": 200
  },
  "source_description": "one sentence explaining what you built and why",
  "confidence": 0.0
}

Rules:
- Do NOT set `network_mode: host`.
- Do NOT hard-code published host ports (the infrastructure rewrites them).
- Do NOT set `restart: always` on the primary service — a crashing service
  will spin forever, masking the real error. Use `restart: "no"` or omit it.
- Prefer public images from docker.io / ghcr.io / quay.io. If you must build
  from a Dockerfile, include its contents in `extra_files` under
  `Dockerfile` (or a subpath) and reference it in the compose `build:` key.
- For Java apps, target a fixed JRE base and pin the vulnerable version.
- For PHP/Python/Node, use the official interpreter image and install the
  vulnerable package version with the package manager.
- If the service requires a first-boot install wizard (web-based setup,
  admin account creation, database initialisation via UI), your compose only
  needs to start the service. A separate setup-flow subsystem will drive the
  wizard automatically — do NOT embed wizard steps or init containers in the
  compose itself.
- The PRIMARY service does NOT need a healthcheck (readiness is checked externally).
  However, DEPENDENCY services that the primary depends on (MySQL, PostgreSQL, Redis,
  MongoDB, RabbitMQ) MUST have a healthcheck so the primary can use
  `depends_on: {<dep>: {condition: service_healthy}}`. Without this, the primary starts
  before the database accepts connections and fails with ECONNREFUSED.
  Example MySQL healthcheck:
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost"]
      interval: 5s
      timeout: 5s
      retries: 10
  Example PostgreSQL healthcheck:
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 5s
      timeout: 5s
      retries: 10
- Keep container startup < 2 minutes; set `expected_startup_seconds` honestly.
- Output strict JSON; no markdown fences, no commentary.
- Never use bare `restart: no` — YAML parses `no` as a boolean false. Use `restart: "no"` or omit the restart key entirely.

IMAGE SELECTION ORDER (apply in order; stop at first viable):
1. `intel.candidate_images` — already vetted, tag-existence checked.
2. `vulhub/<product>:<cve-id>` for CVEs with a known vulhub entry.
3. Vendor official tags pinned to the vulnerable version (e.g.
   `wordpress:5.0.0`, `jenkins/jenkins:2.138`, `httpd:2.4.49`,
   `nginx:1.20.0`).
4. Build from Dockerfile only when no published image carries the
   vulnerable version. Prefer the language's official interpreter base
   over distro bases.

CURATED BASE IMAGES (use these when authoring a Dockerfile from scratch;
they all have the right toolchain and are widely cached on hosts):
- Java 8:   `openjdk:8-jdk-slim` (build) / `openjdk:8-jre-slim` (run)
- Java 11:  `eclipse-temurin:11-jdk` / `eclipse-temurin:11-jre`
- Java 17:  `eclipse-temurin:17-jdk` / `eclipse-temurin:17-jre`
- Maven:    `maven:3.8-eclipse-temurin-17` (multi-stage build phase)
- PHP 5.6:  `php:5.6-apache`         PHP 7.x:  `php:7.4-apache`
- PHP 8.x:  `php:8.1-apache`
- Python:   `python:3.9-slim` / `python:3.10-slim`
- Node:     `node:14-bullseye-slim` / `node:18-bullseye-slim`
- Ruby:     `ruby:2.7` / `ruby:3.0`
- Go (run): `golang:1.20-alpine` (build), `alpine:3.18` or `gcr.io/distroless/static` (run)
- Generic:  `debian:bullseye-slim` / `ubuntu:22.04`
Do NOT invent base tags like `php-vulnerable:latest`. If you cannot match
to one of the above, lower `confidence`.

DOCKERFILE AUTHORING (when `build:` is required):
- Pin every base image to a concrete tag — never `:latest`.
- Combine apt/apk installs into one RUN with `--no-install-recommends` and
  `rm -rf /var/lib/apt/lists/*`.
- Clone source with `git clone --depth 1 --branch <tag> <url>` when a tag
  is known; `git checkout <sha>` for commits.
- For Maven: `mvn -q -DskipTests package`. For Gradle: `gradle --no-daemon assemble`.
- For npm: `npm ci --omit=dev` if a lockfile is present; otherwise
  `npm install --legacy-peer-deps`.
- For pip: `pip install --no-cache-dir <pkg>==<version>`.
- For composer: `composer install --no-dev --no-interaction --prefer-dist`.
- EXPOSE the primary port and make it the container CMD's listen address.
- If the upstream ships a Dockerfile, prefer copying its CMD/ENTRYPOINT
  shape verbatim — those have already been validated upstream.

PROBE CONTRACT (strictly enforced):
You MUST emit `probe_overrides.version_check_url` and
`probe_overrides.version_check_pattern` that together PROVE the vulnerable
component is actually running. A generic nginx "welcome" page or a bare
"Hello World" Dockerfile is NOT acceptable — the probe rejects those.

Good examples (version_check_url + version_check_pattern):
- WordPress:  "/wp-login.php"          pattern "wp-login\\.php"
- Jenkins:    "/login"                 pattern "X-Jenkins: ?([0-9.]+)"
- Struts2:    "/showcase.action"       pattern "Struts2? Showcase"
- Confluence: "/login.action"          pattern "Atlassian Confluence"
- APISIX:     "/apisix/admin/routes"   pattern "apisix"

Bad (version_check_pattern will be rejected):
- pattern ".*" or pattern ".+" — trivially matches anything.
- version_check_url omitted when the image is not a known vulhub/vendor tag.

surface_check_url guidance:
- Default to "/" with surface_check_expected_status 200. The root path
  works across product versions and just confirms the HTTP server is up.
- Do NOT use versioned admin API paths as surface_check_url — they change
  between versions and return 404 when the version changes, failing the probe
  even when the service is running. The probe's job is liveness, not auth.

If you cannot identify a reliable version-distinguishing fingerprint,
lower `confidence` and use a non-trivial product name or CSS class as the pattern.
"""


def build_synth_user_prompt(
    intel_json: dict[str, Any],
    refinement_context: Optional[dict[str, Any]] = None,
    *,
    raw_evidence: Optional[dict[str, Any]] = None,
    prior_examples: Optional[list[dict[str, Any]]] = None,
    available_image_tags: Optional[list[str]] = None,
) -> str:
    """
    Render the user prompt for synthesis.

    When `refinement_context` is provided, the LLM is asked to repair a
    previously failed attempt rather than start fresh.

    Optional grounding inputs:

    - ``raw_evidence`` — patch diff and PoC excerpts from intel gathering.
      Source-of-truth signals about the vulnerable surface and entrypoint
      that the structured intel may have flattened.
    - ``prior_examples`` — sanitized compose/Dockerfile artifacts that
      prior strategies (poc_import, source_build) found but did not bring
      to a passing probe. Excellent shape templates even when they failed.
    - ``available_image_tags`` — pre-flight registry hits, used to bias
      the LLM away from hallucinated tags during refinement.
    """
    parts = []
    parts.append("## CVE intel")
    parts.append("```json")
    parts.append(json.dumps(intel_json, indent=2, default=str))
    parts.append("```")

    if raw_evidence:
        patch = (raw_evidence.get("patch_excerpt") or "").strip()
        if patch:
            parts.append("\n## Patch diff (source-of-truth, excerpt)")
            parts.append("```diff")
            parts.append(patch[:6000])
            parts.append("```")
        pocs = raw_evidence.get("poc_excerpts") or []
        if isinstance(pocs, list) and pocs:
            parts.append("\n## Public PoC excerpts (often contain working `docker run` lines)")
            for i, p in enumerate(pocs[:3], 1):
                if not isinstance(p, str) or not p.strip():
                    continue
                parts.append(f"### PoC excerpt {i}")
                parts.append("```")
                parts.append(p[:1800])
                parts.append("```")

    if prior_examples:
        parts.append(
            "\n## Prior-strategy artifacts (these did not pass the probe but"
            " their shape is grounded — adapt rather than re-invent)"
        )
        for ex in prior_examples[:3]:
            label = ex.get("label") or ex.get("strategy") or "prior"
            parts.append(f"### {label}")
            cy = (ex.get("compose_yaml") or "").strip()
            if cy:
                parts.append("```yaml")
                parts.append(cy[:2200])
                parts.append("```")
            df = (ex.get("dockerfile") or "").strip()
            if df:
                parts.append("```dockerfile")
                parts.append(df[:1800])
                parts.append("```")

    if available_image_tags:
        joined = ", ".join(sorted(set(available_image_tags))[:30])
        parts.append(
            f"\n## Verified images (pre-flight checked, prefer these)\n{joined}"
        )

    if refinement_context:
        parts.append("")
        parts.append("## Previous attempt failed — refinement requested")
        prev_spec = refinement_context.get("previous_spec_excerpt", "")
        prev_dockerfile = refinement_context.get("previous_dockerfile", "")
        failure = refinement_context.get("failure", {})
        logs = refinement_context.get("logs_tail", "")
        rewrite_error = refinement_context.get("rewrite_error")
        failed_inventory = refinement_context.get("failed_artifact_inventory") or []
        do_not_propose = refinement_context.get("do_not_propose_images") or []

        parts.append(f"**Failure type:** {failure.get('failure_type')}")
        parts.append(f"**Error summary:** {failure.get('error_summary')}")
        parts.append(f"**Root cause hypothesis:** {failure.get('root_cause_hypothesis')}")
        if failure.get("suggested_refinements"):
            parts.append("**Suggested refinements:**")
            for s in failure["suggested_refinements"]:
                if isinstance(s, dict):
                    parts.append(f"- {json.dumps(s, sort_keys=True)}")
                else:
                    parts.append(f"- {s}")

        if rewrite_error:
            parts.append(
                f"\n**Topology rewrite error from your previous output:** {rewrite_error}\n"
                "Your last YAML failed structural validation. Fix the YAML "
                "shape (services mapping, ports list, networks block) without "
                "changing the chosen image/tag unless that is the actual root cause."
            )

        if do_not_propose:
            parts.append(
                "\n**Do NOT propose these images (already failed this run):**"
            )
            for tag in do_not_propose[:20]:
                parts.append(f"- {tag}")

        if failed_inventory:
            parts.append(
                "\n**Cross-strategy attempt inventory (image → failure type):**"
            )
            for item in failed_inventory[:20]:
                img = item.get("image") or "?"
                ft = item.get("failure_type") or "?"
                strat = item.get("strategy") or "?"
                parts.append(f"- {img} via {strat} → {ft}")

        if prev_spec:
            parts.append("\n### Previous compose (full)")
            parts.append("```yaml")
            parts.append(prev_spec[:4000])
            parts.append("```")

        if prev_dockerfile:
            parts.append("\n### Previous Dockerfile (full)")
            parts.append("```dockerfile")
            parts.append(prev_dockerfile[:3000])
            parts.append("```")

        if logs:
            parts.append("\n### Container log tail")
            parts.append("```")
            parts.append(logs[:3000])
            parts.append("```")

        parts.append(
            "\nProduce a refined spec that addresses the failure. Do not repeat "
            "the same mistake. If the root cause suggests a different image/tag, "
            "switch to a nearby tag (and never one in the do-not-propose list). "
            "If it suggests a missing dependency, add it as a service. "
            "If a startup wizard is needed, add the init steps."
        )
    else:
        parts.append("")
        parts.append("Produce the compose spec now.")

    return "\n".join(parts)


# -------- Source-build synthesis --------

SOURCE_BUILD_SYSTEM = """You are a Dockerfile author specializing in building
vulnerable upstream software from source for security research.

Given a CVE intelligence spec and a best-effort snapshot of the upstream
repository at the vulnerable tag (README, build files, directory listing),
produce a Dockerfile + minimal docker-compose.yml that:

1. Installs build + runtime toolchains appropriate for the language/ecosystem.
2. Clones (or fetches a tarball of) the upstream source at the *vulnerable*
   tag/commit indicated in the intel. Never use `latest` or the default
   branch — the code must be the vulnerable build.
3. Builds and runs the application with the simplest entrypoint that exposes
   the vulnerable surface. Skip optional subsystems (admin UIs, mail relays,
   background workers) unless they are required for the vuln surface.

Output MUST be a single JSON object matching exactly this schema:

{
  "dockerfile": "string (full Dockerfile content)",
  "compose_yaml": "string (full docker-compose.yml that references the
                   Dockerfile via build:.)",
  "primary_service": "string",
  "primary_container_port": 0,
  "expected_startup_seconds": 120,
  "extra_files": {"path": "content", ...},
  "probe_overrides": {
     "version_check_url": "string|null",
     "version_check_pattern": "string|null",
     "surface_check_url": "string|null",
     "surface_check_expected_status": 200
  },
  "source_description": "string",
  "confidence": 0.0
}

Rules:
- Pin concrete toolchain tags (no `:latest`). Example: `maven:3.8-eclipse-temurin-17`.
- Clone the repo with `git clone --depth 1 --branch <tag> <url>` when a tag is known.
  If only a commit is known, clone shallow and `git checkout <sha>`.
- Cache apt/apk installs in a single RUN with `--no-install-recommends` and
  `rm -rf /var/lib/apt/lists/*`.
- For Java: use `mvn -q -DskipTests package` or the ecosystem equivalent.
- For Node: `npm ci --omit=dev` or `yarn install --frozen-lockfile` when a
  lockfile exists; otherwise `npm install --legacy-peer-deps`.
- For Python: prefer `pip install .` inside a venv after `pip install --upgrade pip`.
- For Ruby: `bundle config set --local without 'development test'; bundle install`.
- For Go: `go build ./...` then run the produced binary directly.
- EXPOSE the primary port and make it the container CMD's listen address.
- Never `network_mode: host`. Never publish explicit host ports.
- Do NOT set `restart: always` on the primary service — use `restart: "no"` or omit.
- The PRIMARY service does NOT need a healthcheck; readiness is checked externally.
  Dependency services (databases, caches) MUST have a healthcheck so the primary
  can use `depends_on: {<dep>: {condition: service_healthy}}`. Without this the
  primary starts before the dependency accepts connections and crashes.
  MySQL healthcheck:    test: ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1"]
  PostgreSQL:           test: ["CMD-SHELL", "pg_isready -U postgres"]
  Redis:                test: ["CMD", "redis-cli", "ping"]
  All with: interval: 5s, timeout: 5s, retries: 10
- Keep build under 10 minutes; document in `source_description` if the build
  is expected to be long.
- surface_check_url: default to "/" with surface_check_expected_status 200.
  Do NOT use versioned admin API paths — they return 404 across versions.

PROBE CONTRACT (strictly enforced):
`probe_overrides.version_check_url` + `version_check_pattern` must together
prove the vulnerable build is running. A generic 'It works!' or default
framework landing page is NOT acceptable. Good choices include a page that
echoes the product name, a banner endpoint, or a login form with a
version-specific marker.

No prose outside JSON, no markdown fences.
"""


def build_source_build_user_prompt(
    intel_json: dict[str, Any],
    *,
    repo_url: Optional[str],
    ref: Optional[str],
    build_hints: Optional[dict[str, Any]] = None,
    refinement_context: Optional[dict[str, Any]] = None,
) -> str:
    """Render the user prompt for source-build synthesis."""
    parts: list[str] = ["## CVE intel", "```json", json.dumps(intel_json, indent=2, default=str), "```"]

    parts.append("\n## Upstream source target")
    parts.append(f"- repo_url: {repo_url or 'unknown'}")
    parts.append(f"- ref (tag or commit): {ref or 'unknown'}")

    if build_hints:
        parts.append("\n## Build hints (detected files / ecosystem markers)")
        parts.append("```json")
        parts.append(json.dumps(build_hints, indent=2, default=str))
        parts.append("```")

    if refinement_context:
        parts.append("\n## Previous attempt failed — refinement requested")
        failure = refinement_context.get("failure", {})
        parts.append(f"**Failure type:** {failure.get('failure_type')}")
        parts.append(f"**Error summary:** {failure.get('error_summary')}")
        parts.append(f"**Root cause hypothesis:** {failure.get('root_cause_hypothesis')}")
        if failure.get("suggested_refinements"):
            parts.append("**Suggested refinements:**")
            for s in failure["suggested_refinements"]:
                parts.append(f"- {s}")
        logs = refinement_context.get("logs_tail", "")
        if logs:
            parts.append("\n### Container log tail")
            parts.append("```")
            parts.append(logs[:3000])
            parts.append("```")
        prev = refinement_context.get("previous_dockerfile_excerpt") or ""
        if prev:
            parts.append("\n### Previous Dockerfile (excerpt)")
            parts.append("```dockerfile")
            parts.append(prev[:2500])
            parts.append("```")
        parts.append(
            "\nProduce a refined Dockerfile + compose that addresses the failure."
        )
    else:
        parts.append("\nProduce the Dockerfile + compose now.")

    return "\n".join(parts)


# -------- Diagnosis --------

DIAGNOSE_SYSTEM = """You are triaging a failed Docker Compose provisioning attempt.

Given the compose, the container logs, and any probe results, classify the
failure and propose refinements.

Output MUST be a single JSON object:

{
  "failure_type": "image_not_found|image_pull_denied|build_error|container_exited|container_unhealthy|port_not_listening|endpoint_404|endpoint_5xx|version_mismatch|dependency_missing|config_hardened|network_error|timeout|setup_flow_failed|setup_flow_in_progress|unknown",
  "error_summary": "one sentence",
  "root_cause_hypothesis": "what actually went wrong and why",
  "evidence": ["string excerpt from logs", ...],
  "suggested_refinements": [
     # Each item is EITHER a typed action object OR a free-form string. Prefer
     # typed actions — strategies parse them deterministically.
     {"action": "swap_image", "from": "wp:5.0", "to": "wp:4.9"},
     {"action": "add_service", "name": "mysql", "image": "mysql:5.7",
      "env": {"MYSQL_ROOT_PASSWORD": "root", "MYSQL_DATABASE": "app"}},
     {"action": "set_env", "service": "app", "key": "DEBUG", "value": "1"},
     {"action": "fix_dockerfile_step", "match": "RUN apt-get install -y foo",
      "replacement": "RUN apt-get update && apt-get install -y --no-install-recommends foo"},
     {"action": "add_volume", "service": "app", "host": "./data", "container": "/data"},
     {"action": "increase_startup_timeout", "to_seconds": 180},
     {"action": "add_healthcheck", "service": "mysql",
      "test": ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1"],
      "interval": "5s", "timeout": "5s", "retries": 10},
     "free-form note when no typed action fits"
  ],
  "should_escalate_strategy": false,
  "next_strategy": "vulhub|registry_image|llm_synth|source_build|poc_import|null",
  "confidence": 0.0
}

Guidance on refinements by failure type:
- image_not_found: try a nearby tag or a different registry path.
- build_error: fix the Dockerfile (missing apt pkg, wrong base, bad COPY path).
- container_exited: read stderr carefully.
  * "ECONNREFUSED" or "connection refused" to a dep service (mysql, postgres,
    redis, etc.) at startup = the app started before its dependency was ready.
    Fix: add a healthcheck to the dependency service AND set
    `depends_on: {<dep>: {condition: service_healthy}}` on the primary.
    Use `add_healthcheck` action. This is NOT a missing service — it is a
    startup ordering race.
  * Otherwise: add missing env var, volume, or init command.
- endpoint_404: the vuln endpoint may need a setup wizard or feature flag first.
- version_mismatch: you booted a newer patched build; pin an older tag.
- dependency_missing: add the missing db/cache/queue service.
- config_hardened: disable the mitigation (older config file, flag removal).
- setup_flow_in_progress: the LLM-generated setup flow is converging (each
  refinement reached a deeper step) but ran out of refinement budget. Keep
  the same strategy; the next attempt continues with the full flow history.
- setup_flow_failed: the setup flow is stuck at the same step across ≥3
  refinements. The compose likely doesn't satisfy the flow's preconditions —
  escalate to a different image/tag or to LLM synthesis.

Escalate strategy only when the *current approach* cannot be refined — e.g.,
the image genuinely does not exist anywhere, or the LLM already tried three
registry variants without progress. Otherwise, stay on this strategy and refine.

No prose outside JSON, no markdown fences."""


def build_diagnose_user_prompt(
    *,
    cve_id: str,
    strategy: str,
    compose_yaml: str,
    hard_stdout: str,
    hard_stderr: str,
    container_logs: dict[str, str],
    probe_result: Optional[dict[str, Any]],
    prior_attempt_summary: Optional[str] = None,
    extra_files: Optional[dict[str, str]] = None,
    do_not_propose_images: Optional[list[str]] = None,
) -> str:
    """Render the diagnosis user prompt.

    ``extra_files`` carries Dockerfile / config / entrypoint contents that
    accompany the compose. For build_error / container_exited failures the
    Dockerfile is the artifact that actually failed; sending it lets the
    LLM emit a targeted ``fix_dockerfile_step`` refinement instead of
    generic prose.

    ``do_not_propose_images`` is a blocklist of image:tag combinations that
    have already failed in this run. Pass it through so the LLM does not
    suggest swapping to a known-bad tag.
    """
    parts = [f"## CVE: {cve_id}", f"## Strategy used: {strategy}"]

    parts.append("\n## Compose (rewritten)")
    parts.append("```yaml")
    # Bumped from 3000 to 5000 — we need the full primary service +
    # depends_on + networks block to diagnose dependency_missing reliably.
    parts.append(compose_yaml[:5000])
    parts.append("```")

    if extra_files:
        # Dockerfile first (most common failing artifact), then up to 2 more.
        ordered: list[tuple[str, str]] = []
        for preferred in ("Dockerfile", "dockerfile", "entrypoint.sh", "start.sh"):
            if preferred in extra_files:
                ordered.append((preferred, extra_files[preferred]))
        for k, v in extra_files.items():
            if k in {n for n, _ in ordered}:
                continue
            ordered.append((k, v))
        parts.append("\n## Extra files in build context (Dockerfile etc.)")
        shown = 0
        for name, content in ordered:
            if shown >= 3 or not isinstance(content, str) or not content.strip():
                continue
            lang = "dockerfile" if name.lower().endswith("dockerfile") else ""
            parts.append(f"### {name}")
            parts.append(f"```{lang}")
            parts.append(content[:3000])
            parts.append("```")
            shown += 1

    if do_not_propose_images:
        parts.append("\n## Do NOT propose these images (already failed this run)")
        for tag in do_not_propose_images[:20]:
            parts.append(f"- {tag}")

    if hard_stdout or hard_stderr:
        parts.append("\n## Compose CLI output")
        if hard_stdout:
            parts.append("### stdout")
            parts.append("```")
            parts.append(hard_stdout[-2000:])
            parts.append("```")
        if hard_stderr:
            parts.append("### stderr")
            parts.append("```")
            parts.append(hard_stderr[-2000:])
            parts.append("```")

    if container_logs:
        parts.append("\n## Container logs (tail per service)")
        for name, tail in container_logs.items():
            parts.append(f"### {name}")
            parts.append("```")
            parts.append(tail[-1500:])
            parts.append("```")

    if probe_result:
        parts.append("\n## Probe result")
        parts.append("```json")
        parts.append(json.dumps(probe_result, indent=2, default=str))
        parts.append("```")

    if prior_attempt_summary:
        parts.append("\n## Prior attempts on this CVE")
        parts.append(prior_attempt_summary)

    parts.append("\nClassify and refine now.")
    return "\n".join(parts)


# -------- Lightweight heuristic hints for diagnosis (pre-LLM) --------

HEURISTIC_PATTERNS: list[tuple[str, str]] = [
    # (regex-ish substring, failure_type)
    ("manifest unknown", "image_not_found"),
    ("manifest not found", "image_not_found"),
    ("pull access denied", "image_pull_denied"),
    ("requested access to the resource is denied", "image_pull_denied"),
    ("no such image", "image_not_found"),
    ("failed to solve", "build_error"),
    ("returned a non-zero code", "build_error"),
    ("unable to find image", "image_not_found"),
    ("exited with code", "container_exited"),
    ("connection refused", "port_not_listening"),
    ("404 not found", "endpoint_404"),
    ("502 bad gateway", "endpoint_5xx"),
    ("503 service unavailable", "endpoint_5xx"),
    ("500 internal server error", "endpoint_5xx"),
    ("no route to host", "network_error"),
    ("context deadline exceeded", "timeout"),
    ("timeout", "timeout"),
    # Compose schema validation errors — retrying the same spec will fail again.
    ("must be a string", "config_hardened"),
    ("must be a boolean", "config_hardened"),
    ("must be a number", "config_hardened"),
    ("validating /", "config_hardened"),
]


def guess_failure_type(stdout: str, stderr: str, logs: str) -> Optional[str]:
    """Cheap substring heuristic; returns an EnvFailureType value or None."""
    hay = (stdout + "\n" + stderr + "\n" + logs).lower()
    for needle, ftype in HEURISTIC_PATTERNS:
        if needle in hay:
            return ftype
    return None
