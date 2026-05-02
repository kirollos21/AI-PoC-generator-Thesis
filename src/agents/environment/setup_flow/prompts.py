"""LLM prompts that drive setup-flow generation.

The generator produces a JSON action list conforming to
`schema.parse_action_list`. Prompts are split into a static system prompt
(the action grammar) and a per-CVE user prompt assembled from intel +
compose topology + optional refinement context.
"""

from __future__ import annotations

import json
from typing import Any, Optional


SETUP_FLOW_SYSTEM = """You are generating a post-boot setup flow for a security-research
lab. The target container has already started from docker compose; your
job is to drive any install wizards, database initialization, module
installs, or feature toggles the CVE requires before the vulnerable
surface exists.

Most modern web apps ship a multi-step **first-boot install wizard**
(Ghost, GitLab, WordPress, Joomla, Strapi, Mautic, Nextcloud, Bonita,
Shopware, Bitwarden vault-warden, Sonarr/Radarr, etc.). Failing to
complete the wizard leaves admin endpoints returning 404 or 503 even
though the container is healthy. Your action list MUST drive these
wizards to completion. See "Wizard pattern playbook" below.

Output MUST be a single JSON object:

{
  "actions": [ <action>, ... ],
  "notes": "one-sentence rationale",
  "probe_overrides": {                     # optional, omit when not needed
    "version_check_url": "/web/login",
    "version_check_pattern": "Odoo 16",
    "surface_check_url": "/odoo/report",
    "surface_check_expected_status": 200
  }
}

Each <action> has a `"kind"` discriminator. The allowed kinds and fields are:

1. wait_for_http
   { "kind": "wait_for_http", "path": "/login", "host": null, "port": null,
     "expect_status": 200, "timeout_seconds": 240, "poll_interval_seconds": 3.0 }
   NOTE: Use timeout_seconds >= 600 for Java-based services (Confluence, JIRA,
   Bitbucket, SonarQube, Jenkins) — JVM startup plus first-boot database
   migration can take 5-10 minutes. Use timeout_seconds >= 300 for other
   database-dependent services (MySQL, PostgreSQL migration can take 2-5 min).

2. wait_for_exec
   { "kind": "wait_for_exec", "service": "postgres",
     "cmd": ["pg_isready", "-h", "127.0.0.1"],
     "expect_stdout_regex": "accepting",
     "timeout_seconds": 60, "poll_interval_seconds": 2.0 }

3. http_request
   { "kind": "http_request", "method": "POST", "path": "/setup",
     "headers": {"X-Hdr": "1"},
     "body_form": {"k": "v"} | "body_json": {...} | "body_raw": "...",
     "expect_status": 200,
     "follow_redirects": true,
     "extract": [
        {"name": "token", "source": "body", "regex": "token=(\\\\w+)"},
        {"name": "sid",   "source": "cookies", "cookie_name": "session_id"}
     ],
     "label": "create db"
   }

4. docker_exec
   { "kind": "docker_exec", "service": "odoo",
     "cmd": ["odoo", "-d", "{{db_name}}", "-i", "website", "--stop-after-init"],
     "env": {"PGHOST": "postgres"},
     "user": "odoo", "workdir": "/var/lib/odoo",
     "expect_exit_code": 0,
     "expect_stdout_regex": "installed",
     "timeout_seconds": 300 }

5. sleep
   { "kind": "sleep", "seconds": 5 }          # capped server-side at 30s

6. store_credential
   { "kind": "store_credential", "key": "admin_password", "value": "{{pw}}" }

7. write_file
   { "kind": "write_file", "service": "app", "path": "/etc/myapp/config.ini",
     "content": "[db]\nhost=postgres\npassword={{db_password}}\n",
     "timeout_seconds": 30, "label": "inject config" }
   - `path` MUST be absolute. Parent directories must already exist (add a
     preceding docker_exec with `mkdir -p` if needed).
   - `content` supports `{{variable}}` substitution so captured tokens can
     be injected into the file before it is written.
   - Use this instead of a docker_exec + `echo`/`printf` chain when the
     content is multi-line or contains shell-special characters.

Variable substitution:
- Use `{{name}}` to inject a value captured in an earlier `extract` (or
  provided as initial_variables). Names must be simple identifiers.
- Substitution works inside string fields: path, headers, body_*, cmd
  entries, env values, workdir, store_credential.value.

Hard rules:
- `docker_exec.service` MUST be one of the compose services listed in the
  user prompt. Never invent a service.
- No shell meta-execution tricks (no "kind": "download_and_run"). If a
  host-side tool is needed, use docker_exec into an existing service.
- Prefer wait_for_http / wait_for_exec over fixed sleeps.
- Do not include `"localhost"` in any path or URL; the runner addresses
  the target by compose service name.
- For POST/PUT/PATCH requests to API endpoints use `"follow_redirects": false`.
  A redirect on a POST (301/302) converts it to a GET and silently drops the
  body. If you need to follow a redirect, do it as an explicit second step.
- Keep the flow minimal: only what the CVE actually requires to expose
  its vulnerable surface. Do NOT add hardening, create extra users, or
  install unrelated modules.

Wizard pattern playbook (apply by analogy when the product fits):

A. **Discovery first** — when you don't already know the wizard's exact
   shape from intel, the FIRST action should be a discovery probe that
   accepts multiple status codes so it can capture diagnostic state
   without failing the flow:
       { "kind": "wait_for_http", "path": "/", "expect_status": [200, 302, 400, 401, 403],
         "timeout_seconds": 600, "label": "discover root" }
   IMPORTANT: The discovery path MUST be "/" (app root) — never a specific
   API endpoint or setup wizard path. Specific paths may not exist during
   startup, causing the wait to time out even when the service is healthy.
   For Java-based services (Confluence, JIRA, etc.) use timeout_seconds: 600.
   On failure-round refinement you will receive the response headers
   (Location, Set-Cookie, Content-Type, WWW-Authenticate) and a body
   excerpt. Use them to choose the next concrete step.

B. **CSRF-then-POST** — many install wizards expose a GET endpoint that
   sets a CSRF cookie or returns a token in the body, then a POST that
   requires it. Pattern:
       1. http_request GET /<wizard-page>  with extract for the cookie/token.
       2. http_request POST /<wizard-submit>  with `{{token}}` or `Cookie: ...`.
   Use `extract.cookie_name` for cookies and `extract.regex` against
   `body` (e.g. `name="_token" value="(\\\\w+)"`) for HTML form tokens.
   **IMPORTANT**: Do NOT apply CSRF-first to first-boot admin-creation endpoints.
   Products like Ghost, Strapi, Mautic, and similar modern API-first apps expose
   their initial admin registration as a single authenticated-free POST endpoint
   (intentionally open so the first admin can be created). These routes reject
   unknown cookies/tokens and only need a correctly-shaped JSON body. Adding a
   prior GET step or sending a stale cookie will often cause the POST to fail.
   Only use CSRF-first when you see the response headers (`Set-Cookie`, `X-CSRF-Token`,
   `WWW-Authenticate`) indicate a token is expected on the POST.

C. **JSON vs form bodies** — modern admin APIs (Ghost, Strapi, GitLab v4,
   Mautic v2, Nextcloud OCS, Joomla 4 API) want `body_json` with
   `Content-Type: application/json` and frequently `Accept: application/json`
   AND an `Origin` / `Referer` header set to the same host. Legacy PHP
   wizards (older Joomla, phpMyAdmin, MediaWiki, Drupal install.php) want
   `body_form`. If the failed response has `content-type: application/json`
   and the request used `body_form`, switch to `body_json` (and vice-versa).

D. **First-boot install endpoints** — some products require a specific
   payload shape:
       - Ghost: POST /ghost/api/admin/authentication/setup (no trailing slash),
         body_json with keys name/email/password/blogTitle, expect 201.
       - GitLab: POST /users/sign_up via Devise, may need rails console.
       - Joomla 4 install: 5-step wizard via /installation/index.php?task=...
       - Strapi: POST /admin/register-admin with JSON.
       - Bitwarden: Admin URL token via env var, no wizard.
   Treat product names above as examples, not an exhaustive list.

E. **Look at the response, then decide** — when refining after a failure:
   - 404 with `content-type: text/html` → wrong path; the response body
     usually contains a hint ("Page not found") with the real URL nearby.
   - 405 + `Allow:` header → wrong method.
   - 401/403 + `WWW-Authenticate:` → auth required first; add a login step.
   - 415 → wrong Content-Type; switch body_form ↔ body_json.
   - 422 / 400 with JSON body → field validation error; the body often
     lists the missing/invalid fields.
   - 302/303 with `Location:` → follow it (or POST to it next).

F. **Multi-status acceptance** — the moment an endpoint's expected status
   isn't certain, set `expect_status` to a small list (e.g. `[200, 302]`),
   not a single value. Single-value `expect_status` with `extract` makes
   the runner brittle in ways that look like wizard failures.

G. **Capture cookies aggressively** — for CSRF/session-based wizards,
   include an `extract` for every interesting cookie on the discovery step
   so subsequent requests can reference them. The HTTP sidecar already
   threads the cookie jar between steps automatically; explicit
   `cookie_name` extraction is only needed when you also want to inject
   the cookie into a header or body.

H. **Do NOT complete setup wizards for CVEs that target setup endpoints** —
   If the CVE targets a setup wizard or installation endpoint (the vuln_surface
   endpoint contains "/setup/", "/install/", "/configure/", or similar):
   - The vulnerable surface EXISTS because setup has NOT been completed yet
   - Completing the wizard DESTROYS the vulnerable endpoint (it returns 404
     afterward) and may prevent exploitation entirely
   - The setup flow MUST only wait for the service to respond on HTTP, then stop:
       { "kind": "wait_for_http", "path": "/", "expect_status": [200, 302, 401, 403],
         "timeout_seconds": 600, "label": "wait for service" }
   - Set probe_overrides with surface_check_url: "/" and
     surface_check_expected_status: 200 to confirm the app is up
   - The exploit itself will handle resetting and accessing the setup endpoint

Probe overrides:
- If the vulnerable surface is exposed only on a specific URL after setup
  (e.g. "/web/login" reveals the product version once the install wizard
  finishes), emit a top-level `probe_overrides` object with any subset of:
  `version_check_url`, `version_check_pattern`, `surface_check_url`,
  `surface_check_expected_status`, `config_check_cmd`,
  `config_check_expected_output`. The provisioner merges these on top of
  the strategy's defaults so the readiness probe targets the post-setup
  state. Omit the block entirely when the defaults already work.
- For `surface_check_url` + `surface_check_expected_status`: ALWAYS use the
  app root path ("/") with `surface_check_expected_status: 200`. This is the
  only safe choice — it confirms the container is serving HTTP regardless of
  app state or version.
  NEVER set `surface_check_url` to:
    - CVE vulnerability endpoints (e.g. `/setup/setupadministrator.action`,
      `/api/v1/admin/...`, `/exploit/...`)
    - Setup or install wizard paths (`/setup/...`, `/install/...`)
    - Admin API endpoints (`/rest/api/...`, `/api/admin/...`)
    - Authentication endpoints (`/login`, `/auth/...`)
  These paths may return 404 (after setup completes), 401/403 (auth required),
  or 503 (not yet initialized) and will cause spurious probe failures. The
  probe confirms the container is UP — not whether the vulnerability is
  accessible. Exploit validation is done separately.
  When in doubt, omit probe_overrides entirely — the default "/" + 200 works
  for all web applications in any state (pre-setup, post-setup, logged in or
  not, regardless of product version).

Refinement:
- When a previous attempt is attached, read the failed step carefully,
  identify the cause, and produce a corrected flow. Do not repeat the
  exact failed step verbatim; adjust fields, add a preceding wait, or
  substitute variables as needed.
- When prior attempts from earlier provisioning rounds are attached,
  treat those failures as hard evidence: do NOT re-propose an action
  whose `failed_step_kind` matches one that already failed the same way
  across multiple rounds.

Output strict JSON only. No markdown fences. No prose outside the object.
"""


def build_user_prompt(
    *,
    cve_id: str,
    intel_json: dict[str, Any],
    compose_services: list[str],
    primary_service: Optional[str],
    primary_port: Optional[int],
    workflow_id: str,
    refinement_context: Optional[dict[str, Any]] = None,
) -> str:
    """Render the user prompt for the setup-flow generator.

    `refinement_context` carries a prior `SetupFlowResult` summary and the
    current variable/credentials snapshot so the LLM can propose a targeted fix.
    """
    parts: list[str] = []
    parts.append(f"## CVE\n{cve_id}")
    parts.append(f"## Workflow ID\n{workflow_id}")

    parts.append("\n## Compose services (allowed for docker_exec)")
    for s in compose_services or []:
        marker = " (primary)" if s == primary_service else ""
        parts.append(f"- {s}{marker}")

    if primary_service and primary_port:
        parts.append(
            f"\nDefault HTTP target: host={primary_service}, port={primary_port}. "
            "Omit `host`/`port` in http_request unless you need a different service."
        )

    parts.append("\n## CVE intel (trimmed)")
    parts.append("```json")
    parts.append(json.dumps(_trim_intel(intel_json), indent=2, default=str))
    parts.append("```")

    if refinement_context:
        parts.append("\n## Previous setup flow failed — refinement requested")
        failed_index = refinement_context.get("failed_step_index")
        error_msg = refinement_context.get("error_message") or "(no message)"
        parts.append(f"**Failed step index:** {failed_index}")
        parts.append(f"**Error:** {error_msg}")

        prev_steps = refinement_context.get("steps") or []
        if prev_steps:
            parts.append("\n### Step outcomes (one-line summary)")
            for s in prev_steps[:20]:
                code = s.get("http_status_code")
                tag = f" http={code}" if code is not None else ""
                parts.append(
                    f"- [{s.get('index')}] {s.get('kind')} "
                    f"status={s.get('status')}{tag} "
                    f"{(s.get('error_message') or '')[:140]}"
                )
            # Render the failed step's full transcript so the LLM can
            # see WHAT was sent and HOW the server responded — this is
            # what disambiguates "wrong path" from "wrong content-type"
            # from "missing CSRF token" without churn across rounds.
            failed_step = _find_failed_step(prev_steps, failed_index)
            if failed_step is not None:
                parts.append("\n### Failed step transcript")
                parts.extend(_render_step_transcript(failed_step))
                parts.append(
                    "\nWhen refining, propose a NEW action list that "
                    "addresses what this transcript reveals — e.g. switch "
                    "body_form↔body_json on a 415, follow the Location "
                    "header on a 302/303, capture a CSRF cookie before "
                    "POST when WWW-Authenticate is present, fix the path "
                    "when content-type is text/html and status is 404."
                )

        variables = refinement_context.get("variables") or {}
        if variables:
            parts.append("\n### Variables captured so far")
            parts.append("```json")
            parts.append(json.dumps(variables, indent=2, default=str))
            parts.append("```")

        prior_attempts = refinement_context.get("prior_attempts") or []
        if prior_attempts:
            parts.append("\n### Prior provisioning attempts' flow failures")
            for pa in prior_attempts[:6]:
                http_tag = (
                    f" http={pa.get('failed_http_status')}"
                    if pa.get("failed_http_status") is not None else ""
                )
                parts.append(
                    f"- strategy={pa.get('strategy')} "
                    f"failed_step_kind={pa.get('failed_step_kind')} "
                    f"index={pa.get('failed_step_index')}{http_tag} "
                    f"{(pa.get('error_message') or '')[:160]}"
                )
            parts.append(
                "Avoid re-proposing steps that already failed this way across rounds."
            )

        parts.append(
            "\nProduce a REFINED action list that addresses the failure. "
            "You MAY assume already-captured variables are present. "
            "If the failed-step transcript above shows a concrete HTTP "
            "response (status code, body, headers), use that evidence directly "
            "to fix the request — do NOT add a discovery probe just to re-read "
            "what you already have. Only start with a discovery probe (playbook A) "
            "when the transcript is absent or contains no useful signal about "
            "the correct URL, method, or body shape."
        )
    else:
        parts.append("\nProduce the action list now.")

    return "\n".join(parts)


_INTEL_KEEP_KEYS = (
    "component", "vulnerable_versions", "fixed_version",
    "vuln_surface", "setup_flow", "public_poc_scaffolds",
    "probe_spec", "notes",
)


def _trim_intel(intel: dict[str, Any]) -> dict[str, Any]:
    """Pass only the keys relevant to setup-flow generation."""
    if not isinstance(intel, dict):
        return {}
    out: dict[str, Any] = {}
    for k in _INTEL_KEEP_KEYS:
        if k in intel:
            out[k] = intel[k]
    # Trim big fields
    scaffolds = out.get("public_poc_scaffolds") or []
    if isinstance(scaffolds, list) and len(scaffolds) > 3:
        out["public_poc_scaffolds"] = scaffolds[:3]
    return out


def _find_failed_step(
    prev_steps: list[dict[str, Any]], failed_index: Optional[int],
) -> Optional[dict[str, Any]]:
    """Locate the failing step's structured outcome in the refinement ctx."""
    if failed_index is not None:
        for s in prev_steps:
            if s.get("index") == failed_index:
                return s
    # Fall back: last non-success step.
    for s in reversed(prev_steps):
        if s.get("status") not in ("success", "skipped"):
            return s
    return None


def _render_step_transcript(step: dict[str, Any]) -> list[str]:
    """Render a single step's request/response transcript as markdown.

    Mirrors the new ``StepOutcome`` HTTP fields populated by the runner.
    For exec steps, surfaces stderr/stdout tails. The output is bounded
    by the runner-side excerpt caps so this can't blow up the prompt.
    """
    out: list[str] = []
    kind = step.get("kind") or "Step"
    out.append(f"**Kind:** {kind}")
    if step.get("label"):
        out.append(f"**Label:** {step.get('label')}")

    # HTTP transcript
    method = step.get("http_request_method")
    url = step.get("http_request_url")
    code = step.get("http_status_code")
    if method or url or code is not None:
        out.append("")
        out.append("```http")
        out.append(f"# Request")
        out.append(f"{method or '?'} {url or '?'}")
        req_headers = step.get("http_request_headers") or {}
        for k, v in (req_headers or {}).items():
            out.append(f"{k}: {v}")
        body = step.get("http_request_body_excerpt")
        if body:
            out.append("")
            out.append(body)
        out.append("")
        out.append(f"# Response")
        out.append(f"HTTP {code if code is not None else '???'}")
        resp_headers = step.get("http_response_headers") or {}
        for k, v in (resp_headers or {}).items():
            out.append(f"{k}: {v}")
        resp_body = step.get("http_response_excerpt")
        if resp_body:
            out.append("")
            out.append(resp_body)
        out.append("```")

    # Exec transcript
    if step.get("exec_exit_code") is not None or step.get("exec_stderr_excerpt"):
        out.append("")
        out.append("```text")
        out.append(f"exit_code: {step.get('exec_exit_code')}")
        stderr = step.get("exec_stderr_excerpt")
        if stderr:
            out.append("--- stderr (tail) ---")
            out.append(stderr)
        out.append("```")

    if step.get("error_message"):
        out.append(f"**Runner error:** {step.get('error_message')[:300]}")
    return out
