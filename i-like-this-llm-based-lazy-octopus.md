# Plan: LLM-driven, CVE-only Environment Provisioning

## Context

Today's environment provisioning is static and fragile. Three independent subsystems overlap but don't cooperate:

- `src/agents/target_manager.py:30-80` — `TargetManager.TARGET_CONFIGS` is a hardcoded dict of 5 images keyed by *vulnerability class* (sqli → DVWA, rce → vaas-cve-2014-6271, etc.). Any CVE outside those 5 classes (or outside those specific images) falls through to a useless `sleep infinity` default.
- `src/agents/environment_builder/builder.py:30-471` — template-based multi-container builder, but only 5 hand-written templates; keyed by class, not CVE.
- `src/agents/validator_agent.py:391-454` — the validator spins up *its own* runner container on *its own* network (`poc-validation-network`), separately from wherever the target was deployed.

Consequence: two error classes we hit regularly are structural, not transient:
1. "Docker exploit container cannot reach the host" — runner and target end up on different networks, or generator told the LLM `localhost:8090` while the validator's runner's localhost is itself.
2. "No running instance detected on localhost:8090" — the generator was given one `target_url`, the validator uses another; service-name DNS (`http://1panel:80`) works inside the bridge network but the LLM emitted `localhost`.
3. CVE-specific environments go unused — `vulhub/environments.toml` indexes ~148 per-CVE compose files and nothing reads them.

**Intended outcome:** a CVE ID in, a reliably running vulnerable environment out, for *any* CVE (not only curated ones). Reliability comes from a closed-loop LLM agent that gathers intel → picks a strategy → provisions → probes → diagnoses failure → refines → retries within a budget. A single `EnvironmentHandle` is the only source of truth for `target_url`, eliminating generator/validator drift. When everything fails, the final report is **honest**: we tell the user what we tried, what broke, and what the environment looked like — we do not silently report an exploit as unvalidated.

## Architecture overview

A new **`EnvironmentAgent`** replaces the environment-setup responsibilities of `TargetManager`, `EnvironmentBuilder`, and the ad-hoc network code in `ValidatorAgent`. It sits between `ANALYZING` and `GENERATING` in the workflow (same point `target_manager.deploy_target` is called today at `src/orchestration/orchestrator.py:663-676`), and consumes the scraping + analysis results already in `state_machine.context`.

Internally the agent is structured as an **iterative provisioner** (mirroring `src/agents/specialized_exploits/feedback_loop/iterative_generator.py:83-301`):

```
gather_intel(cve) → pick_strategy(intel) → provision(attempt)
  → probe(attempt) → if pass: emit EnvironmentHandle
                   → if fail: diagnose(attempt, logs) → refine → retry
  budget: wall-clock + attempt count + LLM-call count
```

## Data contracts

All new dataclasses live in `src/agents/environment/models.py` (new file; parallels `src/agents/environment_builder/models.py` which we're repurposing/deprecating).

### `CVEEnvIntel`
Structured output of intelligence gathering (LLM-extracted from NVD + advisories + patch diff + PoCs):
- `component`: `{vendor, product, ecosystem}` — from CPE
- `vulnerable_versions`, `fixed_version`
- `install_methods`: ordered list of viable approaches (docker_image, docker_compose, git_tag, tarball)
- `candidate_images`: `[{registry, repo, tag, confidence}]`
- `required_deps`: `[db, cache, queue, ...]`
- `vuln_surface`: `{endpoint, method, params, auth_required, preconditions}` — informs the probe
- `public_poc_scaffolds`: `[{source_url, dockerfile?, compose?, steps?}]`
- `setup_flow`: `[installer_path?, db_seed?, feature_toggle?]`
- `probe_spec`: instructions for dynamic readiness probe

### `EnvironmentSpec`
The IR produced by any strategy:
- `cve_id`, `source` ∈ {vulhub, poc_import, registry, source_build, llm_synth, override}
- `compose_yaml`: the rewritten compose (workflow-scoped names, our network, labeled)
- `primary_target`: `{service_name, container_port, protocol, probe}`
- `expected_startup_seconds`
- `resource_limits`

### `EnvironmentHandle`
What the orchestrator consumes, the single source of truth:
- `target_url_internal` — what the runner uses (e.g., `http://1panel-cve-abc123-app:80`)
- `target_url_external` — host-side URL for reports and manual debugging
- `workflow_network_name` — validator attaches runner here
- `callback_host` — `host.docker.internal` (with `--add-host` injected) for blind/OOB exploits
- `credentials`, `setup_hints`
- `readiness_proof` — the actual probe response, so the LLM can use "known good baseline" in refinement
- `status` ∈ {ready, failed}, `diagnostics` (on failure)

### `AttemptOutcome` + `EnvFailureDiagnosis`
Mirrors `ExecutionFeedback` + `FailureAnalysis` from the exploit loop (`src/agents/specialized_exploits/feedback_loop/models.py:14-28`). Typed failure enum: `IMAGE_NOT_FOUND`, `BUILD_ERROR`, `CONTAINER_EXITED`, `PORT_NOT_LISTENING`, `ENDPOINT_404`, `VERSION_MISMATCH`, `DEPENDENCY_MISSING`, `CONFIG_HARDENED`, `UNKNOWN`.

## Strategy portfolio

Each strategy is a plugin under `src/agents/environment/strategies/`, implementing `Strategy.build(intel) → EnvironmentSpec`. Resolver tries them in order of confidence, with per-strategy short-circuit heuristics based on `CVEEnvIntel`. Phase 1 runs sequentially; Phase 3 can race cheap ones in parallel.

1. **`VulhubStrategy`** (`strategies/vulhub.py`) — looks CVE up in `vulhub/environments.toml`, reads the existing `vulhub/<path>/docker-compose.yml`, rewrites service names + network. Highest confidence for its ~148 CVEs. *No existing reader* — we add a TOML parser.
2. **`PoCImportStrategy`** (`strategies/poc_import.py`) — if `CVEEnvIntel.public_poc_scaffolds` contains a Dockerfile/compose, sanitize and adopt. Reuses `src/agents/specialized_exploits/source_code_fetcher.py` for GitHub retrieval; extends it to fetch `Dockerfile`/`docker-compose.yml` by path.
3. **`RegistryImageStrategy`** (`strategies/registry_image.py`) — probes Docker Hub/GHCR/Quay manifest endpoints (public, unauthenticated) for tags matching `vulnerable_versions`. Generates a minimal compose with deps from `intel.required_deps`.
4. **`SourceBuildStrategy`** (`strategies/source_build.py`) — clones upstream at the vulnerable tag, asks the LLM to synthesize a Dockerfile grounded in ecosystem conventions (Maven/Gradle/npm/Bundler/pip). Slower, broader coverage.
5. **`LLMSynthStrategy`** (`strategies/llm_synth.py`) — fully LLM-generated compose + Dockerfile from `CVEEnvIntel`. Also the landing spot for the repair loop when other strategies fail: given a failed attempt + diagnosis, produce a refined spec.
6. **`OverrideStrategy`** — `--compose-file path` escape hatch; highest priority when set.

## Repair loop (reliability engine)

`src/agents/environment/provisioner.py` implements the loop, directly mirroring `IterativeExploitGenerator.generate_with_feedback()` (`src/agents/specialized_exploits/feedback_loop/iterative_generator.py:83-301`):

```python
while budget.remaining():
    spec = current_strategy.build(intel, previous_diagnosis)
    outcome = await run_compose_up(spec)            # pull, build, start
    if outcome.hard_failure:
        diagnosis = diagnose(outcome, intel)
        # refine or escalate to next strategy
        continue
    probe_result = await run_probe_from_runner(spec)
    if probe_result.passed:
        return EnvironmentHandle.from(spec, probe_result)
    diagnosis = diagnose(probe_result, outcome, intel)
    strategy_decision = next_step(diagnosis, strategy_scoreboard)
    # stay on strategy if refinable, else escalate portfolio
```

- **Diagnosis** reuses the `FailureAnalyzer` pattern (`src/agents/specialized_exploits/feedback_loop/failure_analyzer.py:37-290`) but with env-specific regex sets (Docker CLI errors, compose errors, container exit codes, probe HTTP bodies) plus an LLM call for unfamiliar failures.
- **Refinement prompts** live in `src/agents/environment/prompts.py`, patterned after `src/agents/specialized_exploits/feedback_loop/prompt_builder.py`. One guidance dict per failure type ("image not found → try nearby tags", "container exited → read logs, add missing env/volume/init", "endpoint 404 → check setup-flow preconditions").
- **Plateau detection** identical to the exploit loop: variance of last 3 "progress scores" < `min_improvement`. Progress score here is: 0 (nothing came up) → 0.25 (container up) → 0.5 (port listening) → 0.75 (endpoint responds) → 1.0 (vuln endpoint in vulnerable state).

## Dynamic readiness probe

Runs **from inside the runner container** on the workflow network — so if the runner can't reach vulnerable state, the exploit definitely won't, and we find out before spending generation tokens. Four checks, each derived from `CVEEnvIntel.probe_spec`:

1. **Reachability** — TCP connect to `service_name:port`.
2. **Version check** — HTTP header / banner / file content confirms the vulnerable version is running (not a newer patched build).
3. **Surface check** — the endpoint/entrypoint implicated by the CVE responds in an unexploited baseline (e.g., login page renders, API returns expected schema).
4. **Config check** (when applicable) — a flag/setting the vuln depends on is active.

Probe runner: a short Python script shipped into an ephemeral runner container on the same network. Output becomes `readiness_proof` on the handle, so downstream refinement (if validation fails later) has a "known good baseline" for the LLM to compare against.

## Network topology

Pinned, one shape everywhere. Kills both reported error classes by construction.

- One Docker network per workflow: `poc-wf-{workflow_id}` (created by the `EnvironmentAgent`, torn down with workflow).
- Target compose is **rewritten** to attach to that external network alongside its internal links.
- Validator runner is attached to the same network; addresses the target by Docker DNS service name (`http://1panel:80`). **Never `localhost` in exploit code.**
- Host-side callback (for blind RCE / OOB) → runner launched with `--add-host=host.docker.internal:host-gateway`, exposed as `CALLBACK_HOST` env var.
- Host-side debugging access → map target ports to `0` (kernel-chosen high port), surface the mapping in `target_url_external`.

## Integration points (orchestrator + agents)

### New `EnvironmentAgent`
`src/agents/environment/agent.py` — subclasses `BaseAgent` (`src/agents/base_agent.py`). Registers a new capability:
- `ActionType.PROVISION_ENVIRONMENT` (new, added to `src/communication/protocol.py`)
- payload: `{cve_id, analysis, scraping, workflow_id}`
- returns: `EnvironmentHandle`
- timeout: 1800s (wall-clock budget)

### Orchestrator changes (`src/orchestration/orchestrator.py`)
Replace the two inline `target_manager.deploy_target(...)` calls (lines 663-676 and 857-876) with:

1. In `_start_generation` (now `_provision_and_start_generation`): before sending `GENERATE_EXPLOIT`, send `PROVISION_ENVIRONMENT` to the environment agent, wait for the `EnvironmentHandle`, store it in `state_machine.context.metadata["environment_handle"]`, and pass `target_url=handle.target_url_internal` into the generation payload (replacing `"http://localhost:8080"` default at line 653).
2. In `_start_validation`: read `environment_handle` from metadata; if provisioning failed terminally, skip validation and **route straight to reporting with honest diagnostics** (we add the handle's `diagnostics` field into the scraping/analysis payload so the reporter surfaces it — see "Honest reporting" below).

### Validator changes (`src/agents/validator_agent.py`)
- Remove `_create_default_container`'s network-mode branching (lines 391-454). Runner always joins `handle.workflow_network_name`, always uses `handle.target_url_internal`.
- Remove `_ensure_validation_network` — the env agent owns network lifecycle.
- `_handle_setup_environment` becomes a thin pass-through to the env agent (or deprecated — see below).

### Workflow state machine (`src/orchestration/workflow.py`)
Add a new state: `PROVISIONING_ENV` between `ANALYZING` and `GENERATING`. Transitions:
- `ANALYZING → PROVISIONING_ENV` (on analysis success)
- `PROVISIONING_ENV → GENERATING` (env ready)
- `PROVISIONING_ENV → REPORTING` (env failed — honest path, skip generation/validation)

## Honest reporting on env failure

If provisioning exhausts budget with no success:
- `EnvironmentHandle` returned with `status=failed` and `diagnostics = {attempts: [...], final_diagnosis: ..., suggested_manual_fix: ...}`.
- Orchestrator skips generation + validation, transitions straight to `REPORTING`.
- `ReportingAgent` section "Environment provisioning" explicitly reports:
  - strategies attempted,
  - why each failed (last 200 lines of logs per attempt),
  - the LLM's final diagnosis,
  - a candidate compose file the user could manually review.
- Final report explicitly does **not** claim the exploit couldn't be validated — it distinguishes "couldn't build a target" from "exploit didn't work".

## Caching (so this is economically sane)

Three layers, all reuse existing infra:

1. **Intel cache** — new `CVEEnvIntelRepository` backed by the DB (`src/data_ingestion/knowledge_module/repository.py`). Keyed by `cve_id`. Reuses `Vulnerability` model's `nvd_data` JSONB pattern. TTL: 7 days (component CVE info rarely changes).
2. **Strategy resolution cache** — Redis, keyed `env:strategy:{cve_id}`, value = `{strategy, spec_hash, success_ts}`. Reuses `src/communication/redis_client.py` (has `get/set` with JSON serialization at lines 117+).
3. **Built artifact cache** — `docker commit` the successful post-setup state into a local image tagged `poc-env-cache:{cve_id}:{spec_hash}`. Future runs of the same CVE reuse it, skipping build + install wizard + DB seed. Labels enable reaping.
4. **Negative cache** — record `(cve_id, strategy)` → `last_failure_signature`, so the loop doesn't retry a known-dead strategy until the signature changes.

## Budget

User constraint: "more time OK, not much more money."

- **Per-CVE wall-clock:** 30 min hard cap (Confluence/GitLab class apps legitimately need this).
- **Per-CVE LLM calls:** ≤ 20 (1 intel + ≤5 synthesis + ≤10 diagnoses + headroom). At Haiku 4.5 pricing with `src/agents/specialized_exploits/llm_client.py`, roughly $0.30–$0.50 per hard CVE.
- **Per-attempt sub-budgets:** image pull 5 min, build 10 min, boot 5 min, probe 2 min.
- **Attempt cap:** 6 (matches `feedback_max_iterations=5` pattern in `ValidationSettings`).
- **Plateau:** 3 consecutive attempts with no progress score improvement → exit with honest diagnostics.
- Budget state tracked in `ProvisionBudget` dataclass, passed through the loop; every LLM call, docker op, and probe increments counters.

New `EnvironmentSettings` (add to `src/config/settings.py`) exposes these with env-prefix `ENV_` so they can be tuned without code changes.

## Deprecations

Staged so we never break a working run:

**Phase 1 (keep legacy as fallback):**
- `TargetManager` still registered, but the orchestrator calls `EnvironmentAgent` first. `TargetManager` only fires if env agent isn't available (graceful degradation during rollout).

**Phase 2 (remove legacy):**
- Delete `src/agents/target_manager.py` and its callsites.
- Delete `src/agents/environment_builder/templates/*_template.py` (sqli, xss, rce, postgresql, redis).
- Repurpose `src/agents/environment_builder/builder.py` → rename to `src/agents/environment/compose_runtime.py`; keep only the low-level "run a compose and track containers" plumbing. The template system goes.
- Consolidate settings drift: `DockerSettings.network_name` (`poc-sandbox`) and `ValidationSettings.target_network_name` (`poc-validation-network`) collapse into per-workflow `poc-wf-{id}` naming owned by the env agent. Remove the two static fields.
- Remove `ActionType.SETUP_ENVIRONMENT` handler from `ValidatorAgent` (`src/agents/validator_agent.py:208-269`).

## Phased implementation

### Phase 1 — core loop (biggest ROI)
Files to create:
- `src/agents/environment/__init__.py`
- `src/agents/environment/agent.py` — `EnvironmentAgent(BaseAgent)`
- `src/agents/environment/models.py` — `CVEEnvIntel`, `EnvironmentSpec`, `EnvironmentHandle`, `AttemptOutcome`, `EnvFailureDiagnosis`, `ProvisionBudget`
- `src/agents/environment/intel.py` — intel gathering; reuses `NVDScraper`, `GitHubScraper`, `patch_diff_analyzer`, `ExploitLLMClient`
- `src/agents/environment/provisioner.py` — the repair loop
- `src/agents/environment/probe.py` — dynamic readiness probe runner
- `src/agents/environment/topology.py` — network + compose rewriting + `host.docker.internal` injection
- `src/agents/environment/strategies/` — `vulhub.py`, `registry_image.py`, `llm_synth.py` (the three essential strategies for Phase 1)
- `src/agents/environment/prompts.py` — env-specific system + user prompts, per-failure guidance
- `src/agents/environment/vulhub_index.py` — parser for `vulhub/environments.toml`

Files to modify:
- `src/communication/protocol.py` — add `ActionType.PROVISION_ENVIRONMENT`
- `src/orchestration/workflow.py` — add `PROVISIONING_ENV` state + transitions
- `src/orchestration/orchestrator.py` — replace both `target_manager.deploy_target` callsites (lines 663-676, 857-876) with env-agent request; add `_handle_provision_response` handler
- `autonomous_pipeline.py` — instantiate `EnvironmentAgent` alongside other agents
- `src/config/settings.py` — add `EnvironmentSettings` class
- `src/agents/validator_agent.py` — consume `environment_handle` from payload, attach runner to `workflow_network_name`, drop `_ensure_validation_network`

Success bar for Phase 1: any CVE that exists in vulhub works end-to-end; any CVE whose vulnerable component has a Docker Hub tag works end-to-end; any other CVE gets at least one LLM-synth attempt and produces honest diagnostics on failure.

### Phase 2 — broaden strategy coverage + remove legacy
- Add `PoCImportStrategy`, `SourceBuildStrategy`, `OverrideStrategy`.
- Delete legacy `TargetManager`, template modules, `SETUP_ENVIRONMENT` handler.
- Add built-artifact `docker commit` cache.

### Phase 3 — hardening + scale
- Portfolio racing (parallel strategies, first-to-ready wins).
- Startup reaper (on EnvAgent startup: list containers/networks labeled `poc-generator.workflow=*`, clean orphans whose workflows aren't active).
- Cross-workflow parallelism stress-tested.

## Reused existing components (explicit)

| Need | Reuse | Path |
|------|-------|------|
| LLM calls (intel, synth, diagnosis) | `ExploitLLMClient` | `src/agents/specialized_exploits/llm_client.py:41-507` |
| CVE data (NVD) | `NVDScraper` | `src/data_ingestion/scrapers/nvd_scraper.py:63-177` |
| Advisories, patches, PoCs | `GitHubScraper`, `SourceCodeFetcher` | `src/data_ingestion/scrapers/github_scraper.py`, `src/agents/specialized_exploits/source_code_fetcher.py` |
| Endpoint/param attacker-control intel | `PatchAnalysisResult` | `src/agents/specialized_exploits/patch_diff_analyzer.py` |
| Loop structure | `IterativeExploitGenerator` | `src/agents/specialized_exploits/feedback_loop/iterative_generator.py:83-301` |
| Failure classification | `FailureAnalyzer` + `ErrorType` enum | `src/agents/specialized_exploits/feedback_loop/failure_analyzer.py:37-290`, `models.py:14-28` |
| Prompt composition | `FeedbackPromptBuilder` | `src/agents/specialized_exploits/feedback_loop/prompt_builder.py:501-611` |
| Agent plumbing | `BaseAgent` | `src/agents/base_agent.py:47-164` |
| Capability registration | `AgentCapability`, `AgentRegistry` | `src/communication/agent_registry.py:36-42` |
| Redis cache | `RedisClient` | `src/communication/redis_client.py:22-422` |
| DB cache | `Database`, repositories | `src/data_ingestion/knowledge_module/database.py`, `repository.py` |
| Compose IR fragments | existing dataclass serializers (keep) | `src/agents/environment_builder/models.py:113-225` (`to_docker_compose` methods) |

## Verification

End-to-end, layered:

1. **Unit tests** (`tests/test_environment/` — new):
   - `test_vulhub_index.py`: parse `vulhub/environments.toml`, assert lookup `CVE-2024-39907 → "1panel/CVE-2024-39907"`.
   - `test_topology.py`: given a sample vulhub compose, assert the rewritten compose attaches to `poc-wf-<id>`, uses workflow-scoped container names, and exposes host ports as `0`.
   - `test_intel.py`: mock the LLM + scrapers; assert a `CVEEnvIntel` shape.
   - `test_failure_diagnosis.py`: simulate each `EnvFailureType`; assert the refinement prompt includes the right guidance.
   - `test_budget.py`: assert the loop exits on wall-clock, attempt cap, and plateau.

2. **Integration tests** (`tests/integration/`):
   - `test_env_agent_vulhub_path.py`: run `EnvironmentAgent.provision("CVE-2024-39907")` against real Docker, assert `EnvironmentHandle.status == "ready"` and the probe passes.
   - `test_env_agent_registry_path.py`: a CVE with no vulhub entry but a clean Docker Hub tag (e.g., `CVE-2017-5638` / Struts 2.5.10); same assertion.
   - `test_env_agent_honest_failure.py`: a fabricated CVE with no intel; assert the agent exits within budget, status `failed`, diagnostics include at least 3 attempt records.

3. **End-to-end** (`autonomous_pipeline.py`):
   - Run against a known vulhub CVE (CVE-2024-39907): generator must see `target_url=http://<workflow>-1panel-app:80`; validator's runner must reach it from the same network; report must show validation outcome.
   - Run against an out-of-vulhub CVE (Struts CVE-2017-5638): same path via `RegistryImageStrategy`.
   - Run against a deliberately-impossible CVE: final report must contain an "Environment provisioning" section with attempts and diagnoses — no silent skips.

4. **Manual teardown verification**: after any run, `docker ps -a --filter label=poc-generator.workflow=<id>` returns empty; `docker network ls --filter name=poc-wf-<id>` returns empty; on crash, the startup reaper (Phase 3) cleans orphans.

5. **Budget sanity**: instrument the LLM call counter; run 10 diverse CVEs; assert mean LLM calls ≤ 15, max ≤ 20, mean wall-clock ≤ 10 min.

## Open items to confirm before coding

1. **TargetManager removal timing** — Phase 1 keeps it as fallback; Phase 2 deletes. Acceptable, or delete day one?
2. **Intel caching scope** — DB-backed (persistent, cross-run) vs Redis-only (per-instance). I chose DB for intel, Redis for strategy resolution. OK?
3. **Protocol coverage in Phase 1** — plan assumes HTTP-first; vulhub has DB-only, MQ, RPC targets. Punt those to Phase 2 probe extensions, or force Phase 1 to cover them from the start?
4. **Honest-failure path in reporter** — I'm adding an "Environment provisioning" section to the existing report template. Is that the right surface, or do you want a separate failure report?
