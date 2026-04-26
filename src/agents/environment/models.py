"""
Data contracts for the LLM-driven environment provisioning subsystem.

All types here are the shared vocabulary between intel gathering,
strategies, probe runner, provisioner repair loop, and the orchestrator.
"""

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class StrategyName(str, Enum):
    """Provisioning strategy identifiers."""

    OVERRIDE = "override"
    VULHUB = "vulhub"
    POC_IMPORT = "poc_import"
    REGISTRY_IMAGE = "registry_image"
    SOURCE_BUILD = "source_build"
    LLM_SYNTH = "llm_synth"


class EnvFailureType(str, Enum):
    """Typed failure modes for environment provisioning."""

    IMAGE_NOT_FOUND = "image_not_found"
    IMAGE_PULL_DENIED = "image_pull_denied"
    BUILD_ERROR = "build_error"
    CONTAINER_EXITED = "container_exited"
    CONTAINER_UNHEALTHY = "container_unhealthy"
    PORT_NOT_LISTENING = "port_not_listening"
    ENDPOINT_404 = "endpoint_404"
    ENDPOINT_5XX = "endpoint_5xx"
    VERSION_MISMATCH = "version_mismatch"
    DEPENDENCY_MISSING = "dependency_missing"
    CONFIG_HARDENED = "config_hardened"
    NETWORK_ERROR = "network_error"
    TIMEOUT = "timeout"
    # Setup-flow plateau-stalled or cap-reached without progress.
    # Implies the compose is wrong — escalate strategy.
    SETUP_FLOW_FAILED = "setup_flow_failed"
    # Setup-flow was converging (deeper steps on later refinements) but
    # we hit the refinement cap. Stay on strategy; next outer attempt
    # continues with the accumulated history.
    SETUP_FLOW_IN_PROGRESS = "setup_flow_in_progress"
    UNKNOWN = "unknown"


class ProvisionStatus(str, Enum):
    """Final status of a provisioning session."""

    READY = "ready"
    FAILED = "failed"
    TIMEOUT = "timeout"
    BUDGET_EXHAUSTED = "budget_exhausted"


# ---------- Intelligence gathering ----------


@dataclass
class ComponentInfo:
    """Vendor/product/ecosystem extracted from CPE + advisories."""

    vendor: Optional[str] = None
    product: Optional[str] = None
    ecosystem: Optional[str] = None  # npm, pypi, maven, gem, go, rust, etc.
    language: Optional[str] = None


@dataclass
class VulnerableSurface:
    """Where and how the vulnerability is exercised."""

    protocol: str = "http"  # http, tcp, grpc, sql, etc.
    endpoint: Optional[str] = None
    method: Optional[str] = None  # GET, POST, ...
    params: list[str] = field(default_factory=list)
    auth_required: bool = False
    preconditions: list[str] = field(default_factory=list)  # e.g., "install wizard completed"
    expected_port: Optional[int] = None


@dataclass
class CandidateImage:
    """A possible Docker image for the vulnerable component."""

    registry: str  # docker.io, ghcr.io, quay.io
    repo: str  # "vulhub/struts2"
    tag: str
    confidence: float = 0.5  # 0.0 - 1.0
    notes: Optional[str] = None


@dataclass
class PoCScaffold:
    """A public PoC repo that may contain setup artifacts."""

    source_url: str
    has_dockerfile: bool = False
    has_compose: bool = False
    dockerfile_path: Optional[str] = None
    compose_path: Optional[str] = None
    setup_steps: list[str] = field(default_factory=list)


@dataclass
class ProbeSpec:
    """Instructions for the dynamic readiness probe."""

    reachability_host: Optional[str] = None  # service name on network
    reachability_port: Optional[int] = None
    version_check_url: Optional[str] = None  # GET this URL
    version_check_pattern: Optional[str] = None  # regex to match in response
    surface_check_url: Optional[str] = None
    surface_check_expected_status: int = 200
    config_check_cmd: Optional[list[str]] = None  # docker exec
    config_check_expected_output: Optional[str] = None


@dataclass
class CVEEnvIntel:
    """
    Structured intelligence gathered from NVD + advisories + patch + PoCs.

    Produced by `src/agents/environment/intel.py`, consumed by every
    strategy. Persistent (cached in DB for 7 days).
    """

    cve_id: str
    component: ComponentInfo = field(default_factory=ComponentInfo)
    vulnerable_versions: list[str] = field(default_factory=list)
    fixed_version: Optional[str] = None

    install_methods: list[str] = field(default_factory=list)  # docker_image, docker_compose, git_tag, tarball
    candidate_images: list[CandidateImage] = field(default_factory=list)
    required_deps: list[str] = field(default_factory=list)  # mysql, redis, rabbitmq, etc.

    vuln_surface: VulnerableSurface = field(default_factory=VulnerableSurface)
    public_poc_scaffolds: list[PoCScaffold] = field(default_factory=list)
    setup_flow: list[str] = field(default_factory=list)  # installer_path, db_seed, feature_toggle
    probe_spec: ProbeSpec = field(default_factory=ProbeSpec)

    notes: str = ""
    confidence: float = 0.5

    # Raw upstream evidence (patch diff, PoC excerpts) preserved so downstream
    # synthesis strategies can ground their authoring choices in the same
    # source material that produced the structured intel. Trimmed by the
    # gatherer to bounded sizes; safe to embed in LLM prompts.
    raw_evidence: dict[str, Any] = field(default_factory=dict)

    # Optional dockerfile-authoring hints emitted by the intel LLM (base
    # image, build commands, run command, entrypoint, env vars). Strategies
    # treat these as suggestions, not mandates.
    dockerfile_hints: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize (for DB cache)."""
        from dataclasses import asdict
        return asdict(self)


# ---------- Environment IR ----------


@dataclass
class PrimaryTarget:
    """The service inside the compose that the exploit targets."""

    service_name: str  # Docker Compose service name (DNS within network)
    container_port: int
    protocol: str = "http"


@dataclass
class EnvironmentSpec:
    """
    Intermediate representation of an environment, produced by strategies.

    Consumed by the provisioner (compose runtime) and the probe runner.
    """

    cve_id: str
    strategy: StrategyName
    workflow_id: str
    workflow_dir: str  # filesystem dir holding the compose + context

    compose_yaml: str  # rewritten compose (workflow-scoped names, external network)
    primary_target: PrimaryTarget
    expected_startup_seconds: int = 30

    extra_files: dict[str, str] = field(default_factory=dict)  # path -> content (Dockerfile, init.sql, etc.)

    # Attribution so the LLM can explain what it tried
    source_description: str = ""
    confidence: float = 0.5

    # Strategy-supplied probe hints. Merged over `intel.probe_spec` at probe time.
    # Keys: version_check_url, version_check_pattern, surface_check_url,
    # surface_check_expected_status.
    probe_overrides: dict[str, Any] = field(default_factory=dict)

    # Tracking across refinement iterations
    refinement_rationale: Optional[str] = None
    prior_attempt_id: Optional[str] = None

    def spec_hash(self) -> str:
        """
        Stable fingerprint of the environment definition.

        Used as the artifact-cache key (`poc-env-cache:{cve}:{hash}`). We
        hash the ingredients that change the built image — compose body,
        Dockerfiles, and referenced extra files — not metadata like
        confidence or the refinement rationale.
        """
        import hashlib

        h = hashlib.sha256()
        h.update(self.cve_id.encode("utf-8"))
        h.update(b"\x00")
        h.update(self.strategy.value.encode("utf-8"))
        h.update(b"\x00")
        h.update((self.compose_yaml or "").encode("utf-8"))
        h.update(b"\x00")
        for rel in sorted(self.extra_files.keys()):
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            h.update((self.extra_files.get(rel) or "").encode("utf-8"))
            h.update(b"\x00")
        return h.hexdigest()


# ---------- Attempt & diagnosis ----------


@dataclass
class AttemptOutcome:
    """Raw result of one provisioning attempt (build/run compose)."""

    attempt_id: str
    strategy: StrategyName
    spec: EnvironmentSpec

    # Hard (compose up) phase
    hard_success: bool = False
    hard_duration_seconds: float = 0.0
    hard_stdout: str = ""
    hard_stderr: str = ""
    hard_exit_code: int = 0

    # Container state
    containers_up: list[str] = field(default_factory=list)  # container IDs actually running
    container_logs: dict[str, str] = field(default_factory=dict)  # name -> tail
    container_exit_codes: dict[str, int] = field(default_factory=dict)  # name -> exit code if died

    # Probe phase
    probe_attempted: bool = False
    probe_success: bool = False
    probe_result: Optional["ProbeResult"] = None

    # Setup-flow phase (optional, runs between containers-up and probe).
    # Populated as a serializable dict so downstream code (diagnoser,
    # reporter) can consume it without importing the setup_flow module.
    setup_flow_ran: bool = False
    setup_flow_completed: bool = False
    setup_flow_skip_reason: Optional[str] = None
    setup_flow_error: Optional[str] = None
    setup_flow_step_summary: list[dict[str, Any]] = field(default_factory=list)
    setup_flow_credentials: dict[str, str] = field(default_factory=dict)
    setup_flow_variables: dict[str, str] = field(default_factory=dict)
    # Refinement telemetry: how many refinement rounds ran inside this
    # single provisioning attempt (0 = only the initial generation),
    # and a per-round trajectory the diagnoser + reporter can inspect.
    setup_flow_refinements: int = 0
    setup_flow_flow_history: list[dict[str, Any]] = field(default_factory=list)

    # Progress score (0.0 - 1.0). See provisioner._compute_progress_score.
    progress_score: float = 0.0

    timestamp: float = field(default_factory=time.time)


@dataclass
class EnvFailureDiagnosis:
    """
    LLM + heuristic diagnosis of a failed attempt. Drives refinement.

    Mirrors FailureAnalysis in src/agents/specialized_exploits/feedback_loop/models.py.
    """

    attempt_id: str
    failure_type: EnvFailureType
    error_summary: str
    root_cause_hypothesis: str
    evidence: list[str] = field(default_factory=list)  # relevant log excerpts

    # Each entry is either a free-form string OR a typed-action dict
    # (see DIAGNOSE_SYSTEM for the action grammar). Strategies parse
    # dicts deterministically and treat strings as hints.
    suggested_refinements: list[Any] = field(default_factory=list)
    should_escalate_strategy: bool = False
    next_strategy: Optional[StrategyName] = None

    confidence: float = 0.5


@dataclass
class ProbeResult:
    """Output of the readiness probe."""

    passed: bool
    reachability_ok: bool = False
    version_ok: bool = False
    surface_ok: bool = False
    config_ok: bool = False

    version_observed: Optional[str] = None
    surface_status_code: Optional[int] = None
    raw_response_excerpt: Optional[str] = None
    error_message: Optional[str] = None

    probe_duration_seconds: float = 0.0

    # Introspection on the required-version gate (used by reporter + diagnoser)
    version_match_required: bool = False
    version_match_satisfied: bool = False


# ---------- Handle (the only thing the orchestrator sees) ----------


@dataclass
class EnvironmentHandle:
    """
    Single source of truth that crosses the agent boundary.

    Consumed by: orchestrator, generator (via payload), validator, reporter.
    Produced by: EnvironmentAgent.
    """

    workflow_id: str
    cve_id: str
    status: ProvisionStatus

    # What the runner uses (set when status == READY)
    target_url_internal: Optional[str] = None  # http://poc-wf-abc-app:80
    target_url_external: Optional[str] = None  # http://localhost:54321 (host-mapped)
    workflow_network_name: Optional[str] = None  # poc-wf-abc
    callback_host: Optional[str] = None  # host.docker.internal (for OOB)

    credentials: dict[str, str] = field(default_factory=dict)
    setup_hints: list[str] = field(default_factory=list)
    readiness_proof: Optional[ProbeResult] = None

    # Used by validator to attach runner
    primary_service_name: Optional[str] = None
    primary_container_port: Optional[int] = None

    # Always populated so reporter has context
    strategy_used: Optional[StrategyName] = None
    attempts_made: int = 0
    wallclock_seconds: float = 0.0
    llm_calls_made: int = 0

    # Failure path
    diagnostics: dict[str, Any] = field(default_factory=dict)
    attempt_history: list[dict[str, Any]] = field(default_factory=list)  # serialized AttemptOutcome tails

    def is_ready(self) -> bool:
        return self.status == ProvisionStatus.READY

    def to_dict(self) -> dict[str, Any]:
        """Serialize for message payload."""
        from dataclasses import asdict
        d = asdict(self)
        # Enum serialization
        d["status"] = self.status.value
        if self.strategy_used is not None:
            d["strategy_used"] = self.strategy_used.value
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EnvironmentHandle":
        """Deserialize from message payload."""
        data = dict(data)
        data["status"] = ProvisionStatus(data["status"])
        if data.get("strategy_used"):
            data["strategy_used"] = StrategyName(data["strategy_used"])
        readiness = data.get("readiness_proof")
        if isinstance(readiness, dict):
            data["readiness_proof"] = ProbeResult(**readiness)
        return cls(**data)


# ---------- Budget tracker ----------


@dataclass
class ProvisionBudget:
    """
    Budget state tracked across the repair loop.

    Increments inline from provisioner + strategies; checked before every
    expensive operation (LLM call, docker op, probe).
    """

    # Caps (from EnvironmentSettings)
    max_wallclock_seconds: int = 1800
    max_attempts: int = 6
    max_llm_calls: int = 20
    # Extra slots for setup_flow continuation attempts (setup_flow_in_progress).
    # These don't count against max_attempts because they carry accumulated flow
    # history and represent convergence progress, not fresh starts.
    max_setup_flow_continuations: int = 4
    plateau_window: int = 3
    min_progress_improvement: float = 0.1

    # Running counters
    started_at: float = field(default_factory=time.time)
    attempts_made: int = 0
    setup_flow_continuations_made: int = 0
    llm_calls_made: int = 0
    progress_scores: list[float] = field(default_factory=list)

    def wallclock_elapsed(self) -> float:
        return time.time() - self.started_at

    def wallclock_remaining(self) -> float:
        return max(0.0, self.max_wallclock_seconds - self.wallclock_elapsed())

    def can_attempt(self) -> tuple[bool, Optional[str]]:
        """Return (allowed, reason_if_blocked)."""
        # Wallclock and LLM caps are unconditional — continuation slots cannot extend them.
        if self.wallclock_elapsed() >= self.max_wallclock_seconds:
            return False, f"wall-clock cap reached ({self.max_wallclock_seconds}s)"
        if self.llm_calls_made >= self.max_llm_calls:
            return False, f"LLM call cap reached ({self.max_llm_calls})"
        if self.attempts_made >= self.max_attempts:
            if self.setup_flow_continuations_made >= self.max_setup_flow_continuations:
                return False, f"attempt cap reached ({self.max_attempts})"
            # Allow continuation attempts even after main cap if continuation budget remains.
        return True, None

    def detect_plateau(self) -> bool:
        """True if the last `plateau_window` progress scores varied less than threshold."""
        if len(self.progress_scores) < self.plateau_window:
            return False
        recent = self.progress_scores[-self.plateau_window:]
        variance = max(recent) - min(recent)
        return variance < self.min_progress_improvement

    def record_attempt(self, progress_score: float) -> None:
        self.attempts_made += 1
        self.progress_scores.append(progress_score)

    def record_setup_flow_continuation(self, progress_score: float) -> None:
        """Record a setup_flow_in_progress continuation — uses separate budget slot."""
        self.setup_flow_continuations_made += 1
        self.progress_scores.append(progress_score)

    def record_llm_call(self, n: int = 1) -> None:
        self.llm_calls_made += n
