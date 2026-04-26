"""
Typed action schema for post-boot setup flows.

Every action the LLM can emit is one of a fixed set of subclasses here.
The runner never executes freeform strings: each field is validated by
`schema.parse_action_list` before execution, and variable substitution
is limited to the named fields declared in each action class.

Invariants (enforced by schema.py):

- `ExtractSpec` requires exactly one of {regex, json_path, header_name, cookie_name}.
- `HttpRequest` cannot carry both `body_form` and `body_json`.
- `Sleep.seconds` is clamped to <= 30.0.
- `DockerExec.service` must match a service present in the workflow compose.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Union


# -------- Extraction --------


@dataclass
class ExtractSpec:
    """Capture a value from a step result into the variable namespace.

    Exactly one of {regex, json_path, header_name, cookie_name} must be set.
    `source` selects which part of the response/result to pull from.
    """

    name: str  # variable name, used later as {{name}}
    source: str  # "body" | "headers" | "stdout" | "cookies" | "status_code"
    regex: Optional[str] = None  # first capture group is the extracted value
    json_path: Optional[str] = None  # dotted path into JSON body (e.g. "data.token")
    header_name: Optional[str] = None  # case-insensitive
    cookie_name: Optional[str] = None
    required: bool = True  # if False, missing extraction doesn't fail the step
    default: Optional[str] = None  # used when required=False and capture misses


# -------- Actions --------


@dataclass
class HttpRequest:
    """Single HTTP request against a service on the workflow network."""

    method: str = "GET"  # GET|POST|PUT|DELETE|PATCH|HEAD
    host: Optional[str] = None  # defaults to primary_target.service_name
    port: Optional[int] = None  # defaults to primary_target.container_port
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    body_form: Optional[dict[str, str]] = None  # x-www-form-urlencoded
    body_json: Optional[Any] = None  # application/json
    body_raw: Optional[str] = None  # raw body bytes (when neither form nor json applies)
    # Expected response gating:
    expect_status: Optional[Union[int, list[int]]] = None  # default: 2xx/3xx
    expect_body_regex: Optional[str] = None
    follow_redirects: bool = True
    timeout_seconds: float = 30.0
    max_retries: int = 2  # retry on connection errors / 5xx
    retry_delay_seconds: float = 2.0
    # Extraction into variables:
    extract: list[ExtractSpec] = field(default_factory=list)
    # Free-form label for diagnostics:
    label: Optional[str] = None


@dataclass
class DockerExec:
    """`docker exec` into a workflow-scoped service container."""

    service: str  # compose service name; resolved to poc-wf-<wf>-<service>
    cmd: list[str] = field(default_factory=list)
    timeout_seconds: float = 60.0
    expect_exit_code: int = 0
    expect_stdout_regex: Optional[str] = None
    extract: list[ExtractSpec] = field(default_factory=list)
    workdir: Optional[str] = None
    env: dict[str, str] = field(default_factory=dict)  # passed via docker exec -e
    user: Optional[str] = None  # docker exec -u
    label: Optional[str] = None


@dataclass
class WaitForHttp:
    """Poll an HTTP endpoint until it matches expectations or times out."""

    host: Optional[str] = None
    port: Optional[int] = None
    path: str = "/"
    expect_status: Optional[Union[int, list[int]]] = 200
    expect_body_regex: Optional[str] = None
    # 240s default: services that depend on MySQL/PostgreSQL need 2-3 minutes
    # for database init on first boot before they start serving HTTP.
    timeout_seconds: float = 240.0
    poll_interval_seconds: float = 3.0
    label: Optional[str] = None


@dataclass
class WaitForExec:
    """Poll a `docker exec` command until it matches expectations."""

    service: str
    cmd: list[str] = field(default_factory=list)
    expect_exit_code: int = 0
    expect_stdout_regex: Optional[str] = None
    timeout_seconds: float = 120.0
    poll_interval_seconds: float = 3.0
    label: Optional[str] = None


@dataclass
class Sleep:
    """Fixed delay. Clamped to <= 30s by validation; use WaitFor* for longer."""

    seconds: float
    label: Optional[str] = None


@dataclass
class StoreCredential:
    """Persist a variable into EnvironmentHandle.credentials for the exploit runner."""

    key: str
    value: str  # may contain {{variable}} references; resolved at execution time
    label: Optional[str] = None


@dataclass
class WriteFile:
    """Write text content into a file inside a service container via `docker exec`.

    Both `path` and `content` support `{{variable}}` substitution so earlier
    steps can inject captured tokens (e.g. a generated config key) into the
    file body before it is written.

    The file is written atomically by piping `content` into
    `sh -c 'cat > path'` so no temp file is needed on the host.  Parent
    directories must already exist; use a preceding `docker_exec` with
    `mkdir -p` if necessary.
    """

    service: str          # compose service name
    path: str             # absolute path inside the container
    content: str          # text content to write; {{var}} resolved before write
    timeout_seconds: float = 30.0
    label: Optional[str] = None


# Union of all action types — the schema parser enforces membership.
SetupAction = Union[
    HttpRequest,
    DockerExec,
    WaitForHttp,
    WaitForExec,
    Sleep,
    StoreCredential,
    WriteFile,
]


# -------- Step outcomes + flow result --------


class StepStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"  # e.g., budget exhausted before reaching this step


@dataclass
class StepOutcome:
    """What happened when one action ran.

    For HTTP steps we also retain a transcript of the request that was
    actually sent (method, URL, headers, body) and the most diagnostic
    response headers. The refinement prompt feeds these back to the LLM
    so it can correct shape mismatches (form vs JSON body, wrong
    Content-Type, missing CSRF cookie, etc.) on the next round instead
    of churning on the same wrong action.
    """

    index: int  # position in the action list
    kind: str  # class name of the action ("HttpRequest", "DockerExec", ...)
    status: StepStatus
    duration_seconds: float = 0.0
    label: Optional[str] = None

    # HTTP specifics
    http_status_code: Optional[int] = None
    http_response_excerpt: Optional[str] = None
    # Request transcript (HTTP only). Populated post-substitution so the
    # LLM sees the literal bytes that hit the wire.
    http_request_method: Optional[str] = None
    http_request_url: Optional[str] = None
    http_request_headers_excerpt: Optional[dict[str, str]] = None
    http_request_body_excerpt: Optional[str] = None
    # Subset of response headers most useful for diagnosing wizard flows:
    # Content-Type, Location, Set-Cookie, WWW-Authenticate, Allow.
    http_response_headers_excerpt: Optional[dict[str, str]] = None
    # Exec specifics
    exec_exit_code: Optional[int] = None
    exec_stdout_excerpt: Optional[str] = None
    exec_stderr_excerpt: Optional[str] = None

    # Captured variables this step produced (merged into the runner's namespace)
    extracted: dict[str, str] = field(default_factory=dict)

    error_message: Optional[str] = None


@dataclass
class SetupFlowResult:
    """End-to-end outcome of executing a flow."""

    completed: bool
    steps: list[StepOutcome] = field(default_factory=list)
    credentials: dict[str, str] = field(default_factory=dict)
    variables: dict[str, str] = field(default_factory=dict)  # final variable namespace
    # Probe overrides that the LLM asked us to apply after setup. These are
    # merged into `spec.probe_overrides` by the provisioner before probe.run().
    probe_overrides: dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None  # first failure, if any
    failed_step_index: Optional[int] = None
    duration_seconds: float = 0.0

    def failed(self) -> bool:
        return not self.completed


# -------- Schema / runtime error --------


class SetupFlowError(Exception):
    """Raised for schema violations or unrecoverable runner failures."""

    def __init__(self, message: str, *, step_index: Optional[int] = None):
        super().__init__(message)
        self.step_index = step_index
