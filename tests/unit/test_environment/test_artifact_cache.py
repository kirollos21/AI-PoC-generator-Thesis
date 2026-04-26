"""Unit tests for the built-artifact docker-commit cache."""

import subprocess
from unittest.mock import patch

from src.agents.environment.compose_runtime import ComposeRuntime
from src.agents.environment.models import (
    EnvironmentSpec,
    PrimaryTarget,
    StrategyName,
)


def _spec(
    *,
    cve_id: str = "CVE-2017-5638",
    workflow_id: str = "wf-cache",
    compose: str = "services:\n  app:\n    image: nginx\n",
    extras: dict[str, str] | None = None,
    strategy: StrategyName = StrategyName.VULHUB,
) -> EnvironmentSpec:
    return EnvironmentSpec(
        cve_id=cve_id,
        strategy=strategy,
        workflow_id=workflow_id,
        workflow_dir="/tmp/cache-test",
        compose_yaml=compose,
        primary_target=PrimaryTarget(service_name="app", container_port=80),
        extra_files=extras or {},
    )


def test_spec_hash_is_stable_across_calls() -> None:
    s = _spec()
    assert s.spec_hash() == s.spec_hash()


def test_spec_hash_changes_when_compose_changes() -> None:
    a = _spec(compose="services:\n  app:\n    image: nginx:1.25\n")
    b = _spec(compose="services:\n  app:\n    image: nginx:1.26\n")
    assert a.spec_hash() != b.spec_hash()


def test_spec_hash_changes_with_extra_files() -> None:
    a = _spec(extras={})
    b = _spec(extras={"Dockerfile": "FROM nginx\n"})
    assert a.spec_hash() != b.spec_hash()


def test_spec_hash_changes_with_strategy() -> None:
    a = _spec(strategy=StrategyName.VULHUB)
    b = _spec(strategy=StrategyName.SOURCE_BUILD)
    assert a.spec_hash() != b.spec_hash()


def test_artifact_cache_tag_is_canonical_and_truncated() -> None:
    digest = "0123456789abcdef" * 4  # 64 chars
    tag = ComposeRuntime.artifact_cache_tag("CVE-2017-5638", digest)
    assert tag.startswith("poc-env-cache:cve-2017-5638-")
    # First 12 chars of digest are appended.
    assert tag.endswith("0123456789ab")


def test_artifact_cache_tag_sanitizes_unsafe_cve_chars() -> None:
    tag = ComposeRuntime.artifact_cache_tag("CVE/2024::evil", "deadbeef" * 8)
    # Slashes / colons get replaced with hyphens.
    assert "/" not in tag.split(":", 1)[1]
    assert "::" not in tag


def test_artifact_cache_exists_returns_true_when_inspect_succeeds() -> None:
    runtime = ComposeRuntime()
    with patch(
        "src.agents.environment.compose_runtime.subprocess.run"
    ) as mock_run:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[]", stderr=""
        )
        assert runtime.artifact_cache_exists("poc-env-cache:cve-x-abc") is True


def test_artifact_cache_exists_returns_false_when_inspect_fails() -> None:
    runtime = ComposeRuntime()
    with patch(
        "src.agents.environment.compose_runtime.subprocess.run"
    ) as mock_run:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="No such image"
        )
        assert runtime.artifact_cache_exists("poc-env-cache:missing") is False


def test_commit_primary_container_is_noop_when_container_missing() -> None:
    runtime = ComposeRuntime()
    with patch(
        "src.agents.environment.compose_runtime.subprocess.run"
    ) as mock_run:
        # Simulate `docker ps` returning no rows.
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""
        )
        result = runtime.commit_primary_container(
            spec=_spec(), cache_tag="poc-env-cache:cve-x-abc"
        )
    assert result is None


def test_commit_primary_container_runs_docker_commit_with_labels() -> None:
    runtime = ComposeRuntime()
    spec = _spec()

    calls: list[list[str]] = []

    def _fake_run(args, **_kwargs):
        calls.append(list(args))
        # First call is `docker ps` lookup → return primary container name.
        if args[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(
                args=args, returncode=0, stdout="poc-wf-wf-cache-app\n", stderr=""
            )
        # Second call is `docker commit ...`
        if args[:2] == ["docker", "commit"]:
            return subprocess.CompletedProcess(
                args=args, returncode=0, stdout="sha256:imageid\n", stderr=""
            )
        return subprocess.CompletedProcess(
            args=args, returncode=0, stdout="", stderr=""
        )

    with patch(
        "src.agents.environment.compose_runtime.subprocess.run", side_effect=_fake_run
    ):
        image_id = runtime.commit_primary_container(
            spec=spec,
            cache_tag="poc-env-cache:cve-2017-5638-abc123",
            labels={"poc-generator.cve": spec.cve_id},
        )

    assert image_id == "sha256:imageid"

    commit_call = next(c for c in calls if c[:2] == ["docker", "commit"])
    # Labels are merged via --change LABEL.
    assert any(
        "poc-generator.cve" in token and spec.cve_id in token for token in commit_call
    )
    # Container name + tag end the command.
    assert commit_call[-2] == "poc-wf-wf-cache-app"
    assert commit_call[-1] == "poc-env-cache:cve-2017-5638-abc123"


def test_reap_artifact_cache_removes_matching_images() -> None:
    runtime = ComposeRuntime()

    calls: list[list[str]] = []

    def _fake_run(args, **_kwargs):
        calls.append(list(args))
        if args[:2] == ["docker", "images"]:
            return subprocess.CompletedProcess(
                args=args, returncode=0, stdout="img1\nimg2\nimg1\n", stderr=""
            )
        return subprocess.CompletedProcess(
            args=args, returncode=0, stdout="", stderr=""
        )

    with patch(
        "src.agents.environment.compose_runtime.subprocess.run", side_effect=_fake_run
    ):
        runtime.reap_artifact_cache(
            label_key="poc-generator.workflow", label_value="wf-cache"
        )

    rmi_call = next((c for c in calls if c[:2] == ["docker", "rmi"]), None)
    assert rmi_call is not None
    # Dedup'd ids are passed to rmi -f.
    assert "img1" in rmi_call and "img2" in rmi_call
    assert rmi_call.count("img1") == 1
