"""Unit tests for VulhubIndex (TOML catalog parser)."""

import textwrap
from pathlib import Path

import pytest

from src.agents.environment.vulhub_index import VulhubEntry, VulhubIndex


SAMPLE_TOML = textwrap.dedent(
    """
    [[environment]]
    name = "1panel/CVE-2024-39907"
    cve = ["CVE-2024-39907"]
    app = "1panel"
    path = "1panel/CVE-2024-39907"
    tags = ["web"]

    [[environment]]
    name = "struts2/s2-045"
    cve = ["CVE-2017-5638"]
    app = "struts2"
    path = "struts2/s2-045"

    [[environment]]
    name = "no-cve"
    cve = []
    app = "nothing"
    path = "nothing/here"
    """
).strip()


def _make_vulhub_root(tmp_path: Path, with_real_compose: bool = False) -> Path:
    (tmp_path / "environments.toml").write_text(SAMPLE_TOML, encoding="utf-8")
    if with_real_compose:
        compose_dir = tmp_path / "1panel" / "CVE-2024-39907"
        compose_dir.mkdir(parents=True)
        (compose_dir / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    return tmp_path


def test_lookup_returns_entries_case_insensitively(tmp_path: Path) -> None:
    root = _make_vulhub_root(tmp_path)
    idx = VulhubIndex(root)

    entries = idx.lookup("cve-2024-39907")
    assert len(entries) == 1
    assert entries[0].path == "1panel/CVE-2024-39907"
    assert entries[0].app == "1panel"


def test_lookup_unknown_cve_returns_empty(tmp_path: Path) -> None:
    idx = VulhubIndex(_make_vulhub_root(tmp_path))
    assert idx.lookup("CVE-1999-0001") == []


def test_find_existing_requires_compose_on_disk(tmp_path: Path) -> None:
    # TOML lists entry but compose.yml missing → no existing entry
    idx = VulhubIndex(_make_vulhub_root(tmp_path, with_real_compose=False))
    assert idx.find_existing("CVE-2024-39907") is None

    # Same TOML but compose exists → returned
    tmp_path2 = tmp_path.parent / "with-compose"
    tmp_path2.mkdir()
    idx2 = VulhubIndex(_make_vulhub_root(tmp_path2, with_real_compose=True))
    entry = idx2.find_existing("CVE-2024-39907")
    assert entry is not None
    assert entry.compose_path(tmp_path2).is_file()


def test_missing_toml_is_handled_gracefully(tmp_path: Path) -> None:
    idx = VulhubIndex(tmp_path)  # no TOML
    assert idx.lookup("CVE-2024-39907") == []
    assert idx.all_entries() == []


def test_entries_without_path_are_skipped(tmp_path: Path) -> None:
    toml = textwrap.dedent(
        """
        [[environment]]
        name = "empty"
        cve = ["CVE-XXXX-1"]
        app = "app"
        path = ""
        """
    ).strip()
    (tmp_path / "environments.toml").write_text(toml, encoding="utf-8")
    idx = VulhubIndex(tmp_path)
    assert idx.lookup("CVE-XXXX-1") == []


def test_entry_absolute_and_compose_paths(tmp_path: Path) -> None:
    entry = VulhubEntry(name="x", cves=["CVE-X"], app="a", path="a/b/c")
    assert entry.absolute_path(tmp_path) == tmp_path / "a" / "b" / "c"
    assert entry.compose_path(tmp_path) == tmp_path / "a" / "b" / "c" / "docker-compose.yml"
