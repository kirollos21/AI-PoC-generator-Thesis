"""
Parser for vulhub/environments.toml.

Maps CVE IDs to on-disk vulhub paths. This is the only module that
reads the TOML catalog; everything else works off VulhubEntry.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

import structlog

logger = structlog.get_logger()


@dataclass
class VulhubEntry:
    """One [[environment]] block from vulhub/environments.toml."""

    name: str
    cves: list[str]
    app: str
    path: str  # relative to vulhub root (e.g., "1panel/CVE-2024-39907")
    tags: list[str] = field(default_factory=list)

    def absolute_path(self, vulhub_root: Path) -> Path:
        return vulhub_root / self.path

    def compose_path(self, vulhub_root: Path) -> Path:
        return self.absolute_path(vulhub_root) / "docker-compose.yml"

    def exists(self, vulhub_root: Path) -> bool:
        """Check that the compose file is on disk."""
        return self.compose_path(vulhub_root).is_file()


class VulhubIndex:
    """
    In-memory index of vulhub/environments.toml keyed by CVE ID.

    Lazy-loads on first access. Safe to instantiate once per process.
    """

    def __init__(self, vulhub_root: Path, index_file: str = "environments.toml"):
        self.vulhub_root = Path(vulhub_root)
        self.index_file = index_file
        self._by_cve: dict[str, list[VulhubEntry]] = {}
        self._entries: list[VulhubEntry] = []
        self._loaded = False
        self.logger = logger.bind(component="vulhub_index")

    def _load(self) -> None:
        if self._loaded:
            return

        toml_path = self.vulhub_root / self.index_file
        if not toml_path.is_file():
            self.logger.warning("vulhub_index_missing", path=str(toml_path))
            self._loaded = True
            return

        try:
            with open(toml_path, "rb") as f:
                data = tomllib.load(f)
        except Exception as e:
            self.logger.error("vulhub_index_parse_failed", error=str(e))
            self._loaded = True
            return

        raw_entries = data.get("environment", []) or []
        for raw in raw_entries:
            try:
                entry = VulhubEntry(
                    name=raw.get("name", ""),
                    cves=[c.upper().strip() for c in (raw.get("cve") or [])],
                    app=raw.get("app", ""),
                    path=raw.get("path", ""),
                    tags=list(raw.get("tags") or []),
                )
            except Exception as e:  # pragma: no cover — defensive
                self.logger.warning("vulhub_entry_skipped", error=str(e), raw=raw)
                continue

            if not entry.path:
                continue

            self._entries.append(entry)
            for cve in entry.cves:
                self._by_cve.setdefault(cve, []).append(entry)

        self._loaded = True
        self.logger.info(
            "vulhub_index_loaded",
            total_entries=len(self._entries),
            total_cves=len(self._by_cve),
        )

    def lookup(self, cve_id: str) -> list[VulhubEntry]:
        """Return entries matching a CVE ID (case-insensitive)."""
        self._load()
        key = cve_id.upper().strip()
        return list(self._by_cve.get(key, []))

    def find_existing(self, cve_id: str) -> Optional[VulhubEntry]:
        """Return the first entry whose compose file actually exists on disk."""
        for entry in self.lookup(cve_id):
            if entry.exists(self.vulhub_root):
                return entry
        return None

    def all_entries(self) -> list[VulhubEntry]:
        self._load()
        return list(self._entries)
