"""Common parser contract.

A parser reads ONE registered source file and yields ``Control`` objects. Every parser:
  1. verifies the source file hash against sources.lock.json (provenance),
  2. attaches a SourceRef to each control so answers can be cited and traced.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path

from sca.core.schemas import Control, Framework, SourceRef
from sca.ingestion.provenance import Source, get_source, verify


class BaseParser(ABC):
    source_id: str          # id in configs/sources.yaml
    framework: Framework

    def __init__(self, source: Source | None = None, check_integrity: bool = True) -> None:
        self.source = source or get_source(self.source_id)
        self.version = self.source.version
        self.sha256 = verify(self.source) if check_integrity else "unverified"

    @property
    def path(self) -> Path:
        return self.source.path()

    def ref(self, locator: str | None = None) -> SourceRef:
        return SourceRef(file=self.source.file, sha256=self.sha256, locator=locator)

    @abstractmethod
    def parse(self) -> Iterator[Control]:
        """Yield every control of the source."""


PARSERS: dict[str, type[BaseParser]] = {}


def register(cls: type[BaseParser]) -> type[BaseParser]:
    """Class decorator: makes a parser discoverable by the ingestion pipeline."""
    PARSERS[cls.source_id] = cls
    return cls
