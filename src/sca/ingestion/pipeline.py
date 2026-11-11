"""Run the parsers and write the Control Catalog.

Output: data/processed/catalog/<source-id>.jsonl  (one Control per line)
JSONL is used because it streams, diffs well, and is trivially loaded by later phases.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from sca.core.config import get_settings
from sca.core.logging import get_logger
from sca.core.schemas import Control

# Importing the modules registers the parsers (via @register).
from sca.ingestion.parsers import (  # noqa: F401
    anssi_hygiene,
    cis_benchmark,
    cis_controls,
    ebios_rm,
    iso27001,
    mitre_attack,
    nist_800_53,
    nist_csf,
    owasp_asvs,
)
from sca.ingestion.parsers.base import PARSERS

log = get_logger(__name__)


def catalog_dir() -> Path:
    d = get_settings().paths.resolved("data_processed") / "catalog"
    d.mkdir(parents=True, exist_ok=True)
    return d


def run(source_ids: list[str] | None = None) -> dict[str, Counter]:
    stats: dict[str, Counter] = {}
    for sid, parser_cls in PARSERS.items():
        if source_ids and sid not in source_ids:
            continue
        try:
            parser = parser_cls()
        except FileNotFoundError as exc:
            log.warning("skip %s: %s", sid, exc)
            continue
        out = catalog_dir() / f"{sid}.jsonl"
        counts: Counter = Counter()
        seen: set[str] = set()
        with out.open("w", encoding="utf-8") as f:
            for ctl in parser.parse():
                if ctl.uid in seen:
                    raise ValueError(f"duplicate control uid {ctl.uid}")
                seen.add(ctl.uid)
                counts[ctl.kind.value] += 1
                f.write(ctl.model_dump_json() + "\n")
        stats[sid] = counts
        log.info("%s -> %s  %s", sid, out.name, dict(counts))
    return stats


def load_catalog(source_ids: list[str] | None = None) -> list[Control]:
    """Load the catalog back as Control objects (used by every later phase)."""
    controls: list[Control] = []
    for path in sorted(catalog_dir().glob("*.jsonl")):
        if source_ids and path.stem not in source_ids:
            continue
        with path.open(encoding="utf-8") as f:
            controls.extend(Control.model_validate(json.loads(line)) for line in f)
    return controls
