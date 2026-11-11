"""Training / evaluation pairs for the mapping model, with leakage-safe splits.

Two held-out axes (shared by training and evaluation so they can never disagree):
  * SOURCE split: 20% of source controls (by uid hash) are never seen in training;
  * PAIR split: NIST 800-53 <-> ISO 27001 is excluded from training entirely, to measure
    transfer to a framework pair the model has never been taught (the real use case:
    predicting a crosswalk nobody has published).
"""

from __future__ import annotations

import zlib
from collections import defaultdict

from sca.core.schemas import FRAMEWORK_LABELS, Control, Framework
from sca.ingestion.mappings import load_mappings
from sca.mapping.graph import framework_of

HELDOUT_PAIRS = {frozenset({"nist-800-53", "iso-27001"})}
TARGET_CHARS = 1000


def is_test_source(uid: str) -> bool:
    return zlib.crc32(uid.encode()) % 5 == 0


def is_heldout_pair(src_fw: str, tgt_fw: str) -> bool:
    return frozenset({src_fw, tgt_fw}) in HELDOUT_PAIRS


def prefix(src_fw: str, tgt_fw: str, relation: str) -> str:
    """Task instruction prepended to the query (the relation changes what 'match' means)."""
    return f"map {src_fw} -> {tgt_fw} ({relation}): "


def target_text(ctl: Control) -> str:
    label = FRAMEWORK_LABELS[Framework(ctl.framework)]
    return f"{label} {ctl.control_id} {ctl.title}. {ctl.text or ctl.guidance}"[:TARGET_CHARS]


def directed_links() -> dict[tuple[str, str], dict[str, dict[str, str]]]:
    """(src_fw, tgt_fw) -> source uid -> {target uid: relation}, both directions."""
    out: dict = defaultdict(lambda: defaultdict(dict))
    for m in load_mappings():
        rel = m.relation.value
        inv = {"subset": "superset", "superset": "subset"}.get(rel, rel)
        out[(framework_of(m.source_uid), framework_of(m.target_uid))][m.source_uid][
            m.target_uid] = rel
        out[(framework_of(m.target_uid), framework_of(m.source_uid))][m.target_uid][
            m.source_uid] = inv
    return out
