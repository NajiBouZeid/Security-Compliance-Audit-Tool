"""Official cross-framework mappings -> ControlMapping records.

Sources (all authoritative, used as ground truth for Capability 3 and as training pairs):
  * CTID Mappings Explorer: NIST 800-53 rev5 -> ATT&CK, CIS Controls v8.1 -> ATT&CK  ("mitigates")
  * NIST OLIR: NIST 800-53 rev5 <-> ISO/IEC 27001:2022                         ("related")

Output: data/processed/mappings.jsonl. Every endpoint is validated against the catalog so a
mapping can never point at a control that does not exist (a typo or a poisoned mapping file).
"""

from __future__ import annotations

import json
import warnings
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import openpyxl

from sca.core.config import get_settings
from sca.core.logging import get_logger
from sca.core.schemas import ControlMapping, MappingRelation
from sca.ingestion.provenance import get_source, verify
from sca.ingestion.text import normalize_nist_id

log = get_logger(__name__)

NIST = "nist-800-53:rev5"
CIS = "cis-controls:8.1.2"
ATTACK = "mitre-attack:enterprise"
ISO = "iso-27001:2022"


def attack_revocations() -> dict[str, str]:
    """ATT&CK technique id -> id of the technique that replaced it ('revoked-by').

    CTID mappings target an older ATT&CK release than the one we ingest; techniques revoked in
    between are translated to their replacement instead of being dropped.
    """
    src = get_source("mitre-attack-enterprise")
    objects = json.loads(src.path().read_text(encoding="utf-8"))["objects"]

    def ext_id(o: dict) -> str | None:
        return next(
            (r["external_id"] for r in o.get("external_references", [])
             if r.get("source_name") == "mitre-attack"),
            None,
        )

    by_stix = {o["id"]: o for o in objects}
    out: dict[str, str] = {}
    for rel in objects:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "revoked-by":
            old, new = by_stix.get(rel["source_ref"]), by_stix.get(rel["target_ref"])
            if old and new and ext_id(old) and ext_id(new):
                out[ext_id(old)] = ext_id(new)
    # follow chains (A revoked by B, B revoked by C)
    for k in list(out):
        seen = {k}
        while out[k] in out and out[k] not in seen:
            seen.add(out[k])
            out[k] = out[out[k]]
    return out


def _ctid(source_id: str, framework_prefix: str, id_fn) -> Iterator[ControlMapping]:
    src = get_source(source_id)
    verify(src)
    data = json.loads(src.path().read_text(encoding="utf-8"))
    revoked = attack_revocations()
    for m in data["mapping_objects"]:
        if m.get("status") != "complete" or m.get("mapping_type") != "mitigates":
            continue
        if not m.get("capability_id") or not m.get("attack_object_id"):
            continue
        tech = m["attack_object_id"]
        note = (m.get("comments") or "")[:500]
        if tech in revoked:
            note = f"[remapped from revoked {tech}] {note}".strip()
            tech = revoked[tech]
        yield ControlMapping(
            source_uid=f"{framework_prefix}:{id_fn(m['capability_id'])}",
            target_uid=f"{ATTACK}:{tech}",
            relation=MappingRelation.MITIGATES,
            origin=f"ctid:{source_id}",
            note=note,
        )


def _olir_iso() -> Iterator[ControlMapping]:
    src = get_source("olir-nist-800-53-iso-27001")
    verify(src)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # openpyxl: unsupported data-validation extension
        wb = openpyxl.load_workbook(src.path(), read_only=True, data_only=True)
    for ws in wb.worksheets:
        if ws.title == "Definitions":
            continue
        rows = ws.iter_rows(values_only=True)
        next(rows)  # header
        for r in rows:
            nist_raw, iso_raw = r[0], r[3]
            if not nist_raw or not iso_raw:
                continue
            for iso_id in str(iso_raw).replace(";", ",").replace("\n", ",").split(","):
                iso_id = iso_id.strip()
                if iso_id:
                    yield ControlMapping(
                        source_uid=f"{NIST}:{normalize_nist_id(str(nist_raw))}",
                        target_uid=f"{ISO}:{iso_id}",
                        relation=MappingRelation.RELATED,
                        origin="nist-olir",
                    )


def _cis_benchmarks() -> Iterator[ControlMapping]:
    """Links printed inside each CIS Benchmark recommendation (CIS Controls v8, NIST refs)."""
    from sca.ingestion.pipeline import load_catalog  # local import: avoid a cycle

    for c in load_catalog():
        if c.framework.value != "cis-benchmark" or c.kind.value != "recommendation":
            continue
        for sg in c.extra.get("cis_controls_v8", []):
            yield ControlMapping(
                source_uid=c.uid,
                target_uid=f"{CIS}:{sg}",
                relation=MappingRelation.SUBSET,   # a benchmark setting implements a safeguard
                origin="cis-benchmark",
            )
        for nid in c.extra.get("nist_800_53", []):
            yield ControlMapping(
                source_uid=c.uid,
                target_uid=f"{NIST}:{nid}",
                relation=MappingRelation.SUBSET,
                origin="cis-benchmark",
            )


def mappings_path() -> Path:
    return get_settings().paths.resolved("data_processed") / "mappings.jsonl"


def build(known_uids: set[str]) -> Counter:
    generators = {
        "ctid-nist": lambda: _ctid("ctid-attack-nist-800-53", NIST, normalize_nist_id),
        "ctid-cis": lambda: _ctid("ctid-attack-cis-8.1", CIS, lambda s: s.removeprefix("CIS-")),
        "olir-iso": _olir_iso,
        "cis-benchmark": _cis_benchmarks,
    }
    stats: Counter = Counter()
    seen: set[tuple[str, str, str]] = set()
    with mappings_path().open("w", encoding="utf-8") as f:
        for name, gen in generators.items():
            try:
                items = list(gen())
            except FileNotFoundError as exc:
                log.warning("skip %s: %s", name, exc)
                continue
            for m in items:
                key = (m.source_uid, m.target_uid, m.relation.value)
                if key in seen:
                    stats[f"{name}:duplicate"] += 1
                    continue
                missing = [u for u in (m.source_uid, m.target_uid) if u not in known_uids]
                if missing:
                    stats[f"{name}:dangling"] += 1
                    log.debug("dangling mapping %s", missing)
                    continue
                seen.add(key)
                stats[name] += 1
                f.write(m.model_dump_json() + "\n")
    log.info("mappings -> %s  %s", mappings_path().name, dict(stats))
    return stats


def load_mappings() -> list[ControlMapping]:
    with mappings_path().open(encoding="utf-8") as f:
        return [ControlMapping.model_validate(json.loads(line)) for line in f]
