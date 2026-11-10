"""MITRE ATT&CK Enterprise (STIX 2.1 bundle) -> Controls.

ATT&CK is not a compliance standard: it is a knowledge base of adversary behaviour. We ingest
tactics, techniques, sub-techniques and mitigations so the tool can answer threat questions and
link findings to the controls that mitigate them (via CTID mappings).
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterator

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register
from sca.ingestion.text import clean_markdown


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _url(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url")
    return None


def _active(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


@register
class MitreAttackParser(BaseParser):
    source_id = "mitre-attack-enterprise"
    framework = Framework.MITRE_ATTACK

    def parse(self) -> Iterator[Control]:
        objects = json.loads(self.path.read_text(encoding="utf-8"))["objects"]
        by_stix = {o["id"]: o for o in objects}
        collection = next((o for o in objects if o["type"] == "x-mitre-collection"), {})
        attack_version = collection.get("x_mitre_version", "?")

        tactics = {
            o["x_mitre_shortname"]: o
            for o in objects
            if o["type"] == "x-mitre-tactic" and _active(o)
        }

        # mitigation -> techniques it mitigates (relationship objects)
        mitigates: dict[str, list[str]] = defaultdict(list)
        mitigated_by: dict[str, list[str]] = defaultdict(list)
        for rel in objects:
            if rel["type"] != "relationship" or rel.get("relationship_type") != "mitigates":
                continue
            if not _active(rel):
                continue
            src, tgt = by_stix.get(rel["source_ref"]), by_stix.get(rel["target_ref"])
            if not src or not tgt or not _active(src) or not _active(tgt):
                continue
            m_id, t_id = _attack_id(src), _attack_id(tgt)
            if m_id and t_id:
                mitigates[m_id].append(t_id)
                mitigated_by[t_id].append(m_id)

        # Tactics
        for short, ta in tactics.items():
            tid = _attack_id(ta)
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=tid,
                kind=ControlKind.TACTIC,
                title=ta["name"],
                text=clean_markdown(ta.get("description")),
                section_path=[f"Tactic {tid} {ta['name']}"],
                extra={"shortname": short, "url": _url(ta), "attack_version": attack_version},
                source=self.ref(ta["id"]),
            )

        # Techniques and sub-techniques
        techniques = [o for o in objects if o["type"] == "attack-pattern" and _active(o)]
        names = {_attack_id(t): t["name"] for t in techniques}
        for t in sorted(techniques, key=lambda o: _attack_id(o) or ""):
            tid = _attack_id(t)
            if not tid:
                continue
            is_sub = bool(t.get("x_mitre_is_subtechnique"))
            parent = tid.split(".")[0] if is_sub else None
            phases = [
                p["phase_name"]
                for p in t.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            tactic_labels = [
                f"{_attack_id(tactics[p])} {tactics[p]['name']}" for p in phases if p in tactics
            ]
            title = f"{names.get(parent, parent)}: {t['name']}" if is_sub else t["name"]
            path = [*([f"Tactic {tactic_labels[0]}"] if tactic_labels else [])]
            if parent:
                path.append(f"{parent} {names.get(parent, '')}".strip())
            path.append(f"{tid} {title}")
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=tid,
                kind=ControlKind.SUBTECHNIQUE if is_sub else ControlKind.TECHNIQUE,
                title=title,
                text=clean_markdown(t.get("description")),
                parent_id=parent,
                section_path=path,
                extra={
                    "tactics": tactic_labels,
                    "platforms": t.get("x_mitre_platforms", []),
                    "mitigations": sorted(set(mitigated_by.get(tid, []))),
                    "url": _url(t),
                    "attack_version": attack_version,
                },
                source=self.ref(t["id"]),
            )

        # Mitigations
        for m in objects:
            if m["type"] != "course-of-action" or not _active(m):
                continue
            mid = _attack_id(m)
            if not mid or not mid.startswith("M"):
                continue
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=mid,
                kind=ControlKind.MITIGATION,
                title=m["name"],
                text=clean_markdown(m.get("description")),
                section_path=[f"Mitigation {mid} {m['name']}"],
                extra={
                    "mitigates": sorted(set(mitigates.get(mid, []))),
                    "url": _url(m),
                    "attack_version": attack_version,
                },
                source=self.ref(m["id"]),
            )
