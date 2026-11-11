"""Capability 3, part 1: answer mapping questions from OFFICIAL crosswalks, with provenance.

The 8.7k official links (CTID, NIST OLIR, CIS Benchmarks) form a graph. Direct links answer
"what maps to NIST AC-7 in ISO 27001?". Pairs with no published crosswalk (CIS Controls v8 <->
NIST, ISO <-> CIS ...) can still be connected through an intermediate node - but each hop
weakens the evidence, so every result carries its full path and a confidence:

    direct official link                                  1.0
    via CIS Benchmark recommendations (cite both ends)    0.6 per rec, combined by noisy-OR
                                                          (each rec is a specific setting)
    via ATT&CK techniques (both mitigate them)            0.5 x Jaccard(technique sets)

Why Jaccard for ATT&CK: counting shared techniques rewards generic controls. NIST CM-6
"Configuration Settings" mitigates hundreds of techniques, so it shares some with almost every
control. Overlap divided by union (Jaccard) only scores controls whose mitigation profiles
really coincide - the "popular item" problem known from recommender systems.
Evidence TYPES are then combined with noisy-OR: 1 - prod(1 - p_type).
"""

from __future__ import annotations

from collections import defaultdict
from functools import lru_cache

from pydantic import BaseModel, Field

from sca.core.schemas import ControlMapping
from sca.ingestion.mappings import load_mappings

BENCH_WEIGHT, ATTACK_WEIGHT, OTHER_VIA = 0.6, 0.5, 0.4
INFERRED_CAP = 0.9          # inferred evidence never looks as strong as an official link
PARENT_DISCOUNT = 0.8       # enhancement inheriting its base control's links
ATTACK = "mitre-attack"


def _nist_parent(uid: str) -> str | None:
    """'nist-800-53:rev5:IA-2(1)' -> 'nist-800-53:rev5:IA-2'."""
    if uid.startswith("nist-800-53:") and uid.endswith(")") and "(" in uid:
        return uid[: uid.rindex("(")]
    return None


def framework_of(uid: str) -> str:
    return uid.split(":", 1)[0]


class Hop(BaseModel):
    source: str
    target: str
    relation: str
    origin: str
    reversed: bool = False          # link used against its published direction


class MappedControl(BaseModel):
    uid: str
    confidence: float
    evidence: dict[str, float] = Field(default_factory=dict)   # type -> score
    paths: list[list[Hop]] = Field(default_factory=list)

    @property
    def direct(self) -> bool:
        return any(len(p) == 1 for p in self.paths)


class MappingGraph:
    def __init__(self, links: list[ControlMapping]) -> None:
        self.adj: dict[str, list[Hop]] = defaultdict(list)
        for m in links:
            self.adj[m.source_uid].append(
                Hop(source=m.source_uid, target=m.target_uid, relation=m.relation.value,
                    origin=m.origin))
            self.adj[m.target_uid].append(
                Hop(source=m.target_uid, target=m.source_uid, relation=m.relation.value,
                    origin=m.origin, reversed=True))

    def techniques(self, uid: str) -> set[str]:
        return {h.target for h in self.adj.get(uid, []) if framework_of(h.target) == ATTACK}

    def map(self, uid: str, target_framework: str | None = None,
            max_hops: int = 2) -> list[MappedControl]:
        src_fw = framework_of(uid)
        paths: dict[str, list[list[Hop]]] = defaultdict(list)

        def keep(tgt: str) -> bool:
            return tgt != uid and framework_of(tgt) != src_fw and (
                not target_framework or framework_of(tgt) == target_framework)

        for h1 in self.adj.get(uid, []):
            if keep(h1.target):
                paths[h1.target].append([h1])
            if max_hops < 2 or framework_of(h1.target) == src_fw:
                continue
            for h2 in self.adj.get(h1.target, []):
                if keep(h2.target) and framework_of(h2.target) != framework_of(h1.target):
                    paths[h2.target].append([h1, h2])

        src_tech = self.techniques(uid)
        out = []
        for tgt, ps in paths.items():
            ev: dict[str, float] = {}
            if any(len(p) == 1 for p in ps):
                ev["official"] = 1.0
            vias = [framework_of(p[0].target) for p in ps if len(p) == 2]
            n_bench = vias.count("cis-benchmark")
            if n_bench:
                ev["via_benchmark"] = 1 - (1 - BENCH_WEIGHT) ** n_bench
            if ATTACK in vias:
                tt = self.techniques(tgt)
                ev["via_attack"] = ATTACK_WEIGHT * len(src_tech & tt) / len(src_tech | tt)
            n_other = sum(v not in ("cis-benchmark", ATTACK) for v in vias)
            if n_other:
                ev["via_other"] = 1 - (1 - OTHER_VIA) ** n_other
            conf = 1.0
            for p in ev.values():
                conf *= 1 - p
            score = 1 - conf if "official" in ev else min(1 - conf, INFERRED_CAP)
            out.append(MappedControl(uid=tgt, confidence=round(score, 4),
                                     evidence={k: round(v, 3) for k, v in ev.items()},
                                     paths=ps))

        # NIST enhancement without own links (IA-2(1)): inherit the base control's mappings
        parent = _nist_parent(uid)
        if not out and parent and parent in self.adj:
            for m in self.map(parent, target_framework, max_hops):
                m.confidence = round(min(m.confidence, INFERRED_CAP) * PARENT_DISCOUNT, 4)
                m.evidence = {"via_parent": m.confidence}
                out.append(m)
        return sorted(out, key=lambda m: (-m.confidence, m.uid))


@lru_cache
def graph() -> MappingGraph:
    return MappingGraph(load_mappings())
