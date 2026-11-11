"""Mapping graph: evidence types, generic-control penalty, enhancement fallback, splits."""

from sca.core.schemas import ControlMapping, MappingRelation
from sca.mapping.data import is_heldout_pair, prefix
from sca.mapping.graph import INFERRED_CAP, MappingGraph


def link(s: str, t: str, rel=MappingRelation.MITIGATES, origin="ctid") -> ControlMapping:
    return ControlMapping(source_uid=s, target_uid=t, relation=rel, origin=origin)


NIST, CIS = "nist-800-53:rev5:", "cis-controls:8.1.2:"
ATT, BEN = "mitre-attack:e:", "cis-benchmark:d:"


def build() -> MappingGraph:
    links = [link(f"{NIST}IA-2", "iso-27001:2022:A.8.5", MappingRelation.RELATED, "olir")]
    # CIS 6.3 and IA-2 mitigate the same two techniques -> similar mitigation profile
    for t in ("T1110", "T1078"):
        links += [link(f"{CIS}6.3", ATT + t), link(f"{NIST}IA-2", ATT + t)]
    # CM-6 mitigates those two AND 40 others -> generic control
    generic = ["T1110", "T1078"] + [f"T9{i:03d}" for i in range(40)]
    links += [link(f"{NIST}CM-6", ATT + t) for t in generic]
    # three benchmark recommendations cite both CIS 8.2 and AU-2
    for r in ("6.2.1", "6.2.2", "6.2.3"):
        links += [link(BEN + r, f"{CIS}8.2", MappingRelation.SUBSET, "cis"),
                  link(BEN + r, f"{NIST}AU-2", MappingRelation.SUBSET, "cis")]
    return MappingGraph(links)


def test_direct_link_is_official():
    m = build().map(f"{NIST}IA-2", "iso-27001")
    assert m[0].uid == "iso-27001:2022:A.8.5" and m[0].evidence == {"official": 1.0}


def test_generic_controls_are_penalised_by_jaccard():
    ranked = {m.uid: m.confidence for m in build().map(f"{CIS}6.3", "nist-800-53")}
    assert ranked[f"{NIST}IA-2"] > 5 * ranked[f"{NIST}CM-6"]      # same overlap, very different


def test_benchmark_evidence_accumulates_but_stays_below_official():
    m = build().map(f"{CIS}8.2", "nist-800-53")[0]
    assert m.uid == f"{NIST}AU-2" and "via_benchmark" in m.evidence
    assert m.confidence == INFERRED_CAP < 1.0


def test_enhancement_inherits_parent_links():
    m = build().map(f"{NIST}IA-2(1)", "iso-27001")
    assert m and m[0].uid == "iso-27001:2022:A.8.5" and "via_parent" in m[0].evidence
    assert m[0].confidence < 1.0


def test_split_helpers():
    assert is_heldout_pair("iso-27001", "nist-800-53")
    assert is_heldout_pair("nist-800-53", "iso-27001")
    assert not is_heldout_pair("cis-benchmark", "nist-800-53")
    assert prefix("a", "b", "mitigates") == "map a -> b (mitigates): "
