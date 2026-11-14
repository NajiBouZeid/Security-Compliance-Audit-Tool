"""Capability 3, part 2: suggest mappings where no official crosswalk exists.

    source control text --hybrid retrieval in the target framework--> candidates
                        --cross-encoder rerank--> semantic score
    + graph evidence (official / inferred, with paths)  --> combined suggestion

Every suggestion is labelled by its strongest evidence:
    official   published crosswalk (CTID, NIST OLIR, CIS)        -> can be cited as-is
    inferred   connected through official links (graph paths)    -> show the path
    predicted  text similarity only                              -> needs expert review
Predictions are never written back into the official mapping set.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import BaseModel, Field

from sca.core.schemas import Control
from sca.ingestion.pipeline import load_catalog
from sca.mapping.graph import MappedControl, framework_of, graph
from sca.retrieval.search import Retriever

QUERY_CHARS = 1200
RRF_K = 60
MIN_GRAPH_EVIDENCE = 0.1     # weaker graph paths (thin ATT&CK overlap) do not vote in ranking


class Suggestion(BaseModel):
    uid: str
    title: str
    citation: str
    label: str                      # official | inferred | predicted
    score: float                    # RANK score (RRF) used for ordering - not a probability
    graph: float = 0.0              # graph confidence in [0, 1] (official = 1.0)
    semantic: float | None = None   # model similarity, uncalibrated: compare within a list only
    evidence: dict[str, float] = Field(default_factory=dict)
    paths: list[list[str]] = Field(default_factory=list)   # human-readable hop chains
    via: list[str] = Field(default_factory=list)   # intermediate controls on ALL paths (shared
                                                   # ATT&CK techniques, benchmark recs ...)


@lru_cache
def catalog() -> dict[str, Control]:
    return {c.uid: c for c in load_catalog()}


def query_text(ctl: Control) -> str:
    """What we search with: the source control's own words (title + statement)."""
    body = ctl.text or ctl.guidance or ""
    return f"{ctl.title}. {body}"[:QUERY_CHARS]


def semantic_candidates(ctl: Control, target_framework: str, k: int = 10,
                        retriever: Retriever | None = None, mode: str = "hybrid",
                        rerank: bool = True) -> list[tuple[str, float]]:
    retriever = retriever or Retriever()
    hits = retriever.search(query_text(ctl), frameworks=[target_framework], mode=mode,
                            rerank=rerank, top_k=k, use_ids=False)
    out = []
    for rank, h in enumerate(hits, start=1):
        # without the reranker there is no calibrated score: use a rank-based proxy
        out.append((h.chunk.uid, h.rerank if h.rerank is not None else 1 / (rank + 1)))
    return out


MIN_TEXT_FOR_MAPPING_MODEL = 30     # "has a statement at all" (ISO records have none)


def route(ctl: Control, target_framework: str, k: int = 10,
          retriever: Retriever | None = None,
          exclude_families: frozenset[str] = frozenset()) -> list[tuple[str, float]]:
    """Pick the predictor by what the source control contains (measured in eval_mapping.py).

    * real statement text  -> fine-tuned mapping model (Hit@5 0.85 vs 0.50 benchmark->CIS v8)
    * ISO as TARGET: its index vectors are OLIR-proxy descriptions (sca.mapping.enrich)
    * title only (ISO 27001 as SOURCE, copyright) -> hybrid retrieval + cross-encoder reranker
      (0.60 vs 0.45 ISO->NIST: a 3-word title gives the mapping model too little to embed)
    Equal-weight RRF of both was measured too and is worse than routing on most pairs.
    """
    from sca.mapping import encoder

    if encoder.available() and len(ctl.text or ctl.guidance) >= MIN_TEXT_FOR_MAPPING_MODEL:
        return encoder.search(ctl, target_framework, k, exclude_families=exclude_families)
    return semantic_candidates(ctl, target_framework, k, retriever)


def ensemble(ctl: Control, target_framework: str, k: int = 10,
             retriever: Retriever | None = None, depth: int = 20,
             exclude_families: frozenset[str] = frozenset()) -> list[tuple[str, float]]:
    """RRF fusion of the fine-tuned mapping model and hybrid retrieval + reranker.

    They fail differently: the fine-tuned model learned categorical crosswalk relations
    ("sshd MaxAuthTries" -> CM-6 Configuration Settings), the reranker is better when the
    source text is very short (ISO titles). Rank fusion keeps what each does best.
    Returns (uid, rrf score) - the score ranks, it is not a probability.
    """
    from sca.mapping import encoder

    lists = [semantic_candidates(ctl, target_framework, depth, retriever)]
    if encoder.available():
        lists.append(encoder.search(ctl, target_framework, depth,
                                    exclude_families=exclude_families))
    fused: dict[str, float] = {}
    for lst in lists:
        for rank, (uid, _) in enumerate(lst, start=1):
            fused[uid] = fused.get(uid, 0.0) + 1 / (60 + rank)
    return sorted(fused.items(), key=lambda x: -x[1])[:k]


def _path_str(path) -> list[str]:
    return [path[0].source] + [h.target for h in path]


def suggest(uid: str, target_framework: str, k: int = 10, use_semantic: bool = True,
            retriever: Retriever | None = None) -> list[Suggestion]:
    """Official links first; everything else ordered by Reciprocal Rank Fusion of the graph
    ranking and the model ranking. Ranks, not raw scores: a cosine (~0.5-0.8 for everything)
    and a probability live on different scales and must not be added or noisy-OR'ed."""
    cat = catalog()
    ctl = cat[uid]
    by_uid: dict[str, Suggestion] = {}

    graph_ranked = graph().map(uid, target_framework)
    for m in graph_ranked:
        by_uid[m.uid] = _from_graph(m, cat)
    rank_lists = [[m.uid for m in graph_ranked if m.confidence >= MIN_GRAPH_EVIDENCE]]

    if use_semantic:
        sem = route(ctl, target_framework, k, retriever)
        for tgt, s in sem:
            by_uid.setdefault(tgt, Suggestion(uid=tgt, title=cat[tgt].title,
                                              citation=cat[tgt].citation(),
                                              label="predicted", score=0.0))
            by_uid[tgt].semantic = round(s, 4)
        rank_lists.append([u for u, _ in sem])

    for lst in rank_lists:
        for rank, u in enumerate(lst, start=1):
            by_uid[u].score = round(by_uid[u].score + 1 / (RRF_K + rank), 5)
    ranked = sorted(by_uid.values(), key=lambda s: (s.label != "official", -s.score))
    return [s for s in ranked if s.label == "official" or s.score > 0][:k]


def _from_graph(m: MappedControl, cat: dict[str, Control]) -> Suggestion:
    ctl = cat.get(m.uid)
    return Suggestion(
        uid=m.uid,
        title=ctl.title if ctl else m.uid,
        citation=ctl.citation() if ctl else m.uid,
        label="official" if "official" in m.evidence else "inferred",
        score=0.0,                  # filled by rank fusion in suggest()
        graph=m.confidence,
        evidence=m.evidence,
        paths=[_path_str(p) for p in m.paths[:3]],
        via=list(dict.fromkeys(h.target for p in m.paths for h in p[:-1])),
    )


__all__ = ["Suggestion", "framework_of", "semantic_candidates", "suggest"]
