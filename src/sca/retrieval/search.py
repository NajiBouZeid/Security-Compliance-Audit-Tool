"""Hybrid retrieval: dense + BM25 -> RRF fusion -> exact-id boost -> cross-encoder rerank.

    query --+--> bge-m3 dense  (top 30) --+
            |                             +--> RRF fusion (Qdrant) --+
            +--> BM25 sparse   (top 30) --+                          +--> rerank --> top 5
            +--> control ids in the query ("AC-7", "T1110") ---------+    (one per control)

Reciprocal Rank Fusion: score(d) = sum over lists of 1 / (60 + rank(d)).
It only uses RANKS, so we never have to compare a cosine similarity with a BM25 score
(different scales); a document ranked well by both lists wins.

`mode` lets the evaluation compare dense-only, sparse-only and hybrid retrieval (ablation).
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel
from qdrant_client import QdrantClient, models

from sca.core.config import get_settings
from sca.retrieval import sparse, store
from sca.retrieval.chunking import Chunk

Mode = Literal["dense", "sparse", "hybrid"]

ID_RE = re.compile(
    r"\b(?:[A-Z]{2}-\d{1,2}(?:\s?\(\d{1,2}\))?"     # NIST AC-2, AC-2(1)
    r"|[A-Z]{2}\.[A-Z]{2}-\d{2}"                    # CSF PR.AA-01
    r"|TA\d{4}|T\d{4}(?:\.\d{3})?|M\d{4}"           # ATT&CK
    r"|V\d+(?:\.\d+)+"                              # ASVS V6.2.1
    r"|A\.\d+(?:\.\d+)+"                            # ISO A.5.15
    r"|R\d{1,2}"                                    # ANSSI R12
    r"|\d+(?:\.\d+){1,3})(?![\w.])",                # CIS 5.1.19 / 6.3, ISO clause 6.1.2
    re.IGNORECASE,
)


class Hit(BaseModel):
    chunk: Chunk
    fused: float = 0.0              # RRF (or single-list) score from Qdrant
    rerank: float | None = None     # cross-encoder relevance in [0, 1]
    via_id: bool = False            # found by exact control-id lookup


def query_ids(query: str) -> list[str]:
    from sca.ingestion.text import normalize_nist_id

    ids: list[str] = []
    for raw in ID_RE.findall(query):
        tok = raw.replace(" ", "").upper()
        if re.fullmatch(r"[A-Z]{2}-\d+(\(\d+\))?", tok):
            tok = normalize_nist_id(tok)
        if tok not in ids:
            ids.append(tok)
    return ids


def _filter(frameworks: list[str] | None) -> models.Filter | None:
    if not frameworks:
        return None
    return models.Filter(
        must=[models.FieldCondition(key="framework", match=models.MatchAny(any=frameworks))]
    )


def _to_chunk(payload: dict) -> Chunk:
    return Chunk(**payload, embed_text="")


class Retriever:
    def __init__(self, qc: QdrantClient | None = None) -> None:
        self.qc = qc or store.client()
        self.cfg = get_settings().retrieval
        self.name = store.collection_name()

    # -- candidate generation -------------------------------------------------------------
    def candidates(
        self, query: str, frameworks: list[str] | None = None, mode: Mode = "hybrid",
        use_ids: bool = True,
    ) -> list[Hit]:
        from sca.retrieval.models import embed

        flt = _filter(frameworks)
        n_dense, n_sparse = self.cfg.top_k_dense, self.cfg.top_k_sparse
        s_idx, s_val = sparse.query_vector(query)
        sparse_q = models.SparseVector(indices=s_idx, values=s_val)

        if mode == "sparse":
            pts = self.qc.query_points(
                self.name, query=sparse_q, using=store.SPARSE, query_filter=flt,
                limit=n_sparse, with_payload=True,
            ).points
        else:
            dense_q = [float(x) for x in embed([query])[0]]
            if mode == "dense" or not s_idx:
                pts = self.qc.query_points(
                    self.name, query=dense_q, using=store.DENSE, query_filter=flt,
                    limit=n_dense, with_payload=True,
                ).points
            else:
                pts = self.qc.query_points(
                    self.name,
                    prefetch=[
                        models.Prefetch(query=dense_q, using=store.DENSE, limit=n_dense,
                                        filter=flt),
                        models.Prefetch(query=sparse_q, using=store.SPARSE, limit=n_sparse,
                                        filter=flt),
                    ],
                    query=models.FusionQuery(fusion=models.Fusion.RRF),
                    limit=max(n_dense, n_sparse),
                    with_payload=True,
                ).points
        hits = [Hit(chunk=_to_chunk(p.payload), fused=p.score) for p in pts]

        if not use_ids:
            return hits
        # exact identifier lookup: "what does AC-7 require?" must always see AC-7.
        # Exact matches go FIRST: an identifier typed by the user is the strongest evidence
        # there is (the reranker, when enabled, still has the final say).
        ids = query_ids(query)
        exact = [h for h in hits if h.chunk.control_id in ids]
        seen = {h.chunk.chunk_id for h in hits}
        exact += [h for h in self.by_ids(ids, frameworks) if h.chunk.chunk_id not in seen]
        for h in exact:
            h.via_id = True
        return exact + [h for h in hits if not h.via_id]

    def by_ids(self, control_ids: list[str], frameworks: list[str] | None = None) -> list[Hit]:
        if not control_ids:
            return []
        must = [models.FieldCondition(key="control_id", match=models.MatchAny(any=control_ids))]
        if frameworks:
            must.append(
                models.FieldCondition(key="framework", match=models.MatchAny(any=frameworks))
            )
        pts, _ = self.qc.scroll(
            self.name, scroll_filter=models.Filter(must=must), limit=24, with_payload=True
        )
        return [Hit(chunk=_to_chunk(p.payload), via_id=True) for p in pts]

    # -- full pipeline --------------------------------------------------------------------
    def search(
        self,
        query: str,
        frameworks: list[str] | None = None,
        mode: Mode = "hybrid",
        rerank: bool = True,
        top_k: int | None = None,
        use_ids: bool = True,
    ) -> list[Hit]:
        """Best chunk per control, best controls first."""
        from sca.retrieval.models import rerank_scores

        top_k = top_k or self.cfg.top_k_rerank
        hits = self.candidates(query, frameworks, mode, use_ids)
        if rerank and hits:
            docs = [f"{h.chunk.citation}\n{h.chunk.body}" for h in hits]
            for h, s in zip(hits, rerank_scores(query, docs), strict=True):
                h.rerank = s
            hits.sort(key=lambda h: h.rerank or 0.0, reverse=True)
        # (without rerank: exact-id hits first, then Qdrant's fused order)

        best: dict[str, Hit] = {}
        for h in hits:
            best.setdefault(h.chunk.uid, h)
        return list(best.values())[:top_k]
