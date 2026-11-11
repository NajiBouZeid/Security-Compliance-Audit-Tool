"""Qdrant collection: one point per chunk, two named vectors per point.

    "dense" : 1024-d bge-m3 embedding, cosine distance   -> semantic search
    "bm25"  : sparse BM25 term weights, Qdrant applies IDF -> lexical / identifier search

Keeping both in ONE collection lets Qdrant run both searches and fuse them server-side in a
single request (Query API + prefetch + RRF), and both always describe the same points.
Payload indexes on framework / uid / control_id make filtered search fast
("only CIS Benchmark Debian", "fetch AC-7 by id").
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from qdrant_client import QdrantClient, models

from sca.core.config import get_settings
from sca.core.logging import get_logger
from sca.retrieval import sparse
from sca.retrieval.chunking import Chunk

log = get_logger(__name__)

DENSE, SPARSE = "dense", "bm25"
DENSE_DIM = 1024
PAYLOAD_KEYWORDS = ("framework", "uid", "control_id", "kind", "field")


def client() -> QdrantClient:
    return QdrantClient(url=get_settings().vector_store.url, timeout=60)


def collection_name() -> str:
    return get_settings().vector_store.collection


def recreate(qc: QdrantClient) -> None:
    name = collection_name()
    if qc.collection_exists(name):
        qc.delete_collection(name)
    qc.create_collection(
        name,
        vectors_config={
            DENSE: models.VectorParams(size=DENSE_DIM, distance=models.Distance.COSINE)
        },
        sparse_vectors_config={SPARSE: models.SparseVectorParams(modifier=models.Modifier.IDF)},
    )
    for key in PAYLOAD_KEYWORDS:
        qc.create_payload_index(name, key, field_schema=models.PayloadSchemaType.KEYWORD)


def payload(chunk: Chunk) -> dict:
    # embed_text is derivable (header + body): not stored, keeps the collection small
    return chunk.model_dump(exclude={"embed_text"})


def upsert(
    qc: QdrantClient,
    chunks: list[Chunk],
    dense_vectors: Iterable,
    avg_len: float,
    batch: int = 256,
) -> int:
    name = collection_name()
    points: list[models.PointStruct] = []
    total = 0
    for chunk, vec in zip(chunks, dense_vectors, strict=True):
        idx, val = sparse.doc_vector(chunk.embed_text, avg_len)
        points.append(
            models.PointStruct(
                id=chunk.point_id,
                vector={
                    DENSE: [float(x) for x in vec],
                    SPARSE: models.SparseVector(indices=idx, values=val),
                },
                payload=payload(chunk),
            )
        )
        if len(points) >= batch:
            qc.upsert(name, points=points, wait=True)
            total += len(points)
            points = []
    if points:
        qc.upsert(name, points=points, wait=True)
        total += len(points)
    return total


def write_meta(avg_len: float, n_chunks: int, model: str) -> None:
    path = get_settings().paths.resolved("data_processed") / "index_meta.json"
    path.write_text(
        json.dumps({"avg_len": avg_len, "chunks": n_chunks, "embedding_model": model}, indent=2),
        encoding="utf-8",
    )
