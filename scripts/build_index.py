"""Chunk the Control Catalog, embed it with bge-m3 and (re)build the Qdrant collection.

Usage:
    uv run python scripts/build_index.py            # full rebuild (~5 min on an RTX 4060)
    uv run python scripts/build_index.py --dry-run  # chunk only, print statistics
"""

from __future__ import annotations

import argparse
import time
from collections import Counter

from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog
from sca.retrieval import sparse, store
from sca.retrieval.chunking import chunk_catalog

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    controls = load_catalog()
    chunks = list(chunk_catalog(controls))
    by_fw = Counter(c.framework for c in chunks)
    print(f"{len(controls)} controls -> {len(chunks)} chunks")
    for fw, n in by_fw.most_common():
        print(f"  {fw:<16} {n}")
    longest = max(len(c.embed_text) for c in chunks)
    print(f"longest chunk: {longest} chars")
    if args.dry_run:
        raise SystemExit(0)

    from sca.retrieval.models import embed

    t0 = time.time()
    vectors = embed([c.embed_text for c in chunks], progress=True)
    print(f"embedded in {time.time() - t0:.0f}s")

    avg_len = sparse.average_length([c.embed_text for c in chunks])
    qc = store.client()
    store.recreate(qc)
    n = store.upsert(qc, chunks, vectors, avg_len)
    store.write_meta(avg_len, n, get_settings().embeddings.model)
    print(f"indexed {n} points into '{store.collection_name()}' (BM25 avg length {avg_len:.0f})")
