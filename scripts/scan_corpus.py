"""Anti-poisoning scan of the knowledge base (run before indexing, and on a schedule).

1. Integrity: every source file must still match its SHA-256 in sources.lock.json.
   An official document that changed since it was first registered is refused.
2. Content: every chunk is scanned by the rules and the injection classifier; suspicious
   chunks are written to data/processed/quarantine.json for human review.
   build_index.py skips quarantined chunks.

Usage:
    uv run python scripts/scan_corpus.py
"""

from __future__ import annotations

import json

from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog
from sca.ingestion.provenance import IntegrityError, load_sources, verify
from sca.retrieval.chunking import chunk_catalog, preview
from sca.security.guard import Guard
from sca.security.heuristics import decode_tag_smuggling

if __name__ == "__main__":
    ok = True
    for src in load_sources():
        try:
            verify(src)
        except FileNotFoundError:
            continue
        except IntegrityError as exc:
            ok = False
            print(f"INTEGRITY FAIL  {src.id}: {exc}")
    print("integrity:", "all registered sources match their hash" if ok else "FAILED")

    chunks = list(chunk_catalog(load_catalog()))
    verdicts = Guard().check_documents([c.body for c in chunks], [c.trust for c in chunks])
    flagged = []
    for c, v in zip(chunks, verdicts, strict=True):
        if v.blocked or any(s.severity == "high" for s in v.signals):
            hidden = decode_tag_smuggling(c.body)
            flagged.append({
                "chunk_id": c.chunk_id, "blocked": v.blocked, "score": v.score,
                "signals": [s.model_dump() for s in v.signals], "reason": v.reason,
                "hidden_text": hidden, "preview": preview(c.body, 200),
            })
    out = get_settings().paths.resolved("data_processed") / "quarantine.json"
    out.write_text(json.dumps([f for f in flagged if f["blocked"]], indent=2), encoding="utf-8")
    print(f"content: {len(chunks)} chunks, {sum(f['blocked'] for f in flagged)} quarantined, "
          f"{sum(not f['blocked'] for f in flagged)} flagged for review only")
    for f in flagged[:20]:
        tag = "QUARANTINE" if f["blocked"] else "review    "
        print(f"  {tag} {f['chunk_id']}  {f['reason'] or [s['name'] for s in f['signals']]}")
    print(f"-> {out}")
