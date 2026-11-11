"""Mapping retrieval with the fine-tuned bge-m3 (models/bge-m3-mapping).

Kept separate from the Q&A index on purpose: the mapping model is trained for "control A maps
to control B", not "question -> passage", and must not degrade Q&A retrieval. The corpus is
small (one vector per control, ~5k x 1024 floats), so search is a single matrix product in
memory; vectors are cached in data/processed/mapping_vectors.pt.
"""

from __future__ import annotations

from functools import lru_cache

from sca.core.config import PROJECT_ROOT, get_settings
from sca.core.schemas import Control
from sca.mapping.data import prefix, target_text

MODEL_DIR = PROJECT_ROOT / "models" / "bge-m3-mapping"
DEFAULT_RELATION = {"mitre-attack": "mitigates", "cis-benchmark": "superset",
                    "iso-27001": "related", "nist-800-53": "related"}


def available() -> bool:
    return (MODEL_DIR / "config.json").exists()


@lru_cache
def _model():
    from sentence_transformers import SentenceTransformer

    from sca.retrieval.models import resolve_device

    model = SentenceTransformer(str(MODEL_DIR), device=resolve_device("cuda"))
    model.max_seq_length = 256
    model.half()
    return model


@lru_cache
def _index():
    import torch

    from sca.ingestion.pipeline import load_catalog

    cache = get_settings().paths.resolved("data_processed") / "mapping_vectors.pt"
    controls = [c for c in load_catalog() if not c.extra.get("withdrawn")]
    uids = [c.uid for c in controls]
    if cache.exists():
        data = torch.load(cache, weights_only=True)
        if data["uids"] == uids and data["mtime"] == MODEL_DIR.stat().st_mtime:
            return uids, data["vectors"], {c.uid: c.framework.value for c in controls}
    vecs = _model().encode([target_text(c) for c in controls], batch_size=32,
                           convert_to_tensor=True, normalize_embeddings=True,
                           show_progress_bar=True).float().cpu()
    torch.save({"uids": uids, "vectors": vecs, "mtime": MODEL_DIR.stat().st_mtime}, cache)
    return uids, vecs, {c.uid: c.framework.value for c in controls}


def search(ctl: Control, target_framework: str, k: int = 10,
           relation: str | None = None) -> list[tuple[str, float]]:
    from sca.mapping.predict import query_text

    uids, vecs, fw = _index()
    rel = relation or DEFAULT_RELATION.get(target_framework, "related")
    q = _model().encode(prefix(ctl.framework.value, target_framework, rel) + query_text(ctl),
                        convert_to_tensor=True, normalize_embeddings=True).float().cpu()
    scores = vecs @ q
    order = scores.argsort(descending=True).tolist()
    out = []
    for i in order:
        if fw[uids[i]] == target_framework:
            out.append((uids[i], float(scores[i])))
            if len(out) == k:
                break
    return out
