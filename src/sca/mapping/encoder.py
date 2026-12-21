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
from sca.mapping import enrich
from sca.mapping.data import TARGET_CHARS, prefix, target_text

MODEL_DIR = PROJECT_ROOT / "models" / "bge-m3-mapping"
DEFAULT_RELATION = {"mitre-attack": "mitigates", "cis-benchmark": "superset",
                    "iso-27001": "related", "nist-800-53": "related"}


def available() -> bool:
    return (MODEL_DIR / "config.json").exists()


@lru_cache
def _model():
    from sentence_transformers import SentenceTransformer

    from sca.retrieval.models import fp16_kwargs, resolve_device

    device = resolve_device("cuda")
    model = SentenceTransformer(str(MODEL_DIR), device=device, model_kwargs=fp16_kwargs(device))
    model.max_seq_length = 256
    model.half()
    return model


# Bump when target texts change: the cache must not keep serving vectors of the old texts
# (uids and model mtime would both still match).
TEXT_VERSION = "iso-olir-proxies-v1"


def index_text(ctl: Control, catalog: dict[str, Control],
               exclude: frozenset[str] = frozenset()) -> str:
    """Target text: ISO controls (titles only) are described by their NIST OLIR proxies
    (measured in scripts/eval_iso_enrichment.py: NIST->ISO Hit@5 0.68 -> 0.75)."""
    if ctl.framework.value == enrich.ISO:
        return enrich.describe(ctl, catalog, budget=TARGET_CHARS, exclude=exclude)
    return target_text(ctl)


@lru_cache
def _index():
    import torch

    from sca.ingestion.pipeline import load_catalog

    cache = get_settings().paths.resolved("data_processed") / "mapping_vectors.pt"
    controls = [c for c in load_catalog() if not c.extra.get("withdrawn")]
    uids = [c.uid for c in controls]
    fws = {c.uid: c.framework.value for c in controls}
    if cache.exists():
        data = torch.load(cache, weights_only=True)
        if (data["uids"] == uids and data["mtime"] == MODEL_DIR.stat().st_mtime
                and data.get("text_version") == TEXT_VERSION):
            return uids, data["vectors"], fws
    cat = {c.uid: c for c in controls}
    vecs = _model().encode([index_text(c, cat) for c in controls], batch_size=32,
                           convert_to_tensor=True, normalize_embeddings=True,
                           show_progress_bar=True).float().cpu()
    torch.save({"uids": uids, "vectors": vecs, "mtime": MODEL_DIR.stat().st_mtime,
                "text_version": TEXT_VERSION}, cache)
    return uids, vecs, fws


def encode_query(ctl: Control, target_framework: str, relation: str | None = None):
    from sca.mapping.predict import query_text

    rel = relation or DEFAULT_RELATION.get(target_framework, "related")
    return _model().encode(prefix(ctl.framework.value, target_framework, rel) + query_text(ctl),
                           convert_to_tensor=True, normalize_embeddings=True,
                           show_progress_bar=False).float().cpu()


def encode_targets(texts: list[str]):
    """Embed arbitrary target texts (e.g. enriched ISO descriptions), same space as _index()."""
    return _model().encode(texts, batch_size=32, convert_to_tensor=True,
                           normalize_embeddings=True, show_progress_bar=False).float().cpu()


def vectors() -> dict[str, int]:
    """uid -> row in the cached target matrix (see _index)."""
    uids, _, _ = _index()
    return {u: i for i, u in enumerate(uids)}


def search(ctl: Control, target_framework: str, k: int = 10, relation: str | None = None,
           exclude_families: frozenset[str] = frozenset()) -> list[tuple[str, float]]:
    """`exclude_families` (evaluation only): NIST families removed from ISO descriptions so a
    NIST query cannot find its own text inside its gold targets. Affected rows re-embedded."""
    uids, vecs, fw = _index()
    if exclude_families and target_framework == enrich.ISO:
        touched = enrich.affected(exclude_families)
        rows = [i for i, u in enumerate(uids) if u in touched]
        if rows:
            from sca.mapping.predict import catalog

            cat = catalog()
            vecs = vecs.clone()
            vecs[rows] = encode_targets([index_text(cat[uids[i]], cat, exclude_families)
                                         for i in rows])
    q = encode_query(ctl, target_framework, relation)
    scores = vecs @ q
    order = scores.argsort(descending=True).tolist()
    out = []
    for i in order:
        if fw[uids[i]] == target_framework:
            out.append((uids[i], float(scores[i])))
            if len(out) == k:
                break
    return out
