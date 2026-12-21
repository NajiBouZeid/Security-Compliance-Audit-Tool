"""Transformer models used by retrieval: the bi-encoder (embeddings) and the cross-encoder.

Bi-encoder vs cross-encoder, the core idea of "retrieve then rerank":
  * bi-encoder (bge-m3): query and document are encoded SEPARATELY into vectors. Documents are
    encoded once at index time, so searching 7,000 chunks is a fast vector lookup.
  * cross-encoder (bge-reranker-v2-m3): reads query AND document TOGETHER, so attention can
    compare every query word with every document word. Much more accurate, but must run once
    per (query, doc) pair -> only affordable on the ~30 candidates the bi-encoder found.

Models are loaded lazily and cached: loading bge-m3 takes seconds and ~1.2 GB of VRAM (fp16).
torch / sentence-transformers are imported inside functions so the rest of the package
(and the tests) work without the heavy "ml" dependency group.
"""

from __future__ import annotations

from functools import lru_cache
from typing import TYPE_CHECKING

from sca.core.config import get_settings
from sca.core.logging import get_logger

if TYPE_CHECKING:
    from sentence_transformers import CrossEncoder, SentenceTransformer

log = get_logger(__name__)


def resolve_device(wanted: str) -> str:
    import torch

    if wanted.startswith("cuda") and not torch.cuda.is_available():
        log.warning("CUDA requested but not available -> falling back to CPU (much slower)")
        return "cpu"
    return wanted


def fp16_kwargs(device: str) -> dict:
    """Load weights straight in fp16 on the GPU. Loading fp32 and calling .half() afterwards
    needs twice the memory at load time, and PyTorch keeps that peak reserved: measured
    8.6 GB of committed RAM for the server process, which left Ollama unable to load."""
    if device == "cpu":
        return {}
    import torch

    return {"dtype": torch.float16}


def release_gpu_memory() -> None:
    """Hand PyTorch's cached-but-unused VRAM back to the driver, so the next program (Ollama)
    sees what is really free. Never imports torch: a no-op when no model was loaded."""
    import sys

    torch = sys.modules.get("torch")
    if torch is not None and torch.cuda.is_available():
        torch.cuda.empty_cache()


def _half(module) -> None:
    """fp16 halves VRAM and roughly doubles speed on the RTX 4060, with no measurable
    retrieval loss for these models."""
    target = module if hasattr(module, "half") else getattr(module, "model", None)
    if target is not None:
        target.half()


@lru_cache
def embedder() -> SentenceTransformer:
    from sentence_transformers import SentenceTransformer

    cfg = get_settings().embeddings
    device = resolve_device(cfg.device)
    model = SentenceTransformer(cfg.model, device=device, model_kwargs=fp16_kwargs(device))
    model.max_seq_length = 1024          # our chunks are <= ~500 tokens; caps memory spikes
    if device != "cpu":
        _half(model)
    log.info("embedder %s on %s", cfg.model, device)
    return model


@lru_cache
def reranker() -> CrossEncoder:
    from sentence_transformers import CrossEncoder

    cfg = get_settings()
    device = resolve_device(cfg.embeddings.device)
    model = CrossEncoder(cfg.reranker.model, device=device, max_length=512,
                         model_kwargs=fp16_kwargs(device))
    if device != "cpu":
        _half(model)
    log.info("reranker %s on %s", cfg.reranker.model, device)
    return model


def embed(texts: list[str], batch_size: int | None = None, progress: bool = False):
    """L2-normalised dense vectors -> cosine similarity == dot product."""
    return embedder().encode(
        texts,
        batch_size=batch_size or get_settings().embeddings.batch_size,
        normalize_embeddings=True,
        convert_to_numpy=True,
        show_progress_bar=progress,
    )


def rerank_scores(query: str, docs: list[str]) -> list[float]:
    if not docs:
        return []
    # one output logit + sigmoid -> relevance in [0, 1]
    scores = reranker().predict([(query, d) for d in docs], batch_size=16,
                                show_progress_bar=False)
    return [float(s) for s in scores]
