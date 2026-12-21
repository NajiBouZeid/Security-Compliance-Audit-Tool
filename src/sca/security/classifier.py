"""Transformer prompt-injection classifier (DeBERTa-v3-base fine-tuned in the guardrail project).

Same model, two very different inputs:
  * user questions        - close to its training data (chat prompts)
  * retrieved documents   - security standards, full of attack vocabulary
                            ("adversaries may inject code into processes ...")
A classifier trained on prompts can mistake an ATT&CK description for an attack ON US.
That is why thresholds are per channel and the document threshold is calibrated on our own
corpus (scripts/calibrate_injection.py): the catalog is hash-verified official text, so every
chunk in it is a known negative.
"""

from __future__ import annotations

from functools import lru_cache

from sca.core.config import get_settings
from sca.core.logging import get_logger

log = get_logger(__name__)
MAX_LENGTH = 512


@lru_cache
def _load():
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    from sca.retrieval.models import fp16_kwargs, resolve_device

    path = get_settings().security.model_path()
    if not (path / "model.safetensors").exists():
        raise FileNotFoundError(f"injection classifier not found in {path}")
    device = resolve_device(get_settings().embeddings.device)
    tok = AutoTokenizer.from_pretrained(path)
    model = AutoModelForSequenceClassification.from_pretrained(
        path, **fp16_kwargs(device)).to(device).eval()
    if device != "cpu":
        model.half()
    log.info("injection classifier %s on %s", path.name, device)
    return tok, model, device, torch


def available() -> bool:
    return (get_settings().security.model_path() / "model.safetensors").exists()


def attack_probability(texts: list[str], batch_size: int = 16) -> list[float]:
    """P(attack) for each text (label 1 = attack, as trained in the guardrail project)."""
    if not texts:
        return []
    tok, model, device, torch = _load()
    out: list[float] = []
    for i in range(0, len(texts), batch_size):
        enc = tok(texts[i : i + batch_size], truncation=True, max_length=MAX_LENGTH,
                  padding=True, return_tensors="pt").to(device)
        with torch.no_grad():
            probs = model(**enc).logits.float().softmax(-1)[:, 1]
        out.extend(probs.tolist())
    return out
