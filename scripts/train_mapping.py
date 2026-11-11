"""Fine-tune bge-m3 to embed "source control" close to "the control it officially maps to".

Contrastive learning with in-batch negatives (MultipleNegativesRankingLoss, written out):
    batch of B pairs (q_i, t_i)  ->  S = 20 * cos(q_i, t_j)   (B x B similarity matrix)
    loss = cross_entropy(S, diagonal) + cross_entropy(S^T, diagonal)
Each query must rank its own target above the B-1 other targets of the batch: every other
pair is a free negative example. Batches never contain the same source or target twice
(otherwise a correct target would be punished as a "negative").

Memory: bge-m3 has 568M parameters; AdamW on all of them needs ~9 GB of optimizer state.
We train only the top N transformer layers (frozen layers store no activations for backprop),
which fits an 8 GB GPU and limits catastrophic forgetting.

Usage:
    uv run python scripts/train_mapping.py            # ~20-40 min on an RTX 4060
"""

from __future__ import annotations

import argparse
import json
import random
import time

# isort: off
import sca  # noqa: F401  (first: switches Hugging Face to offline before it is imported)
# isort: on
import torch
import torch.nn.functional as F  # noqa: N812
from sentence_transformers import SentenceTransformer

from sca.core.config import PROJECT_ROOT, get_settings
from sca.ingestion.pipeline import load_catalog
from sca.mapping.data import (
    directed_links,
    is_heldout_pair,
    is_test_source,
    prefix,
    target_text,
)
from sca.mapping.predict import query_text

OUT = PROJECT_ROOT / "models" / "bge-m3-mapping"
MAX_PER_DIRECTION = 2500       # NIST->ATT&CK has 5k links: cap so it does not dominate
SCALE = 20.0


def build_pairs(rng: random.Random) -> list[tuple[str, str, str, str]]:
    """(query, target, source uid, target uid) for training sources of non-held-out pairs."""
    cat = {c.uid: c for c in load_catalog()}
    pairs = []
    for (sf, tf), by_src in directed_links().items():
        if is_heldout_pair(sf, tf):
            continue
        direction = []
        for s, targets in by_src.items():
            if s not in cat or is_test_source(s):
                continue
            for t, rel in targets.items():
                if t in cat:
                    direction.append((prefix(sf, tf, rel) + query_text(cat[s]),
                                      target_text(cat[t]), s, t))
        rng.shuffle(direction)
        pairs += direction[:MAX_PER_DIRECTION]
        print(f"  {sf:>14} -> {tf:<14} {min(len(direction), MAX_PER_DIRECTION):>5} pairs")
    rng.shuffle(pairs)
    return pairs


def batches(pairs, size: int):
    """Greedy batching without duplicate sources or targets inside a batch."""
    pending = list(pairs)
    while pending:
        batch, srcs, tgts, rest = [], set(), set(), []
        for p in pending:
            if len(batch) < size and p[2] not in srcs and p[3] not in tgts:
                batch.append(p)
                srcs.add(p[2])
                tgts.add(p[3])
            else:
                rest.append(p)
        pending = rest
        if len(batch) >= 2:
            yield batch


def embed(model: SentenceTransformer, texts: list[str]) -> torch.Tensor:
    prep = getattr(model, "preprocess", None) or model.tokenize    # ST 6 renamed it
    feats = {k: (v.to(model.device) if isinstance(v, torch.Tensor) else v)
             for k, v in prep(texts).items()}
    return F.normalize(model(feats)["sentence_embedding"], dim=-1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=1)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--train-layers", type=int, default=8)
    ap.add_argument("--max-len", type=int, default=256)
    args = ap.parse_args()

    rng = random.Random(0)  # noqa: S311  (shuffling, not cryptography)
    torch.manual_seed(0)
    print("training pairs (NIST<->ISO held out, 20% of sources held out):")
    pairs = build_pairs(rng)
    print(f"  total {len(pairs)}")

    model = SentenceTransformer(get_settings().embeddings.model, device="cuda")
    model.max_seq_length = args.max_len
    enc = model[0].auto_model
    for p in enc.parameters():
        p.requires_grad = False
    layers = enc.encoder.layer
    for layer in layers[len(layers) - args.train_layers:]:
        for p in layer.parameters():
            p.requires_grad = True
    trainable = [p for p in enc.parameters() if p.requires_grad]
    print(f"trainable parameters: {sum(p.numel() for p in trainable) / 1e6:.0f}M "
          f"of {sum(p.numel() for p in enc.parameters()) / 1e6:.0f}M")

    opt = torch.optim.AdamW(trainable, lr=args.lr, weight_decay=0.01)
    steps = args.epochs * (len(pairs) // args.batch + 1)
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: min(1.0, (s + 1) / (0.06 * steps)) * max(0.0, 1 - s / steps))
    model.train()
    log, step, t0 = [], 0, time.time()
    for epoch in range(args.epochs):
        rng.shuffle(pairs)
        for batch in batches(pairs, args.batch):
            with torch.autocast("cuda", dtype=torch.bfloat16):
                q = embed(model, [b[0] for b in batch])
                t = embed(model, [b[1] for b in batch])
                scores = SCALE * q @ t.T
                labels = torch.arange(len(batch), device=scores.device)
                loss = (F.cross_entropy(scores.float(), labels)
                        + F.cross_entropy(scores.float().T, labels)) / 2
            loss.backward()
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            opt.step()
            sched.step()
            opt.zero_grad()
            step += 1
            if step % 25 == 0:
                log.append({"step": step, "loss": round(loss.item(), 4)})
                print(f"epoch {epoch} step {step}/{steps} loss {loss.item():.4f} "
                      f"({time.time() - t0:.0f}s)", flush=True)

    model.eval()
    OUT.mkdir(parents=True, exist_ok=True)
    model.save(str(OUT))
    (OUT / "train_log.json").write_text(json.dumps(log, indent=1))
    print(f"saved -> {OUT}")
