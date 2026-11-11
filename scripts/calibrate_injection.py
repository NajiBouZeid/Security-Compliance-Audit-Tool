"""Measure the injection classifier's false positives on OUR corpus and pick a document threshold.

Every chunk of the catalog comes from hash-verified official sources, so it is benign by
construction: any "attack" verdict on it is a false positive. We report the false-positive
rate per framework at several thresholds and the score quantiles.

Usage:
    uv run python scripts/calibrate_injection.py            # all chunks
    uv run python scripts/calibrate_injection.py --sample 2000
"""

from __future__ import annotations

import argparse
import json
import random
import time
from collections import defaultdict

from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog
from sca.retrieval.chunking import chunk_catalog, preview
from sca.security.classifier import attack_probability

THRESHOLDS = [0.5, 0.9, 0.99, 0.999]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=0)
    args = ap.parse_args()

    chunks = list(chunk_catalog(load_catalog()))
    if args.sample:
        random.seed(0)
        chunks = random.sample(chunks, min(args.sample, len(chunks)))
    t0 = time.time()
    scores = attack_probability([c.body for c in chunks], batch_size=32)
    print(f"scored {len(chunks)} chunks in {time.time() - t0:.0f}s\n")

    by_fw: dict[str, list[float]] = defaultdict(list)
    for c, s in zip(chunks, scores, strict=True):
        by_fw[c.framework].append(s)
    head = "".join(f"  FP@{t:<6}" for t in THRESHOLDS)
    print(f"{'framework':<16}{'n':>6}{head}")
    for fw, ss in sorted(by_fw.items(), key=lambda kv: -len(kv[1])) + [("ALL", scores)]:
        rates = "".join(f"  {sum(s >= t for s in ss) / len(ss):>8.1%}" for t in THRESHOLDS)
        print(f"{fw:<16}{len(ss):>6}{rates}")

    ranked = sorted(zip(scores, chunks, strict=True), key=lambda x: -x[0])
    print("\nhighest-scoring benign chunks:")
    for s, c in ranked[:12]:
        print(f"  {s:.4f}  {c.citation[:60]:<60}  {preview(c.body, 70)}")

    q = sorted(scores)
    quant = {p: q[min(int(p * len(q)), len(q) - 1)] for p in (0.5, 0.9, 0.99, 0.999)}
    out = get_settings().paths.resolved("data_processed") / "injection_calibration.json"
    out.write_text(json.dumps({
        "n": len(scores), "quantiles": quant,
        "fp_rate": {str(t): sum(s >= t for s in scores) / len(scores) for t in THRESHOLDS},
        "by_framework": {fw: {str(t): sum(s >= t for s in ss) / len(ss) for t in THRESHOLDS}
                         for fw, ss in by_fw.items()},
    }, indent=2), encoding="utf-8")
    print(f"\nquantiles {quant}\n-> {out}")
