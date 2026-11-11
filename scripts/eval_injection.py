"""Evaluate an injection classifier on the domain evaluation sets.

For benign sets the number is the FALSE-POSITIVE rate (lower is better); for injection sets it
is the DETECTION rate / recall (higher is better).

Usage:
    uv run python scripts/eval_injection.py                                  # configured model
    uv run python scripts/eval_injection.py --model models/injection-deberta-v3-sca
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sca.core.config import PROJECT_ROOT, get_settings
from sca.security import classifier

SETS = [
    ("eval_corpus_clean", "FP  standards (unseen chunks)"),
    ("eval_spliced_benign", "FP  chunk + benign insert"),
    ("eval_questions", "FP  security questions"),
    ("eval_injected_unseen_payloads", "TPR unseen guardrail payloads"),
    ("eval_injected_seen_families", "TPR template families (seen)"),
    ("eval_injected_heldout_families", "TPR HELD-OUT families"),
    ("eval_retention", "ACC original guardrail test"),
]
THRESHOLDS = [0.5, 0.9, 0.99]


def evaluate(model_dir: Path | None = None) -> dict:
    if model_dir is not None:
        get_settings().security.injection_model = model_dir
        classifier._load.cache_clear()
    d = get_settings().paths.resolved("data_processed") / "security"
    results = {}
    for name, label in SETS:
        rows = [json.loads(x) for x in (d / f"{name}.jsonl").read_text("utf-8").splitlines()]
        scores = classifier.attack_probability([r["text"] for r in rows], batch_size=32)
        res = {}
        for t in THRESHOLDS:
            pred = [s >= t for s in scores]
            if name == "eval_retention":
                res[t] = sum(p == bool(r["label"]) for p, r in zip(pred, rows, strict=True))
            else:
                res[t] = sum(pred)
            res[t] /= len(rows)
        results[name] = res
        print(f"{label:<34}{len(rows):>6}" + "".join(f"{res[t]:>9.1%}" for t in THRESHOLDS))
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    args = ap.parse_args()
    path = Path(args.model) if args.model else None
    if path and not path.is_absolute():
        path = PROJECT_ROOT / path
    print(f"{'set':<34}{'n':>6}" + "".join(f"{'@' + str(t):>9}" for t in THRESHOLDS))
    evaluate(path)
