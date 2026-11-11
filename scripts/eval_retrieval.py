"""Measure retrieval quality on eval/retrieval_gold.jsonl (ablation of every stage).

Metrics (a question counts as solved if ANY of its relevant controls is returned):
    Hit@1  - the first result is relevant
    Hit@5  - a relevant control is in the 5 results given to the LLM (what matters for Q&A)
    MRR    - mean of 1/rank of the first relevant result (rewards ranking it higher)

Usage:
    uv run python scripts/eval_retrieval.py            # all configurations
    uv run python scripts/eval_retrieval.py --show-misses
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from sca.core.config import PROJECT_ROOT
from sca.retrieval.search import Retriever

GOLD = PROJECT_ROOT / "eval" / "retrieval_gold.jsonl"
CONFIGS = [  # (name, mode, rerank, exact-id lookup) - each row adds one stage
    ("dense", "dense", False, False),
    ("bm25", "sparse", False, False),
    ("hybrid (RRF)", "hybrid", False, False),
    ("hybrid + ids", "hybrid", False, True),
    ("hybrid+ids+rerank", "hybrid", True, True),
]


def is_relevant(uid: str, relevant: list[str]) -> bool:
    return any(uid.startswith(r[:-1]) if r.endswith("*") else uid == r for r in relevant)


def first_rank(uids: list[str], relevant: list[str]) -> int | None:
    return next((i for i, u in enumerate(uids, start=1) if is_relevant(u, relevant)), None)


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--show-misses", action="store_true")
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--no-rerank", action="store_true", help="skip the cross-encoder configs")
    args = ap.parse_args()
    configs = [c for c in CONFIGS if not (args.no_rerank and c[2])]

    gold = load(GOLD)
    retriever = Retriever()
    print(f"{len(gold)} questions\n")
    print(f"{'configuration':<18}{'Hit@1':>7}{'Hit@' + str(args.k):>7}{'MRR':>7}   Hit@k by type")
    for name, mode, rerank, use_ids in configs:
        h1 = hk = mrr = 0.0
        by_type: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        misses = []
        for item in gold:
            hits = retriever.search(item["q"], mode=mode, rerank=rerank, top_k=args.k,
                                    use_ids=use_ids)
            uids = [h.chunk.uid for h in hits]
            r = first_rank(uids, item["relevant"])
            by_type[item["type"]][1] += 1
            if r:
                h1 += r == 1
                hk += 1
                mrr += 1 / r
                by_type[item["type"]][0] += 1
            else:
                misses.append((item["q"], uids[:3]))
        n = len(gold)
        types = "  ".join(f"{t}:{a}/{b}" for t, (a, b) in sorted(by_type.items()))
        print(f"{name:<18}{h1 / n:>7.2f}{hk / n:>7.2f}{mrr / n:>7.2f}   {types}")
        if args.show_misses:
            for q, top in misses:
                print(f"     miss: {q!r} -> {top}")
