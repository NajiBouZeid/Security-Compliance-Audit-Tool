"""Evaluate semantic mapping prediction against OFFICIAL crosswalks.

For each framework pair we hide nothing from the model (it never saw these links: retrieval
uses text only), ask it to predict the targets of a source control from text alone, and
compare with the published mapping.

    Hit@5      a correct target is among the 5 suggestions
    Recall@10  share of the official targets found in the top 10
    MRR        1 / rank of the first correct target

Usage:
    uv run python scripts/eval_mapping.py               # 150 sources per pair
    uv run python scripts/eval_mapping.py --n 50 --no-rerank
"""

from __future__ import annotations

import argparse
import random
import time
from collections import defaultdict

from sca.ingestion.mappings import load_mappings
from sca.mapping import encoder
from sca.mapping.data import is_heldout_pair, is_test_source
from sca.mapping.enrich import nist_family
from sca.mapping.graph import framework_of
from sca.mapping.predict import catalog, ensemble, route, semantic_candidates
from sca.retrieval.search import Retriever

PAIRS = [  # (source framework, target framework, use link direction as published?)
    ("nist-800-53", "iso-27001", True),
    ("iso-27001", "nist-800-53", False),
    ("cis-benchmark", "cis-controls", True),
    ("cis-benchmark", "nist-800-53", True),
    ("cis-controls", "mitre-attack", True),
]
CONFIGS = [("dense", "dense", False), ("hybrid", "hybrid", False),
           ("hybrid+rerank", "hybrid", True)]


def gold_sets() -> dict[tuple[str, str], dict[str, set[str]]]:
    gold: dict[tuple[str, str], dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for m in load_mappings():
        for src, tgt in ((m.source_uid, m.target_uid), (m.target_uid, m.source_uid)):
            gold[(framework_of(src), framework_of(tgt))][src].add(tgt)
    return gold


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=150)
    ap.add_argument("--no-rerank", action="store_true")
    ap.add_argument("--base-only", action="store_true", help="skip the fine-tuned model")
    args = ap.parse_args()

    gold, cat, retr = gold_sets(), catalog(), Retriever()
    configs = [c for c in CONFIGS if not (args.no_rerank and c[2])]
    if encoder.available() and not args.base_only:
        configs += [("fine-tuned", "mapping", False), ("ensemble (RRF)", "ensemble", True),
                    ("routed", "route", True)]
    print("Only HELD-OUT sources are scored (never seen in training), same set for all configs;")
    print("pairs marked * were excluded from training entirely.\n")
    print(f"{'pair':<30}{'config':<15}{'n':>5}{'Hit@5':>8}{'R@10':>8}{'MRR':>7}")
    for src_fw, tgt_fw, _ in PAIRS:
        heldout_pair = is_heldout_pair(src_fw, tgt_fw)
        items = [(s, t) for s, t in gold[(src_fw, tgt_fw)].items()
                 if s in cat and (heldout_pair or is_test_source(s))]
        random.Random(0).shuffle(items)  # noqa: S311  (sampling, not cryptography)
        items = items[: args.n]
        label = f"{src_fw} -> {tgt_fw}{' *' if heldout_pair else ''}"
        for name, mode, rerank in configs:
            t0, hit5, rec10, mrr = time.time(), 0.0, 0.0, 0.0
            for s, targets in items:
                # ISO targets are described with NIST text: hide the query's own family
                ex = frozenset({nist_family(s)}) if src_fw == "nist-800-53" else frozenset()
                if mode == "mapping":
                    pred = [u for u, _ in encoder.search(cat[s], tgt_fw, 10, exclude_families=ex)]
                elif mode == "route":
                    pred = [u for u, _ in route(cat[s], tgt_fw, 10, retr, exclude_families=ex)]
                elif mode == "ensemble":
                    pred = [u for u, _ in ensemble(cat[s], tgt_fw, 10, retr,
                                                   exclude_families=ex)]
                else:
                    pred = [u for u, _ in semantic_candidates(cat[s], tgt_fw, 10, retr, mode,
                                                              rerank)]
                ranks = [i for i, u in enumerate(pred, 1) if u in targets]
                hit5 += bool(ranks and ranks[0] <= 5)
                rec10 += len(set(pred) & targets) / len(targets)
                mrr += 1 / ranks[0] if ranks else 0
            n = len(items)
            print(f"{label:<30}{name:<15}{n:>5}{hit5 / n:>8.2f}"
                  f"{rec10 / n:>8.2f}{mrr / n:>7.2f}   ({time.time() - t0:.0f}s)")
