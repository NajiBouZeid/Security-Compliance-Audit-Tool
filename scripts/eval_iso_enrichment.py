"""Does describing ISO 27001 controls with NIST OLIR proxy text improve mapping INTO ISO?

Two test sets, both scored on Hit@5 / Recall@10 / MRR over ALL ISO controls:

  NIST -> ISO   gold = OLIR. The source's whole NIST family is EXCLUDED from every ISO
                description (see sca.mapping.enrich), otherwise the answer is in the target.
                This is pessimistic: when the gold ISO control's only proxy is the source
                itself (A.5.17 <- IA-5), enrichment can not help at all here.
  BENCH -> ISO  gold DERIVED = CIS benchmark -> NIST (official CIS refs) o NIST -> ISO
                (OLIR). Two hops -> noisy gold, but nothing needs excluding: the benchmark's
                text is never part of a description, like the real ANSSI -> ISO use.
                Only benchmark recs held out from mapping-model training are scored.

Configs ("title" = what we have today, "desc" = enriched description):
  title/ft     fine-tuned mapping model vs title-only ISO vectors (current routing)
  title/rr     cross-encoder reranker vs title-only text
  desc/ft      fine-tuned mapping model vs enriched descriptions
  desc/base    base bge-m3 vs enriched descriptions
  desc/rr      cross-encoder reranker vs enriched descriptions
  proxy-max    ISO score = max(title sim, best sim of the query to any proxy NIST control)

Usage: uv run python scripts/eval_iso_enrichment.py [--n 150] [--show 5]
"""

from __future__ import annotations

import argparse
import random
import time
from collections import defaultdict

import torch

from sca.ingestion.mappings import load_mappings
from sca.mapping import encoder
from sca.mapping.data import is_test_source, target_text
from sca.mapping.enrich import ISO, NIST, affected, describe, nist_family, proxies
from sca.mapping.graph import framework_of
from sca.mapping.predict import catalog, query_text
from sca.retrieval.models import embed, rerank_scores

FT_BUDGET, RR_BUDGET, RR_QUERY = 1000, 900, 700
CONFIGS = ["title/ft", "title/rr", "desc/ft", "desc/base", "desc/rr", "proxy-max"]


def gold() -> dict[str, dict[str, set[str]]]:
    olir: dict[str, set[str]] = defaultdict(set)
    bench_nist: dict[str, set[str]] = defaultdict(set)
    for m in load_mappings():
        s, t = m.source_uid, m.target_uid
        if m.origin == "nist-olir":
            olir[s if s.startswith(NIST) else t].add(t if s.startswith(NIST) else s)
        elif {framework_of(s), framework_of(t)} == {"cis-benchmark", NIST}:
            b, n = (s, t) if s.startswith("cis-benchmark") else (t, s)
            bench_nist[b].add(n)
    bench: dict[str, set[str]] = {}
    for b, ns in bench_nist.items():
        isos = set().union(*(olir.get(n, set()) | olir.get(nist_family(n), set()) for n in ns))
        if isos and is_test_source(b):
            bench[b] = isos
    return {"nist-800-53 -> iso *": dict(olir), "cis-benchmark -> iso (derived)": bench}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=150)
    ap.add_argument("--show", type=int, default=0, help="print N example rankings per set")
    args = ap.parse_args()

    cat = catalog()
    iso_uids = [u for u, c in cat.items() if c.framework.value == ISO
                and not c.extra.get("withdrawn")]
    row = encoder.vectors()
    _, all_vecs, _ = encoder._index()
    # explicit: the cached index now holds ENRICHED ISO vectors
    title_vecs = encoder.encode_targets([target_text(cat[u]) for u in iso_uids])
    titles_rr = [describe(cat[u], cat, budget=0) for u in iso_uids]
    full_desc = {u: describe(cat[u], cat, FT_BUDGET) for u in iso_uids}
    desc_ft = encoder.encode_targets([full_desc[u] for u in iso_uids])
    desc_base = torch.tensor(embed([full_desc[u] for u in iso_uids]))
    with_proxy = sum(1 for u in iso_uids if proxies().get(u))
    print(f"{len(iso_uids)} ISO controls, {with_proxy} have OLIR proxies. "
          f"Example:\n  {full_desc['iso-27001:2022:A.5.17'][:300]}...\n")

    print(f"{'set':<34}{'config':<12}{'n':>5}{'Hit@5':>8}{'R@10':>8}{'MRR':>7}")
    for name, items in gold().items():
        pairs = sorted((s, t) for s, t in items.items() if s in cat)
        random.Random(0).shuffle(pairs)  # noqa: S311  (sampling, not cryptography)
        pairs = pairs[: args.n]
        stats = {c: [0.0, 0.0, 0.0] for c in CONFIGS}
        helpable = 0
        t0 = time.time()
        for i, (src, targets) in enumerate(pairs):
            ctl = cat[src]
            excl = frozenset({nist_family(src)}) if src.startswith(NIST) else frozenset()
            helpable += any(nist_family(n) not in excl
                            for t in targets for n in proxies().get(t, ()))
            # descriptions with the source family removed: re-embed only what changed
            touched = affected(excl)
            descs = {u: describe(cat[u], cat, FT_BUDGET, excl) if u in touched else full_desc[u]
                     for u in iso_uids}
            d_ft, d_base = desc_ft.clone(), desc_base.clone()
            idx = [j for j, u in enumerate(iso_uids) if u in touched]
            if idx:
                texts = [descs[iso_uids[j]] for j in idx]
                d_ft[idx] = encoder.encode_targets(texts)
                d_base[idx] = torch.tensor(embed(texts))

            q_iso = encoder.encode_query(ctl, ISO)
            q_nist = encoder.encode_query(ctl, NIST)
            q_base = torch.tensor(embed([query_text(ctl)])[0])
            qr = query_text(ctl)[:RR_QUERY]
            rr_descs = [describe(cat[u], cat, RR_BUDGET, excl) for u in iso_uids]

            title_sim = title_vecs @ q_iso
            proxy_sim = title_sim.clone()
            for j, u in enumerate(iso_uids):
                ps = [row[n] for n in proxies().get(u, ()) if n in row
                      and nist_family(n) not in excl]
                if ps:
                    proxy_sim[j] = max(float(title_sim[j]), float((all_vecs[ps] @ q_nist).max()))
            scores = {
                "title/ft": title_sim,
                "title/rr": torch.tensor(rerank_scores(qr, titles_rr)),
                "desc/ft": d_ft @ q_iso,
                "desc/base": d_base @ q_base,
                "desc/rr": torch.tensor(rerank_scores(qr, rr_descs)),
                "proxy-max": proxy_sim,
            }
            for c, sc in scores.items():
                pred = [iso_uids[j] for j in sc.argsort(descending=True)[:10].tolist()]
                ranks = [r for r, u in enumerate(pred, 1) if u in targets]
                st = stats[c]
                st[0] += bool(ranks and ranks[0] <= 5)
                st[1] += len(set(pred) & targets) / len(targets)
                st[2] += 1 / ranks[0] if ranks else 0
                if i < args.show and c in ("title/ft", "desc/rr", "proxy-max"):
                    print(f"  [{c}] {src} gold={sorted(t.split(':')[-1] for t in targets)}"
                          f" top5={[u.split(':')[-1] for u in pred[:5]]}")
        n = len(pairs)
        for c in CONFIGS:
            h, r, m = stats[c]
            print(f"{name:<34}{c:<12}{n:>5}{h / n:>8.2f}{r / n:>8.2f}{m / n:>7.2f}")
        print(f"  ({helpable}/{n} queries have a non-excluded proxy on a gold target; "
              f"{time.time() - t0:.0f}s)\n")


if __name__ == "__main__":
    main()
