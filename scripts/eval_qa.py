"""End-to-end evaluation of cited compliance Q&A (Phase 7).

On the 30 questions of eval/retrieval_gold.jsonl (each with its relevant controls):

  retrieval    a relevant control is among the 5 sources given to the LLM
  answered     an answer was produced (not "not found", not blocked by the guard)
  grounded     the answer carries at least one valid [S#] citation
  cites gold   at least one citation is a relevant control
  literals     backticked values / paths / commands found verbatim in the cited sources
  claims       NLI verdict of every claim against the sources it cites

All answers are generated first, the LLM is unloaded, then the NLI model checks the claims
(the two do not fit in memory together on a 16 GB laptop).

    SCA_LLM__GENERATOR_MODEL=qwen2.5:7b PYTHONUTF8=1 \
        uv run --no-sync python scripts/eval_qa.py
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter

from sca.core.config import PROJECT_ROOT, get_settings
from sca.qa.answer import QAEngine
from sca.qa.verify import verify, verify_literals

GOLD = PROJECT_ROOT / "eval" / "retrieval_gold.jsonl"       # same set as eval_retrieval.py


def is_relevant(uid: str, relevant: list[str]) -> bool:      # "prefix*" matches a family
    return any(uid.startswith(r[:-1]) if r.endswith("*") else uid == r for r in relevant)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--no-nli", action="store_true")
    args = ap.parse_args()

    gold = [json.loads(x) for x in GOLD.read_text(encoding="utf-8").splitlines() if x.strip()]
    gold = gold[: args.limit or None]
    engine = QAEngine()
    rows, answers = [], []
    t0 = time.time()
    for g in gold:
        t = time.time()
        ans = engine.ask(g["q"])
        lits = verify_literals(ans)
        rows.append({
            "q": g["q"], "type": g.get("type", ""), "seconds": round(time.time() - t, 1),
            "retrieved_gold": any(is_relevant(h.chunk.uid, g["relevant"]) for h in ans.hits),
            "answered": not (ans.not_found or ans.blocked), "blocked": ans.blocked,
            "grounded": ans.grounded and bool(ans.citations),
            "cites_gold": any(is_relevant(c.uid, g["relevant"]) for c in ans.citations),
            "invalid_tags": len(ans.invalid_tags),
            "literals": len(lits), "literals_ok": sum(c.found for c in lits),
            "unverified": [c.literal for c in lits if not c.found],
            "text": ans.text,
        })
        answers.append(ans)
    gen_s = time.time() - t0

    verdicts: Counter = Counter()
    if not args.no_nli:
        engine.llm.unload()
        for row, ans in zip(rows, answers, strict=True):
            checks = verify(ans) if row["answered"] and ans.citations else []
            row["claims"] = Counter(c.verdict for c in checks)
            verdicts.update(row["claims"])

    n = len(rows)

    def pct(key: str) -> str:
        k = sum(bool(r[key]) for r in rows)
        return f"{k}/{n} ({k / n:.0%})"

    print(f"\n{n} questions, answers generated in {gen_s:.0f}s "
          f"(median {sorted(r['seconds'] for r in rows)[n // 2]}s per question)\n")
    for label, key in (("relevant control retrieved (top 5)", "retrieved_gold"),
                       ("answered", "answered"), ("grounded (valid citation)", "grounded"),
                       ("cites a relevant control", "cites_gold"),
                       ("wrongly blocked by the guard", "blocked")):
        print(f"  {label:<38}{pct(key)}")
    lit, ok = sum(r["literals"] for r in rows), sum(r["literals_ok"] for r in rows)
    print(f"  {'literals verbatim in sources':<38}{ok}/{lit}")
    print(f"  {'invalid citation tags removed':<38}{sum(r['invalid_tags'] for r in rows)}")
    if verdicts:
        total = sum(verdicts.values())
        print(f"  claims ({total}): " + ", ".join(
            f"{v} {c} ({c / total:.0%})" for v, c in verdicts.most_common()))
    misses = [r for r in rows if r["retrieved_gold"] and not r["cites_gold"]]
    print(f"\nrelevant source retrieved but not cited: {len(misses)}")
    for r in misses:
        print(f"  - {r['q']}")
    for r in rows:
        if r["unverified"]:
            print(f"unverified literal(s) in '{r['q'][:60]}': {r['unverified']}")

    out = get_settings().paths.resolved("data_processed") / "eval_qa.json"
    for r in rows:
        r["claims"] = dict(r.get("claims", {}))
    out.write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"\nper-question results: {out}")


if __name__ == "__main__":
    main()
