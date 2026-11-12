"""Evaluate LLM-drafted audit rules against the rules we trust (Phase 4b).

Gold = hand-written YAML packs (52 rules) + rules extracted by regex from the benchmark text
(sysctl, Windows account policies). For every gold rule the LLM drafts a rule from the SAME
recommendation text, without seeing the gold, and the two are compared by behaviour on
probe configurations (see sca.audit.draft.agreement).

    SCA_LLM__GENERATOR_MODEL=qwen2.5:7b PYTHONUTF8=1 \
        uv run --no-sync python scripts/eval_draft_rules.py
"""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict

from sca.audit.draft import Drafter, agreement
from sca.audit.rules import load_packs, sysctl_rules, windows_rules
from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog


def gold_rules():
    rules = [(r, "manual") for r in load_packs()]
    deb, win = "cis-bench-debian-12", "cis-bench-windows-11"
    rules += [(r, "extracted") for r in sysctl_rules(deb, load_catalog([deb]))]
    rules += [(r, "extracted") for r in windows_rules(win, load_catalog([win]))]
    return rules


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="only the first N gold rules")
    ap.add_argument("--show", type=int, default=15, help="disagreements to print")
    args = ap.parse_args()

    gold = gold_rules()[: args.limit or None]
    controls = {}
    for bench in sorted({r.benchmark for r, _ in gold}):
        controls[bench] = {c.control_id: c for c in load_catalog([bench])}
    drafter = Drafter()
    t0 = time.time()
    rows = []
    for rule, kind in gold:
        ctl = controls[rule.benchmark].get(rule.rec)
        if ctl is None:
            continue
        d = drafter.draft(ctl, rule.benchmark, rule.target)
        row = {"benchmark": rule.benchmark, "rec": rule.rec, "target": rule.target,
               "gold_kind": kind, "checkable": d.checkable, "valid": d.rule is not None,
               "issues": d.issues, "key_match": False, "pass_agree": 0.0, "exact_agree": 0.0,
               "diffs": [], "fix": bool(d.rule and d.rule.fix)}
        if d.rule is not None:
            row["key_match"] = ({c.key for c in d.rule.checks} == {c.key for c in rule.checks})
            row["pass_agree"], row["exact_agree"], row["diffs"] = agreement(rule, d.rule)
            row["draft"] = [c.model_dump(mode="json") for c in d.rule.checks]
        # direction: a too LENIENT draft hides a real failure (dangerous); a STRICTER one
        # only raises a false alarm. Absent-key diffs come from defaults (text vs software).
        row["lenient"] = any(x.endswith("draft pass") for x in row["diffs"])
        row["unsafe"] = any(x.endswith("draft pass") and "absent" not in x
                            for x in row["diffs"])     # passes a CONFIGURED bad value
        row["absent_only"] = bool(row["diffs"]) and all("absent" in x for x in row["diffs"])
        row["gold"] = [c.model_dump(mode="json") for c in rule.checks]
        rows.append(row)
    secs = time.time() - t0

    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[f"{r['target']} ({r['gold_kind']})"].append(r)
    groups["ALL"] = rows
    print(f"\n{len(rows)} gold rules drafted in {secs:.0f}s\n")
    print(f"{'group':<26}{'n':>4}{'checkable':>11}{'valid':>7}{'key ok':>8}"
          f"{'behaviour=':>11}{'mean agree':>12}{'lenient':>9}{'unsafe':>8}{'absent-only':>12}"
          f"{'clean':>7}{'fix':>5}")
    for name, rs in groups.items():
        n = len(rs)
        same = sum(r["pass_agree"] == 1.0 for r in rs)
        clean = sum(r["valid"] and not r["issues"] for r in rs)
        print(f"{name:<26}{n:>4}{sum(r['checkable'] for r in rs):>11}"
              f"{sum(r['valid'] for r in rs):>7}{sum(r['key_match'] for r in rs):>8}"
              f"{same:>11}{sum(r['pass_agree'] for r in rs) / n:>12.2f}"
              f"{sum(r['lenient'] for r in rs):>9}{sum(r['unsafe'] for r in rs):>8}"
              f"{sum(r['absent_only'] for r in rs):>12}"
              f"{clean:>7}"
              f"{sum(r['fix'] for r in rs):>5}")

    # does the code-side review catch the wrong drafts? (flagged = has issues)
    wrong = [r for r in rows if r["pass_agree"] < 1.0]
    right = [r for r in rows if r["pass_agree"] == 1.0]
    lenient = [r for r in rows if r["unsafe"]]
    print(f"\nreview flags: {sum(bool(r['issues']) for r in wrong)}/{len(wrong)} wrong drafts "
          f"flagged ({sum(bool(r['issues']) for r in lenient)}/{len(lenient)} of the unsafe), "
          f"{sum(bool(r['issues']) for r in right)}/{len(right)} correct drafts flagged")

    print(f"\nfirst {args.show} disagreements:")
    for r in wrong[: args.show]:
        print(f"- {r['target']} {r['rec']}: gold {_short(r['gold'])} | draft "
              f"{_short(r.get('draft', []))} | {r['issues'][:2]}")
        for diff in r["diffs"][:2]:
            print(f"      {diff}")

    out = get_settings().paths.resolved("data_processed") / "eval_draft_rules.json"
    out.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"\nper-rule results: {out}")


def _short(checks: list[dict]) -> str:
    return "; ".join(f"{c['key']} {c['op']} {c.get('value')} (default {c.get('default')}, "
                     f"{c.get('scope')})" for c in checks) or "-"


if __name__ == "__main__":
    main()
