"""Draft audit rules with the local LLM for recommendations that have no rule yet (Phase 4b).

Drafts are written to data/processed/rule_drafts/<benchmark>-<target>.yaml - outside
configs/audit_rules/, so the engine never loads them. To adopt one, review it, copy the entry
into the benchmark's pack and set `origin: llm-reviewed` (the loader refuses `llm-draft`).

    uv run --no-sync python scripts/draft_rules.py --benchmark cis-bench-debian-12 \
        --target sshd --section 5.1.
    uv run --no-sync python scripts/draft_rules.py --benchmark cis-bench-docker \
        --target docker-daemon --recs 2.8 2.9
"""

from __future__ import annotations

import argparse

import yaml

from sca.audit.draft import Drafter, to_yaml_entry
from sca.audit.rules import rules_for
from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog

HEADER = """# LLM-DRAFTED RULES - NOT LOADED BY THE AUDIT ENGINE.
# Review every entry against the benchmark (values, default, scope; 'review' lists what the
# code-side checks flagged), then copy it into configs/audit_rules/{benchmark}.yaml and set
# origin: llm-reviewed. The 'fix' line, when present, was written by code from the values.
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", required=True)
    ap.add_argument("--target", required=True, help="parser kind: sshd, nginx, postgresql ...")
    sel = ap.add_mutually_exclusive_group(required=True)
    sel.add_argument("--recs", nargs="+", help="recommendation ids")
    sel.add_argument("--section", help="all recommendations whose id starts with this, e.g. 5.1.")
    ap.add_argument("--include-covered", action="store_true",
                    help="also draft recommendations that already have a rule")
    args = ap.parse_args()

    controls = load_catalog([args.benchmark])
    if not controls:
        raise SystemExit(f"catalog for {args.benchmark} not built")
    covered = {r.rec for r in rules_for(args.benchmark, args.target, controls)}
    wanted = [c for c in controls
              if (c.control_id in args.recs if args.recs else c.control_id.startswith(args.section))
              and c.kind.value == "recommendation"
              and (args.include_covered or c.control_id not in covered)]
    if not wanted:
        raise SystemExit("nothing to draft (all selected recommendations already have rules)")

    drafter = Drafter()
    entries, skipped = [], []
    for c in wanted:
        d = drafter.draft(c, args.benchmark, args.target)
        if d.rule is None:
            skipped.append(f"{c.control_id}: " + ("not checkable from the file" if not d.checkable
                                                    else "; ".join(d.issues)))
            continue
        entries.append(to_yaml_entry(d))
        flag = f"  REVIEW: {'; '.join(d.issues)}" if d.issues else ""
        print(f"drafted {c.control_id}: {d.rule.checks[0].key} {d.rule.checks[0].op.value} "
              f"{d.rule.checks[0].value}{flag}")

    out_dir = get_settings().paths.resolved("data_processed") / "rule_drafts"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{args.benchmark}-{args.target}.yaml"
    body = yaml.safe_dump({"benchmark": args.benchmark, "target": args.target, "rules": entries},
                          sort_keys=False, allow_unicode=True)
    out.write_text(HEADER.format(benchmark=args.benchmark) + body, encoding="utf-8")
    print(f"\n{len(entries)} drafts -> {out}")
    for s in skipped:
        print(f"skipped {s}")


if __name__ == "__main__":
    main()
