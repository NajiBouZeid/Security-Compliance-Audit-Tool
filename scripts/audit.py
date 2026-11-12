"""Audit configuration files against CIS Benchmarks.

Usage:
    uv run python scripts/audit.py data/samples/debian              # folder: one audit per type
    uv run python scripts/audit.py /etc/ssh/sshd_config --benchmark cis-bench-debian-12
    uv run python scripts/audit.py secpol.inf --report out.md        # Markdown report
    uv run python scripts/audit.py daemon.json --json out.json
    uv run python scripts/audit.py data/samples/debian --prioritize --explain 3 --report r.md
        (--explain needs Ollama: verified LLM explanations of the top-priority findings)

Windows account policies: export them first (admin PowerShell):
    secedit /export /cfg secpol.inf /areas SECURITYPOLICY
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sca.audit.engine import audit
from sca.audit.models import Status
from sca.audit.parsers.formats import detect
from sca.audit.report import actual_of, to_markdown

console = Console()
STYLE = {Status.PASS: "green", Status.FAIL: "red", Status.NOT_SET: "yellow",
         Status.ERROR: "magenta"}


def collect(paths: list[str], kind: str | None) -> dict[str, list[Path]]:
    groups: dict[str, list[Path]] = defaultdict(list)
    for p in map(Path, paths):
        files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for f in files:
            k = kind or detect(f)
            if k:
                groups[k].append(f)
            elif not p.is_dir():
                raise SystemExit(f"cannot detect the type of {f}; use --kind")
    return groups


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--benchmark", help="source id, e.g. cis-bench-debian-12")
    ap.add_argument("--kind", help="force config type (sshd, sysctl, postgresql, nginx, ...)")
    ap.add_argument("--report", help="write a Markdown report")
    ap.add_argument("--json", help="write findings as JSON")
    ap.add_argument("--hide-pass", action="store_true")
    ap.add_argument("--prioritize", action="store_true",
                    help="deterministic priority of failing findings (status, profile, ATT&CK)")
    ap.add_argument("--explain", type=int, default=0, metavar="N",
                    help="LLM explanations for the N highest-priority findings per target")
    args = ap.parse_args()

    reports = [audit(files, args.benchmark, kind) for kind, files in
               collect(args.paths, args.kind).items()]
    if not reports:
        raise SystemExit("no supported configuration file found")
    if args.prioritize or args.explain:
        from sca.audit.priority import prioritize_report

        ranked = {id(r): prioritize_report(r) for r in reports}
    if args.explain:
        from sca.audit.explain import Explainer

        todo = [f for rep in reports for f in ranked[id(rep)][: args.explain]]
        for f, e in zip(todo, Explainer().explain_many(todo), strict=True):
            f.explanation = e

    for rep in reports:
        table = Table(title=f"{rep.target}  score {rep.score:.0%}", show_lines=False)
        for col in ("status", "prio", "rec", "title", "actual", "fix"):
            table.add_column(col, overflow="fold")
        for f in rep.findings:
            if args.hide_pass and f.status == Status.PASS:
                continue
            table.add_row(f"[{STYLE[f.status]}]{f.status.value}[/]",
                          f"{f.priority.band} {f.priority.score}" if f.priority else "",
                          f.rule.rec, f.title[:70], actual_of(f),
                          f.rule.fix if f.status != Status.PASS else "")
        console.print(table)
        for f in rep.findings:
            if f.explanation:
                e = f.explanation
                console.rule(f"{f.rule.rec} {f.title}")
                console.print(e.text, markup=False)
                for issue in e.issues:
                    console.print(f"[yellow]needs review:[/] {issue}", markup=True)
        for w in rep.warnings:
            console.print(f"[yellow]warning:[/] {w}")

    if args.report:
        Path(args.report).write_text("\n\n".join(to_markdown(r) for r in reports),
                                     encoding="utf-8")
        console.print(f"report -> {args.report}")
    if args.json:
        Path(args.json).write_text(
            "[" + ",".join(r.model_dump_json(indent=2) for r in reports) + "]", encoding="utf-8")
        console.print(f"json -> {args.json}")
