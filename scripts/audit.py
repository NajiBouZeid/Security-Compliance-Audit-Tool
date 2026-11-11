"""Audit configuration files against CIS Benchmarks.

Usage:
    uv run python scripts/audit.py data/samples/debian              # folder: one audit per type
    uv run python scripts/audit.py /etc/ssh/sshd_config --benchmark cis-bench-debian-12
    uv run python scripts/audit.py secpol.inf --report out.md        # Markdown report
    uv run python scripts/audit.py daemon.json --json out.json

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
    args = ap.parse_args()

    reports = [audit(files, args.benchmark, kind) for kind, files in
               collect(args.paths, args.kind).items()]
    if not reports:
        raise SystemExit("no supported configuration file found")

    for rep in reports:
        table = Table(title=f"{rep.target}  score {rep.score:.0%}", show_lines=False)
        for col in ("status", "rec", "title", "actual", "fix"):
            table.add_column(col, overflow="fold")
        for f in rep.findings:
            if args.hide_pass and f.status == Status.PASS:
                continue
            table.add_row(f"[{STYLE[f.status]}]{f.status.value}[/]", f.rule.rec,
                          f.title[:70], actual_of(f),
                          f.rule.fix if f.status != Status.PASS else "")
        console.print(table)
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
