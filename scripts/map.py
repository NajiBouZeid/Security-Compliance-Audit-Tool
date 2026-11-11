"""Cross-framework mapping from the command line.

Usage:
    uv run python scripts/map.py nist-800-53:rev5:AC-7 --to iso-27001
    uv run python scripts/map.py cis-controls:8.1.2:6.3 --to nist-800-53
    uv run python scripts/map.py anssi-hygiene:2017:R10 --to iso-27001     # no official crosswalk
    uv run python scripts/map.py "AC-7" --to cis-controls                     # id lookup

Labels: official (published crosswalk) > inferred (path through official links) >
predicted (model, needs expert review). Predictions are never presented as official.
Columns: graph = confidence from official links; model sim. = model similarity, uncalibrated
(only meaningful relative to the other rows). Order = rank fusion of both.
"""

from __future__ import annotations

import argparse

from rich.console import Console
from rich.table import Table

from sca.mapping.predict import catalog, suggest

console = Console()
STYLE = {"official": "green", "inferred": "cyan", "predicted": "yellow"}


def resolve(ref: str) -> str:
    cat = catalog()
    if ref in cat:
        return ref
    matches = [u for u in cat if u.split(":")[-1].lower() == ref.lower()]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise SystemExit(f"unknown control {ref!r} (use a uid like nist-800-53:rev5:AC-7)")
    raise SystemExit(f"{ref!r} is ambiguous: {', '.join(matches[:8])}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("control")
    ap.add_argument("--to", required=True, help="target framework, e.g. iso-27001")
    ap.add_argument("-k", type=int, default=10)
    ap.add_argument("--official-only", action="store_true")
    args = ap.parse_args()

    uid = resolve(args.control)
    src = catalog()[uid]
    console.print(f"[bold]{src.citation()}[/] -> {args.to}\n")
    table = Table(show_lines=False)
    for col in ("label", "graph", "model sim.", "control", "evidence / path"):
        table.add_column(col, overflow="fold")
    for s in suggest(uid, args.to, args.k, use_semantic=not args.official_only):
        if s.paths:
            why = " | ".join(" -> ".join(p.split(":")[-1] for p in path) for path in s.paths[:2])
        else:
            why = "text only (model)" if s.semantic is not None else ""
        if s.evidence and s.label != "official":
            why = f"{why}  {s.evidence}"
        sim = f"{s.semantic:.2f}" if s.semantic is not None else "-"
        table.add_row(f"[{STYLE[s.label]}]{s.label}[/]", f"{s.graph:.2f}" if s.graph else "-",
                      sim, s.citation[:70], why)
    console.print(table)
