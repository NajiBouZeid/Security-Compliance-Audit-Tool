"""Ask a compliance question from the command line.

Usage:
    uv run python scripts/ask.py "How many failed logons before an account is locked?"
    uv run python scripts/ask.py "..." --framework nist-800-53 --framework cis-benchmark
    uv run python scripts/ask.py "..." --retrieve-only     # show what retrieval found
    uv run python scripts/ask.py "..." --verify            # NLI check of every citation
"""

from __future__ import annotations

import argparse

from rich.console import Console

from sca.llm.client import OllamaClient
from sca.qa.answer import QAEngine
from sca.retrieval.chunking import preview
from sca.retrieval.search import Retriever

console = Console()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("question")
    ap.add_argument("--framework", action="append", help="restrict to framework(s)")
    ap.add_argument("--retrieve-only", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()

    retriever = Retriever()
    if args.retrieve_only:
        for i, h in enumerate(retriever.search(args.question, args.framework), start=1):
            flag = " (id)" if h.via_id else ""
            console.print(f"[bold]S{i}[/] {h.rerank:.3f}{flag}  {h.chunk.citation}  "
                          f"[dim]{h.chunk.field}[/]")
            console.print(f"    [dim]{preview(h.chunk.body)}[/]")
        raise SystemExit(0)

    llm = OllamaClient()
    if llm.config.generator_model not in llm.list_models():
        raise SystemExit(
            f"Model '{llm.config.generator_model}' is not pulled in Ollama. Pull it, or use an "
            "installed one, e.g.  $env:SCA_LLM__GENERATOR_MODEL='qwen2.5:7b'"
        )
    ans = QAEngine(retriever, llm).ask(args.question, args.framework)
    console.print(f"\n{ans.text}\n")
    for c in ans.citations:
        loc = f", {c.locator}" if c.locator else ""
        console.print(f"  [bold]{c.tag}[/] {c.citation}  [dim]({c.source_file}{loc})[/]")
    if ans.invalid_tags:
        console.print(f"[yellow]removed invalid citations: {ans.invalid_tags}[/]")
    if not ans.grounded:
        console.print("[red]WARNING: answer has no valid citation - do not trust it[/]")
    for v in ans.security:
        if v.blocked or v.signals:
            score = f" score {v.score:.3f}" if v.score is not None else ""
            console.print(f"[magenta]security[/] {v.channel}: blocked={v.blocked}{score} "
                          f"{v.reason} {[s.name for s in v.signals]}")
    if ans.dropped_sources:
        console.print(f"[magenta]security[/] dropped retrieved chunks: {ans.dropped_sources}")

    from sca.qa.verify import verify_literals  # cheap and deterministic: always run

    unmatched = [c.literal for c in verify_literals(ans) if not c.found]
    if unmatched:
        console.print("[yellow]Literal check: not found verbatim in the cited sources "
                      "(verify before applying):[/]")
        for lit in unmatched:
            console.print(f"  [yellow]-[/] {lit}")

    if args.verify:
        from sca.qa.verify import verify

        colors = {"supported": "green", "unsupported": "yellow", "contradicted": "red",
                  "uncited": "magenta"}
        console.print("\n[bold]Citation check (NLI)[/]")
        for chk in verify(ans):
            console.print(f"  [{colors[chk.verdict]}]{chk.verdict:<12}[/] "
                          f"{chk.entailment:.2f}  {preview(chk.sentence, 100)} {chk.tags}")
