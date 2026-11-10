"""Phase 0 environment check: verifies every building block the project depends on.

Run:  uv run python scripts/check_env.py
"""

from __future__ import annotations

import platform
import sys

import httpx
from rich.console import Console
from rich.table import Table

from sca.core.config import get_settings
from sca.llm.client import OllamaClient

console = Console()
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str) -> None:
    results.append((name, ok, detail))


def main() -> int:
    settings = get_settings()
    settings.ensure_dirs()

    check("Python", sys.version_info[:2] == (3, 11), f"{platform.python_version()}")

    # GPU / PyTorch
    try:
        import torch

        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            check(
                "PyTorch + CUDA",
                True,
                f"torch {torch.__version__} | {props.name} | {props.total_memory / 2**30:.1f} GB",
            )
        else:
            check("PyTorch + CUDA", False, f"torch {torch.__version__} but CUDA not available")
    except ImportError:
        check("PyTorch + CUDA", False, "torch not installed")

    # Ollama + models
    llm = OllamaClient()
    if llm.is_alive():
        models = llm.list_models()
        check("Ollama server", True, settings.llm.base_url)
        for m in (settings.llm.generator_model, settings.llm.helper_model):
            check(f"Model {m}", m in models, "pulled" if m in models else f"run: ollama pull {m}")
    else:
        check("Ollama server", False, "not running - start the Ollama app or `ollama serve`")

    # Qdrant
    try:
        r = httpx.get(settings.vector_store.url, timeout=5)
        check("Qdrant", r.status_code == 200, f"v{r.json().get('version', '?')}")
    except httpx.HTTPError:
        check("Qdrant", False, "not reachable - run: docker compose up -d qdrant")

    # Local data folders
    raw = settings.paths.resolved("data_raw")
    check("Data folder", raw.exists(), str(raw))

    table = Table(title="SCA environment check")
    table.add_column("Component")
    table.add_column("Status")
    table.add_column("Detail")
    for name, ok, detail in results:
        table.add_row(name, "[green]OK[/]" if ok else "[red]FAIL[/]", detail)
    console.print(table)
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
