"""Download the freely available standards and register every source's hash.

Usage:
    uv run python scripts/download_sources.py            # download missing 'auto' sources
    uv run python scripts/download_sources.py --force    # re-download everything
    uv run python scripts/download_sources.py --register # also hash manual files you placed
"""

from __future__ import annotations

import argparse
import time

import httpx
from rich.console import Console

from sca.ingestion.provenance import Source, load_sources, read_lock, record

console = Console()


def download(src: Source, retries: int = 4) -> None:
    dest = src.path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, retries + 1):
        try:
            with httpx.stream("GET", src.url, follow_redirects=True, timeout=60) as r:
                r.raise_for_status()
                with tmp.open("wb") as f:
                    for chunk in r.iter_bytes(1 << 16):
                        f.write(chunk)
            tmp.replace(dest)
            return
        except httpx.HTTPError as exc:
            console.print(f"  [yellow]attempt {attempt}/{retries} failed:[/] {exc}")
            time.sleep(3 * attempt)
    raise RuntimeError(f"could not download {src.id}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="re-download auto sources")
    ap.add_argument("--register", action="store_true", help="hash manual files present on disk")
    args = ap.parse_args()

    lock = read_lock()
    failed = 0
    for src in load_sources():
        path = src.path()
        if src.method == "auto":
            if args.force or not path.exists():
                console.print(f"[cyan]>> {src.id}[/]")
                try:
                    download(src)
                except RuntimeError as exc:
                    console.print(f"  [red]{exc}[/]")
                    failed += 1
                    continue
            if args.force or src.id not in lock:
                console.print(f"  [green]OK {src.id}[/] sha256={record(src)[:16]}...")
            else:
                console.print(f"  [dim]= {src.id} already registered[/]")
        else:
            if not path.exists():
                console.print(f"[yellow]! {src.id} (manual):[/] {src.instructions}")
                console.print(f"  place it at: {path}")
            elif args.register or src.id not in lock:
                console.print(f"  [green]OK {src.id}[/] registered sha256={record(src)[:16]}...")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
