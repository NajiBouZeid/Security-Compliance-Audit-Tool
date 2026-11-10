"""Build the Control Catalog from the registered sources.

Usage:
    uv run python scripts/build_catalog.py                    # all available sources
    uv run python scripts/build_catalog.py nist-800-53-rev5   # only some
"""

from __future__ import annotations

import sys

from sca.ingestion.pipeline import run

if __name__ == "__main__":
    stats = run(sys.argv[1:] or None)
    total = sum(sum(c.values()) for c in stats.values())
    print(f"\nCatalog built: {total} records from {len(stats)} source(s).")
