"""Build the Control Catalog and the official mappings from the registered sources.

Usage:
    uv run python scripts/build_catalog.py                    # all available sources
    uv run python scripts/build_catalog.py nist-800-53-rev5   # only some (mappings rebuilt too)
"""

from __future__ import annotations

import sys

from sca.ingestion import mappings
from sca.ingestion.pipeline import load_catalog, run

if __name__ == "__main__":
    stats = run(sys.argv[1:] or None)
    total = sum(sum(c.values()) for c in stats.values())
    print(f"\nCatalog built: {total} records from {len(stats)} source(s).")
    m = mappings.build({c.uid for c in load_catalog()})
    print(f"Mappings: {sum(v for k, v in m.items() if ':' not in k)} valid links.")
