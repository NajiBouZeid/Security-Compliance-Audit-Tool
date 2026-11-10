# 0002 - Security standards are kept local, not committed

**Status:** accepted

## Context
ISO/IEC 27001 is copyrighted and sold; CIS Benchmarks forbid redistribution. NIST is public
domain, OWASP is CC BY-SA and MITRE ATT&CK is freely licensed, but a single consistent policy is
simpler and safer.

## Decision
All source documents live in git-ignored `data/raw/`. The repository contains only the code that
parses them. `data/README.md` documents exactly what to download and where to place it.

## Consequences
- No licensing issues for a public repository.
- Anyone reproducing the project must download the documents first.
- Source files are hashed at ingestion (provenance), which also supports poisoning detection.
