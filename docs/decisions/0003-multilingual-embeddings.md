# 0003 - Multilingual embeddings (bge-m3) instead of bge-base-en

**Status:** accepted (supersedes the embedding choice in the initial plan)

## Context
The knowledge base mixes English (NIST, CIS, OWASP, MITRE, EBIOS RM guide) and French
(ANSSI Guide d'hygiene informatique, EBIOS RM fiches methodes) sources. Users may ask in either
language. An English-only embedding model cannot match a French query to an English control.

## Decision
Use `BAAI/bge-m3` (568M parameters, multilingual, up to 8k tokens, produces dense AND sparse
vectors). It is fine-tuned for cross-framework mapping in Phase 3 (fp16, small batches,
gradient checkpointing to fit 8 GB VRAM).

## Consequences
- Cross-lingual retrieval and mapping (e.g. ANSSI R12 (FR) <-> NIST IA-2 (EN)).
- One model gives both dense and sparse (lexical) vectors for hybrid search.
- Slower than a 110M model; acceptable for a corpus of a few thousand controls.
