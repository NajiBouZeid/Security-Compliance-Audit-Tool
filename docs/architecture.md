# Architecture

## Core idea: the Control Catalog

Every control from every framework is normalized into one record:

```
{ framework, version, control_id, title, text, section, parent, source_file, source_hash }
```

Documents are chunked **per control** (not every N tokens). This gives each retrieved chunk an
exact citation, and lets all four capabilities share one backbone.

## Modules (`src/sca/`)

| Module | Role |
|---|---|
| `core` | settings, logging, shared schemas |
| `ingestion` | framework parsers → Control Catalog; provenance hashes |
| `retrieval` | embeddings, Qdrant index, hybrid (dense + BM25) search, reranking |
| `llm` | single client for the local LLM + versioned prompts |
| `qa` | Capability 1: cited answers + citation verification |
| `mapping` | Capability 3: cross-framework control mapping |
| `audit` | Capability 2: config parsers, deterministic rules, LLM enrichment, secret redaction |
| `security` | Capability 4: hidden-content scan, injection classifier, KB integrity, output guard |
| `reporting` | audit reports |
| `api` / `ui` | FastAPI service / Streamlit app |

Outside the runtime package: `training/` (fine-tuning), `evaluation/` (metrics and datasets),
`scripts/` (CLI helpers), `tests/`.

## Transformer models

| Role | Model | Type |
|---|---|---|
| Generation | Qwen 3.5 9B (Q4, Ollama) | decoder LLM |
| Helper | Qwen 3.5 4B | decoder LLM |
| Retrieval | bge-m3 (multilingual) → fine-tuned | bi-encoder |
| Reranking | bge-reranker-v2-m3 | cross-encoder |
| Citation check | nli-deberta-v3-base | NLI cross-encoder |
| Injection detection | deberta-v3-base → fine-tuned | sequence classifier |
