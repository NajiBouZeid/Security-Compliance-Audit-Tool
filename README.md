# Security Compliance Audit Tool

A Generative-AI assistant for security compliance, built on two pillars:
**Retrieval-Augmented Generation (RAG)** over security standards and **transformer models**
(retrieval embeddings, rerankers, NLI verification, fine-tuned classifiers and a local LLM).

Supported frameworks: **CIS** (Controls v8.1 & Benchmarks), **ISO/IEC 27001:2022** (Annex A),
**NIST** (SP 800-53 Rev. 5, CSF 2.0), **OWASP** (ASVS, Top 10) and **MITRE ATT&CK**
(threat context), **ANSSI** (Guide d'hygiène informatique) and **EBIOS Risk Manager**.

> ⚠️ This tool assists auditors and engineers. It does not certify compliance.

## Capabilities

| # | Capability | Description |
|---|---|---|
| 1 | **Compliance Q&A** | Answers questions about the standards, citing the exact control and section. |
| 2 | **Configuration auditing** | Analyses uploaded configuration files against benchmarks, reports non-compliance and suggests fixes. |
| 3 | **Cross-framework mapping** | Given a control in one standard, finds the equivalent controls in the others. |
| 4 | **Manipulation robustness** | Detects poisoned documents and hidden prompt injections in uploaded files. |

## Architecture

```
               ┌──────────── security gateway (every upload) ────────────┐
User / file ─► │ hidden-content scan → injection classifier → redaction  │
               └───────────────────────────┬─────────────────────────────┘
                                           ▼
 Q&A ─────► hybrid retrieval → reranker → LLM → citation verification → answer
 Mapping ─► fine-tuned embeddings → reranker → LLM judge → mappings
 Audit ───► config parsers → rule engine → RAG/LLM enrichment → report
                                           ▲
            Control Catalog + vector index ◄── ingestion (provenance-checked)
```

See [docs/architecture.md](docs/architecture.md) for details.

## Tech stack

| Layer | Choice |
|---|---|
| Generator LLM | Qwen 3.5 9B (local, via Ollama) |
| Embeddings | BAAI/bge-m3, multilingual (fine-tuned for mapping) |
| Reranker | BAAI/bge-reranker-v2-m3 |
| Injection detection | DeBERTa-v3 (fine-tuned classifier) |
| Vector store | Qdrant |
| Backend / UI | FastAPI / Streamlit |

Runs fully locally and free: tested on an RTX 4060 laptop GPU (8 GB VRAM).

## Setup

Requirements: Python 3.11, [uv](https://docs.astral.sh/uv/), Docker, [Ollama](https://ollama.com),
an NVIDIA GPU is recommended.

```bash
uv sync                                  # install dependencies
docker compose up -d qdrant              # start the vector database
ollama pull qwen3.5:9b && ollama pull qwen3.5:4b
uv run python scripts/check_env.py       # verify everything
```

The standards themselves must be downloaded separately: see [data/README.md](data/README.md).

## Project status

- [x] Phase 0: Foundations
- [x] Phase 1: Control Catalog (ingestion): 15 sources, ~5,000 records, ~8,700 official mappings
- [ ] Phase 2: Retrieval + Compliance Q&A (code done, index + evaluation pending model download)
- [ ] Phase 3: Cross-framework mapping (official graph + fine-tuned bge-m3: Hit@5 0.50 -> 0.85 Benchmark->CIS v8, unseen NIST->ISO 0.55 -> 0.67)
- [ ] Phase 4: Configuration auditing (deterministic engine done: sshd, sysctl, PostgreSQL, NGINX, Docker, Windows; LLM explanations pending)
- [ ] Phase 5: Security layer (integrity, rules, domain-adapted DeBERTa classifier: 27% -> 0.1% false positives on standards, guard wired into Q&A)
- [ ] Phase 6: API, UI, packaging
- [ ] Phase 7: Evaluation

## Author

Naji Bou Zeid
