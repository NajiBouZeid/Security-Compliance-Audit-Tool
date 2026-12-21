# Security Compliance Audit Tool

A Generative-AI assistant for security compliance, built on **Retrieval-Augmented Generation
(RAG)** over security standards and **transformer models**: multilingual embeddings (one of
them fine-tuned), a cross-encoder reranker, an NLI verifier, a fine-tuned injection classifier
and a local LLM. It runs entirely on a laptop, offline and free.

Frameworks: **CIS** (Controls v8.1 and Benchmarks for Debian 12, Windows 11 / Server 2019,
PostgreSQL 16, NGINX, Docker), **ISO/IEC 27001:2022** (Annex A), **NIST** (SP 800-53 Rev. 5,
CSF 2.0), **OWASP ASVS 5.0**, **MITRE ATT&CK**, **ANSSI** (Guide d'hygiène informatique) and
**EBIOS Risk Manager**.

> ⚠️ This tool assists auditors and engineers. It does not certify compliance.

## Capabilities

| # | Capability | What it does | How it stays trustworthy |
|---|---|---|---|
| 1 | **Compliance Q&A** | Answers questions in English or French from the standards, citing the control behind every sentence. | Commands and values not found verbatim in the sources are listed; every claim is NLI-checked against the passage it cites. |
| 2 | **Configuration audit** | Audits sshd, sysctl, PostgreSQL, NGINX, Docker and Windows account-policy files against CIS Benchmarks, ranks the failures and gives the fix. | PASS/FAIL is decided by deterministic rules, never by the LLM. Secrets are redacted in the parser. LLM explanations are verified like Q&A answers. |
| 3 | **Cross-framework mapping** | Maps a control to equivalent controls in another framework (e.g. NIST AC-7 → ISO A.8.5). | Every result is labelled *official* (published crosswalk), *inferred* (path through official links) or *predicted* (model, needs review). |
| 4 | **Manipulation robustness** | Detects prompt injections and poisoned passages in questions, retrieved documents and config values. | Source files are hash-locked; rules + a domain-adapted classifier screen every input before the LLM sees it. |

Measured results are in **[docs/evaluation.md](docs/evaluation.md)**. In short: the relevant
control is retrieved for 30/30 test questions and cited in 29/30 answers; LLM-written audit
explanations quote 96% of their values verbatim from the benchmark; planted injections went
from 31% success to 0% with the guard, with no benign question blocked.

## Architecture

```
                 standards (local, hash-locked) ──► Control Catalog (5,005 records, 8,707 official links)
                                                         │
                         ┌───────────────────────────────┼──────────────────────────────┐
                         ▼                               ▼                              ▼
 question ─► guard ─► hybrid retrieval ─► reranker ─► LLM ─► citations ─► literal + NLI check ─► answer
 config files ─► parsers (real semantics) ─► rule engine ─► priority ─► LLM explanation (verified) ─► report
 control ─► official graph + fine-tuned embeddings ─► official / inferred / predicted mappings
```

Each module and every design decision with its reasons and measurements:
[docs/architecture.md](docs/architecture.md) and the decision records in
[docs/decisions/](docs/decisions/):
local LLM (0001), standards kept local (0002), multilingual embeddings (0003),
hybrid retrieval (0004), deterministic audit with LLM explanations and drafted rules (0005),
security layer (0006), cross-framework mapping (0007).

## Tech stack

| Layer | Choice |
|---|---|
| Generator LLM | Qwen 2.5 7B (Q4) via Ollama; any Ollama model is one setting away |
| Embeddings | BAAI/bge-m3 (multilingual); fine-tuned copy for mapping |
| Reranker | BAAI/bge-reranker-v2-m3 |
| Claim verification | mDeBERTa-v3 multilingual NLI |
| Injection detection | DeBERTa-v3, domain-adapted on 28k examples |
| Vector store | Qdrant (dense + sparse in one collection) |
| Service / UI | FastAPI + a built-in web page |

Tested on an RTX 4060 laptop GPU (8 GB VRAM) with 16 GB RAM.

## Setup

Requirements: Python 3.11, [uv](https://docs.astral.sh/uv/), Docker (for Qdrant only),
[Ollama](https://ollama.com); an NVIDIA GPU is recommended.

```bash
uv sync                                  # dependencies (PyTorch with CUDA)
docker compose up -d qdrant              # vector database
ollama pull qwen2.5:7b
uv run python scripts/check_env.py       # verify everything
```

The standards are **not** in this repository (several are licensed): see
[data/README.md](data/README.md) for how to download them, then build the catalog and index:

```bash
uv run python scripts/build_catalog.py
uv run python scripts/build_index.py
```

## Run

```bash
uv run python scripts/serve.py           # web page + API on http://127.0.0.1:8000 (API docs: /docs)
```

The page shows which services are up. The config audit, official mappings and the injection
guard need nothing external; Q&A needs Qdrant and Ollama; LLM explanations need Ollama. The
service has no authentication and listens on this machine only.

Command line:

```bash
uv run python scripts/ask.py "How many failed logons before an account is locked?" --verify
uv run python scripts/audit.py data/samples/debian --prioritize --explain 3 --report report.md
uv run python scripts/map.py nist-800-53:rev5:AC-7 --to iso-27001
uv run python scripts/draft_rules.py --benchmark cis-bench-docker --target docker-daemon --section 2.
```

Windows account policy: export it first (admin PowerShell),
`secedit /export /cfg secpol.inf /areas SECURITYPOLICY`, then audit `secpol.inf`.

## Evaluation

```bash
uv run python scripts/eval_retrieval.py      # retrieval ablation
uv run python scripts/eval_qa.py             # end-to-end Q&A with literal + NLI checks
uv run python scripts/eval_explain.py        # audit explanations + injection via config values
uv run python scripts/eval_draft_rules.py    # LLM-drafted rules vs trusted rules, by behaviour
uv run python scripts/eval_mapping.py        # mapping on held-out sources and pairs
uv run python scripts/eval_injection.py      # classifier false positives / detection
uv run python scripts/eval_security.py       # end-to-end red team
uv run pytest                                # 103 unit tests
```

## Project status

- [x] Phase 0: Foundations
- [x] Phase 1: Control Catalog: 15 sources, 5,005 records, 8,707 official mappings
- [x] Phase 2: Hybrid retrieval and cited Q&A with literal and NLI verification
- [x] Phase 3: Cross-framework mapping: official graph, fine-tuned bge-m3, ISO controls described with NIST OLIR text
- [x] Phase 4: Configuration audit: deterministic engine, priority, verified LLM explanations, LLM-drafted rules
- [x] Phase 5: Security layer: hash-locked sources, rules, domain-adapted injection classifier, output guard
- [x] Phase 6: FastAPI service and web page
- [x] Phase 7: Evaluation ([docs/evaluation.md](docs/evaluation.md))

## Author

Naji Bou Zeid
