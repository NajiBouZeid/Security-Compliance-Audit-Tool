# 0001 - Use a local LLM (Ollama; evaluated with Qwen 2.5 7B)

**Status:** accepted

## Context
The project must be free to run, and audited configuration files can contain sensitive data.
Target hardware: RTX 4060 laptop GPU (8 GB VRAM), 16 GB RAM.

## Decision
Run an open-weight ~9B instruct model quantized to 4 bits (Q4_K_M, ~6 GB VRAM) through Ollama.
A 4B model handles cheap auxiliary steps. All LLM access goes through `sca.llm.client`, so the
model is a config value and can be swapped or benchmarked.

## Consequences
- Free, private, offline.
- Answer quality depends on retrieval: the LLM reasons over retrieved controls rather than its
  own memory, which also makes answers citable.
- Context kept at ~8k tokens, so retrieval must be precise (reranking, per-control chunks).
- The GPU cannot run the LLM and a training job at the same time.

## Revision (2026-11-12, Phase 7)
- Every measured result in this project (Q&A, explanations, rule drafts, red team) was obtained
  with **qwen2.5:7b** (Q4, ~4.7 GB), the model available locally; Qwen 3.5 9B was never
  downloaded (slow connection). The default in `configs/settings.yaml` is now qwen2.5:7b so that
  the default configuration is the evaluated one.
- The helper model is not used by any pipeline: the cheap steps it was meant for (query
  rewriting, routing) are done deterministically (exact-ID lookup, rule-based routing).
- Swapping the model is one setting (`SCA_LLM__GENERATOR_MODEL`); the evaluation scripts in
  `scripts/eval_*.py` should be re-run after any change.
