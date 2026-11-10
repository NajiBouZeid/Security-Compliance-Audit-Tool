# 0001 - Use a local LLM (Ollama, Qwen 3.5 9B)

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
