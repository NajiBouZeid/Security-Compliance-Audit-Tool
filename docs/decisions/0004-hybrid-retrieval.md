# 0004 - Hybrid retrieval: bge-m3 dense + BM25, RRF fusion, cross-encoder rerank

## Context
Compliance questions come in two shapes:
- **semantic**: "lock accounts after repeated failed logins" -> NIST AC-7, CIS Windows 1.2.2;
- **identifier**: "what does AC-2(1) require?", "T1059.001", "CIS 5.1.20".

Dense embeddings handle the first and are unreliable on the second (identifiers are rare,
short tokens that embed close to each other). Lexical search is the reverse.

## Decision
1. **Chunk per control** (and per field: main / guidance / audit+remediation), each prefixed by
   a header with framework, id and title. Long records are split at paragraph boundaries
   (max ~1,800 chars). A citation therefore always maps to one control.
2. **Dense**: `BAAI/bge-m3` (multilingual, needed for ANSSI / EBIOS FR), fp16 on GPU.
3. **Sparse**: BM25 computed by us with an identifier-aware tokenizer (`ac-2(1)`, `t1059.001`,
   `a.5.15` stay one token; accents folded). The IDF part is computed by Qdrant
   (`Modifier.IDF`), so no corpus statistics have to be maintained.
   bge-m3's own learned sparse head was considered; plain BM25 was preferred because it is exact
   on identifiers, needs no extra library and is a transparent baseline.
4. **Fusion**: Reciprocal Rank Fusion inside Qdrant (one request, prefetch dense + sparse).
   RRF uses ranks only, so cosine and BM25 scores never need to be calibrated.
5. **Exact-id lookup**: identifiers found in the query are fetched by payload filter and added
   to the candidates.
6. **Rerank**: `BAAI/bge-reranker-v2-m3` cross-encoder on the ~30 candidates, keep the best
   chunk per control, top 5 go to the LLM.

## Consequences
- Every stage can be switched off (`mode=dense|sparse|hybrid`, `rerank=False`), and
  `scripts/eval_retrieval.py` measures each configuration on `eval/retrieval_gold.jsonl`.
- Rerank costs ~0.3-0.5 s per query on the RTX 4060: acceptable for interactive use.
- Answers cite `[S#]` tags that are mapped back to control uids; invalid tags are stripped and
  an NLI model (`cross-encoder/nli-deberta-v3-base`) checks each cited sentence against its source.
