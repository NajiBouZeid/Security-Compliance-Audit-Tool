# 0007 - Cross-framework mapping: official graph first, fine-tuned model for the gaps

## Context
Capability 3: "what does NIST AC-7 correspond to in ISO 27001 / CIS / ANSSI?". 8,707 official
links exist (CTID NIST/CIS -> ATT&CK, NIST OLIR NIST <-> ISO, CIS Benchmark -> CIS v8 / NIST),
but many pairs have none: CIS v8 <-> NIST, ISO <-> CIS, anything with ANSSI, ASVS, CSF.

## Decision
1. **Official graph** (`mapping/graph.py`). Direct links are answered as published. Two-hop
   paths infer missing pairs, scored by evidence type:
   - via CIS Benchmark recommendations that cite both ends: 0.6 per rec, noisy-OR;
   - via ATT&CK: 0.5 x **Jaccard** of the two controls' technique sets. Counting shared
     techniques rewarded generic controls (CM-6 "Configuration Settings" ranked first for
     "MFA for external apps"); Jaccard removes that "popular item" effect;
   - inferred confidence is capped at 0.9 so it never looks official; NIST enhancements
     without links inherit their base control's links (x 0.8).
2. **Fine-tuned bge-m3 for prediction** (`scripts/train_mapping.py`). Contrastive training
   (in-batch negatives) on 9.8k official pairs with task prefixes ("map A -> B (relation):"),
   top 8 of 24 layers trained (fits 8 GB, limits forgetting), 1 epoch (~6 min).
3. **Routing by input**: controls with statement text use the fine-tuned model; title-only
   controls (ISO, copyright) use hybrid retrieval + cross-encoder reranker.
4. **Labels, never blended into "official"**: official > inferred (path shown) > predicted
   (needs review). Ordering = rank fusion; raw scores are shown separately because a cosine
   and a probability are on different scales.

## Evaluation (held-out sources; NIST <-> ISO excluded from training entirely)
| Pair | zero-shot best | fine-tuned | routed |
|---|---|---|---|
| NIST -> ISO (unseen pair) | 0.55 | 0.67 | 0.67 |
| ISO -> NIST (unseen pair) | 0.60 | 0.45 | 0.60 |
| CIS Benchmark -> CIS v8 | 0.50 | 0.85 | 0.83 |
| CIS Benchmark -> NIST | 0.28 | 0.61 | 0.58 |
| CIS v8 -> ATT&CK (n = 11) | 0.45 | 0.55 | 0.55 |

Hit@5. The fine-tuned model learned categorical crosswalk relations that text similarity
misses ("sshd MaxAuthTries" -> CM-6 Configuration Settings) and transfers to the unseen
NIST -> ISO pair.

## What did not work (kept for the record)
- Equal-weight RRF of fine-tuned + reranker: worse than routing on most pairs (0.85 -> 0.63 on
  Benchmark -> CIS v8). Fusion helps when both inputs are comparably strong, not otherwise.
- Noisy-OR of graph probabilities with model cosines: inflated every score (cosines are
  ~0.5-0.8 for any candidate). Replaced by rank fusion.

## Limits
- The routing rule was chosen after seeing held-out results (structural rule - text vs title
  only - but a fresh evaluation set would give a fully clean number).
- ISO targets are titles only: predictions TO ISO are weak beyond the top hit. A possible
  improvement is to describe ISO controls with the public text of their OLIR-mapped NIST
  controls (legal, NIST is public domain) - evaluation must then exclude the source's own text.
- Evaluation sets are small for some pairs (CIS v8 -> ATT&CK: 11 held-out sources).
