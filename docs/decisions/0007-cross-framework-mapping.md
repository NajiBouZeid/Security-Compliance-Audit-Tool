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
5. **ISO targets described by NIST OLIR proxies** (added 2026-11-11, see below).
4. **Labels, never blended into "official"**: official > inferred (path shown) > predicted
   (needs review). Ordering = rank fusion; raw scores are shown separately because a cosine
   and a probability are on different scales.

## Evaluation (held-out sources; NIST <-> ISO excluded from training entirely)
| Pair | zero-shot best | fine-tuned | routed |
|---|---|---|---|
| NIST -> ISO (unseen pair) | 0.59 | 0.66 | 0.66 |
| ISO -> NIST (unseen pair) | 0.61 | 0.46 | 0.61 |
| CIS Benchmark -> CIS v8 | 0.48 | 0.82 | 0.82 |
| CIS Benchmark -> NIST | 0.28 | 0.61 | 0.61 |
| CIS v8 -> ATT&CK (n = 11) | 0.45 | 0.55 | 0.55 |

Re-measured 2026-11-11 on the committed code (be6afaa) before the ISO change below. The first
version of this table (0.67 / 0.85 / 0.83 / 0.58) came from an earlier code/data state and
could not be reproduced; the committed code gives the numbers above.

Hit@5. The fine-tuned model learned categorical crosswalk relations that text similarity
misses ("sshd MaxAuthTries" -> CM-6 Configuration Settings) and transfers to the unseen
NIST -> ISO pair.

## ISO targets described by NIST OLIR proxies (2026-11-11)
Problem: ISO records are titles only (copyright), so mapping INTO ISO was weak beyond the top
hit (ANSSI R10 password rules missed A.5.17 "Authentication information").
Fix (`sca.mapping.enrich`): the index text of each ISO control = its title + the
public-domain text of the NIST 800-53 controls OLIR relates to it, most specific proxy first
(fewest ISO links), within the model's 1000-char budget. 121 of 138 ISO records have proxies.
Cache invalidated by `encoder.TEXT_VERSION`.

Leakage control: a NIST query would find its own text inside its gold ISO targets. Evaluation
removes the query's whole NIST family (IA-5, IA-5(1)...) from every description
(`exclude_families`), so the score reflects matching on the OTHER proxies + title. This is
pessimistic (A.5.17's only proxy is IA-5); real sources (ANSSI, benchmarks) keep everything.

`scripts/eval_iso_enrichment.py`, Hit@5 / R@10 / MRR over all 138 ISO records:

| Config | NIST -> ISO (n = 220, family excluded) | Benchmark -> ISO (n = 36, derived gold) |
|---|---|---|
| title only, fine-tuned (before) | 0.68 / 0.57 / 0.51 | 0.56 / 0.34 / 0.33 |
| title only, reranker | 0.53 / 0.44 / 0.38 | 0.53 / 0.25 / 0.28 |
| **description, fine-tuned (chosen)** | **0.75 / 0.67 / 0.59** | **0.75 / 0.39 / 0.45** |
| description, base bge-m3 | 0.76 / 0.67 / 0.56 | 0.64 / 0.34 / 0.36 |
| description, reranker | 0.67 / 0.60 / 0.49 | 0.39 / 0.16 / 0.18 |
| proxy-max (best NIST proxy sim) | 0.62 / 0.58 / 0.48 | 0.81 / 0.66 / 0.68 |

Benchmark -> ISO gold = official benchmark -> NIST refs composed with OLIR NIST -> ISO (two
hops, noisy), held-out benchmark recs only. Proxy-max wins there BY CONSTRUCTION (that gold is
"ISO controls whose proxies include the benchmark's NIST refs", exactly what proxy-max scores)
and loses on NIST -> ISO, so it was not chosen. The reranker degrades with long descriptions
(query + description exceed its 512 tokens). End to end in `eval_mapping.py` (n = 150, same
sample as the table above): NIST -> ISO routed 0.66 / 0.55 / 0.50 -> 0.71 / 0.64 / 0.57; all
other pairs unchanged. ANSSI R10 -> ISO now ranks A.8.5 and A.5.17 first and second.

Not done: ISO as a SOURCE still uses its title (ISO -> NIST cannot be evaluated with proxy
text - the query would contain the answer - and the official crosswalk already covers it).

## What did not work (kept for the record)
- Equal-weight RRF of fine-tuned + reranker: worse than routing on most pairs (0.85 -> 0.63 on
  Benchmark -> CIS v8). Fusion helps when both inputs are comparably strong, not otherwise.
- Noisy-OR of graph probabilities with model cosines: inflated every score (cosines are
  ~0.5-0.8 for any candidate). Replaced by rank fusion.

## Limits
- The routing rule was chosen after seeing held-out results (structural rule - text vs title
  only - but a fresh evaluation set would give a fully clean number).
- ISO descriptions are proxies: they say what related NIST controls require, not what ISO
  says. 17 ISO records without OLIR proxies remain title only. Benchmark -> ISO n is small.
- Evaluation sets are small for some pairs (CIS v8 -> ATT&CK: 11 held-out sources).
