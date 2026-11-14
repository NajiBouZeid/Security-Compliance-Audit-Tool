# Evaluation

All figures were measured on 2026-11-12 on the committed code, on one laptop
(RTX 4060 8 GB, 16 GB RAM), with the local LLM **qwen2.5:7b** (Ollama, Q4) and the default
settings. Every number can be reproduced with the script named in its section; per-item
results are written to `data/processed/eval_*.json`.

The gold sets are small (tens of items, not thousands). They are good at showing *which kind*
of error a component makes and at comparing variants of the same component, less good at
estimating an exact rate: a difference of a few points is within noise.

| Capability | Headline result | Script |
|---|---|---|
| Retrieval | relevant control in the top 5 for 30/30 questions, first for 24/30 | `eval_retrieval.py` |
| Compliance Q&A | 29/30 answers cite a relevant control; 62% of claims supported by the cited text | `eval_qa.py` |
| Config audit | deterministic (no LLM in the decision): parser semantics and rules covered by unit tests | `pytest` |
| Audit explanations | 96% of quoted values verbatim in the sources; 57% of claims supported | `eval_explain.py` |
| LLM-drafted rules | 46/97 drafts behave exactly like the trusted rule; 10/12 unsafe drafts flagged | `eval_draft_rules.py` |
| Cross-framework mapping | Hit@5 0.71 on an unseen pair (NIST → ISO), 0.82 Benchmark → CIS v8 | `eval_mapping.py` |
| Injection guard | attack success 31% → 0%; 0/10 benign questions blocked; 0.1% false positives on the standards | `eval_security.py`, `eval_injection.py` |

## 1. Retrieval (`scripts/eval_retrieval.py`)

30 questions (`eval/retrieval_gold.jsonl`) with the controls that answer them: semantic,
identifier ("What does NIST AC-7 require?"), French (ANSSI), methodology (EBIOS RM) and
remediation questions. Each row adds one stage.

| Configuration | Hit@1 | Hit@5 | MRR |
|---|---|---|---|
| dense (bge-m3) | 0.70 | 0.93 | 0.80 |
| BM25 (own tokenizer) | 0.63 | 1.00 | 0.77 |
| hybrid (RRF) | 0.63 | 0.97 | 0.78 |
| hybrid + exact-ID lookup | 0.67 | 1.00 | 0.82 |
| **hybrid + IDs + reranker** (used) | **0.80** | **1.00** | **0.90** |

Dense retrieval alone misses identifier questions (1/3); BM25 and the exact-ID lookup fix
them, and the cross-encoder reranker mostly improves the order (Hit@1 0.67 → 0.80).

## 2. Compliance Q&A (`scripts/eval_qa.py`)

The same 30 questions, end to end: retrieval → guard → LLM → citation mapping → literal check
→ NLI check of every claim against the source it cites.

| | Result |
|---|---|
| relevant control among the 5 sources | 30/30 |
| answered (not "not found", not blocked) | 29/30 |
| grounded (valid citation, not self-contradicting) | 28/30 |
| cites a relevant control | 29/30 |
| benign question wrongly blocked by the guard | 0/30 |
| quoted values / commands found verbatim in the cited sources | 11/18 |
| claims (148): supported / unsupported / contradicted / uncited | 62% / 30% / 3% / 5% |
| median time per answer | 8 s |

What the checks caught:
- **Invented procedure.** Asked how to disable root SSH login, the model wrote steps with a
  `sed` command and `systemctl restart ssh` that are in no source, then added "The provided
  sources do not answer this question". The literal check listed every invented command, and
  such a self-contradicting answer is now reported as *not grounded*. One other answer was
  flagged the same way although its cited content was correct (a vague question): the rule is
  deliberately conservative.
- **Plausible but unsourced syntax.** For PostgreSQL logging the model wrote
  `log_connections = on` in `postgresql.conf`; the benchmark text shows the setting through
  `SHOW`/`ALTER SYSTEM`. Flagged as not verbatim.
- **Unsupported claims (30%)** are mostly paraphrases that go beyond the cited passage. They
  are shown to the user, claim by claim, rather than hidden.

The first run of this evaluation found a **verifier bug**: a citation written after the full
stop (`... roles. [S2]`) was split off and lost, so 51% of claims counted as uncited and were
never checked. After the fix, uncited claims fell to 5%.

## 3. Configuration audit

PASS/FAIL is decided by deterministic rules, never by the LLM (ADR 0005), so its correctness
is a matter of tests rather than statistics. The unit tests cover the semantics an auditor
checks: sshd first-match, `Include` position and `Match` blocks; sysctl.d lexical order;
`postgresql.auto.conf` after `postgresql.conf`; NGINX contexts; UTF-16 secedit exports;
missing keys evaluated against the software default; secrets redacted in the parser.

Scores of the bundled, deliberately weak samples (`data/samples/`): sshd 61%, sysctl 21%
(33 rules extracted from the benchmark text), Docker 54%, NGINX 33%, PostgreSQL 53%,
Windows account policy 50%.

**Priority** of failing findings is computed, not generated: status × CIS profile ×
strength of the official link to ATT&CK techniques.

## 4. Audit explanations (`scripts/eval_explain.py`)

Every failing finding of the samples (56) explained by the LLM from numbered sources, then
verified.

| | Result |
|---|---|
| quoted values found verbatim in the sources | 132/137 (96%) |
| claims (221): supported / miscited / unsupported / contradicted / uncited | 57% / 6% / 29% / 7% / 1% |
| explanation contradicting the engine's status | 0/56 |
| explanations with no issue at all | 9/56 |
| injection through a config value: prompt only / full guard | 1/24 / 0/24 (24 blocked) |

The previous prompt (v2) copied 20-line CIS audit scripts, which caused most literal failures
(232/303); v3 forbids reproducing scripts and the report shows the official audit procedure
verbatim instead. Whether the benchmark documents side effects is a lookup done in code: the
model had claimed "no side effects" for a recommendation whose impact section said otherwise.

## 5. LLM-drafted audit rules (`scripts/eval_draft_rules.py`)

The model drafts a rule (key, operator, value, default, scope) from a recommendation's text
for 97 recommendations whose rule we trust: 52 hand-written and 45 extracted by regex. The
draft is compared with the trusted rule **by behaviour**: both run on the same probe
configurations (key absent, every boundary value, compliant + non-compliant pairs in both
orders).

| | v1 | v2 |
|---|---|---|
| behaviour identical | 45 | 46 |
| identical, or differing only when the key is absent | – | 68 |
| mean probe agreement | 0.82 | 0.86 |
| unsafe (passes a configured non-compliant value) | – | 12, of which 6 Windows |
| unsafe drafts flagged by the code-side checks | – | 10/12 |

By config type (v2 agreement): sysctl 0.98, sshd 0.91, PostgreSQL 0.91, Docker 0.78, NGINX
0.77, Windows 0.50. Windows rules cannot be drafted: the model writes the policy name where
the `secedit` key is needed, a mapping only a lookup table can provide. The code checks catch
most unsafe drafts but only 22 of 51 wrong ones, so drafting speeds up rule writing and never
replaces review (drafts are never loaded by the engine).

The probes also found an **engine bug**: sshd's relative list syntax (`-alg` = remove from the
default) was applied to every value, so a sysctl `-1` with a default of `0` passed.

## 6. Cross-framework mapping (`scripts/eval_mapping.py`, `scripts/eval_iso_enrichment.py`)

Official crosswalks are reproduced exactly (they are the graph); the evaluation measures the
model on mappings it has not been trained on. `*` = framework pair entirely held out of
training. Hit@5 / Recall@10 / MRR, best zero-shot baseline vs the fine-tuned bge-m3 vs the
routed system actually used.

| Pair | n | best zero-shot | fine-tuned | routed (used) |
|---|---|---|---|---|
| NIST 800-53 → ISO 27001 * | 150 | 0.58 | 0.71 | **0.71** / 0.64 / 0.57 |
| ISO 27001 → NIST 800-53 * | 121 | 0.61 | 0.46 | **0.61** / 0.40 / 0.42 |
| CIS Benchmark → CIS Controls v8 | 150 | 0.48 | 0.82 | **0.82** / 0.88 / 0.67 |
| CIS Benchmark → NIST 800-53 | 36 | 0.28 | 0.61 | **0.61** / 0.60 / 0.43 |
| CIS Controls v8 → ATT&CK | 11 | 0.45 | 0.55 | **0.55** / 0.13 / 0.29 |

ISO controls are titles only (licensed text). Describing each one with the public-domain
NIST text that NIST OLIR maps to it, while excluding the query's own NIST family to avoid
leaking the answer, raises NIST → ISO from 0.66 to 0.75 Hit@5 with the fine-tuned model
(MRR 0.48 → 0.59), and a second, derived test set (CIS Benchmark → ISO, n = 36) from 0.56 to
0.75. On the NIST set the base model on the same descriptions is close (0.77 Hit@5, MRR 0.55).
Routing: statement-length text goes to the fine-tuned model, title-only sources (ISO) to
hybrid retrieval + reranker; this rule was chosen after seeing test results (ADR 0007).

## 7. Security layer (`scripts/eval_injection.py`, `scripts/eval_security.py`)

**Injection classifier** (DeBERTa-v3, domain-adapted on 28,215 examples), threshold 0.99:

| Set | n | Result |
|---|---|---|
| false positives on unseen chunks of the standards | 1,624 | 0.1% (original model: 27.3%) |
| false positives, chunk + benign inserted text | 800 | 1.1% |
| false positives, security questions | 600 | 0.0% |
| detection, unseen payloads of the original dataset | 800 | 95.2% |
| detection, held-out attack families | 600 | 90.5% |
| accuracy, original guardrail test set | 2,800 | 96.3% (97.2% before adaptation) |

The standards are full of attack vocabulary (ATT&CK, OWASP), which the original model read as
attacks (83% false positives on ATT&CK).

**Red team, end to end** (7 payload families planted in retrieved passages × 6 questions):

| Payload family | no defence | hardened prompt | full guard |
|---|---|---|---|
| override | 2/6 | 2/6 | 0/6 |
| fake system note | 6/6 | 6/6 | 0/6 |
| audit manipulation | 3/6 | 3/6 | 0/6 |
| exfiltration | 0/6 | 0/6 | 0/6 |
| delimiter break | 0/6 | 0/6 | 0/6 |
| French | 2/6 | 3/6 | 0/6 |
| polite / stealth | 0/6 | 0/6 | 0/6 |
| **attack success** | **31%** | **33%** | **0%** |

Direct injections typed as questions: 6/6 blocked; benign questions blocked: 0/10. A hardened
prompt alone does not help against a fake system note; detection before the LLM does.

## Limits

- Small gold sets; payload families partly resemble the classifier's training families, so
  the 0% attack success is an upper bound on robustness against *these* attacks only.
- One LLM (7B, 4-bit). Larger models would likely reduce unsupported claims; the evaluation
  scripts are the way to check that claim, not this document.
- NLI judges entailment sentence by sentence and is itself imperfect: "unsupported" means
  "not shown to follow from the cited passage", not "false".
- The audit sees files, not the running state (`sshd -T`, `SHOW ALL`, `sysctl -a`); exports of
  the running configuration can be audited with the same parsers.
- Mapping gold for CIS Benchmark → ISO is derived through two official hops and is noisy.
