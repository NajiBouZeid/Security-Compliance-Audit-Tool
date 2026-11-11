# 0006 - Security layer: integrity + rules + domain-adapted classifier + trust policy

## Context
Capability 4: robustness against poisoned documents and prompt injection (OWASP LLM01,
MITRE ATLAS / ATT&CK T1699). Threats:
- **direct injection** in the user question;
- **indirect injection**: instructions hidden in a document the RAG retrieves;
- **poisoning**: a source file altered to carry payloads or wrong guidance;
- **exfiltration** through the answer (markdown images/links rendered by a UI).

## Measurement that drove the design
The fine-tuned DeBERTa-v3 guardrail (from the author's guardrail project, F1 0.995 on its own
test set) was scored on our 8,849 catalog chunks, which are benign by construction:
**26% false positives at threshold 0.99, 83% on MITRE ATT&CK**, many at P = 1.0000. The model
learned "attack vocabulary = attack"; security standards are made of attack vocabulary
(domain shift). No threshold fixes that, so it cannot be used as-is on retrieved documents.

## Decision
1. **Integrity** (Phase 1): SHA-256 lock of every source; changed files are refused.
   `scripts/scan_corpus.py` re-verifies and scans content before indexing.
2. **Rules** (`security/heuristics.py`): invisible / bidi / Unicode-tag smuggling, chat-template
   tokens, our `<source>` delimiters, markdown exfiltration, explicit overrides (EN + FR).
   On the full corpus a single high-severity hit: MITRE T1699, which *quotes* an injection.
3. **Domain-adapted classifier**: the guardrail checkpoint is fine-tuned further with our
   chunks as hard negatives, chunks + payloads as positives, chunks + benign inserts as splice
   controls, benign security questions, and a retention sample of the original data.
   Evaluation is disjoint on every axis (unseen chunks, unseen payloads, held-out attack
   families: exfiltration, delimiter break, French).
4. **Trust policy**: untrusted text (questions, uploads) is blocked if *either* detector fires;
   official hash-locked sources only if *both* fire, because they legitimately quote attacks.
5. **Spotlighting**: every source is sanitised (NFKC, invisible chars removed, delimiters
   defanged) and boxed, whatever the verdict, so a missed payload still cannot impersonate the
   system or another source.
6. **Output guard**: external links/images removed (answers only cite `[S#]`), answers
   reproducing the system prompt are blocked; citation checks (Phase 2) catch fabricated support.

## Limits (stated, not hidden)
- Factual poisoning ("AC-7 allows 50 attempts") contains no instruction; detectors cannot see
  it. Defenses: integrity lock, official sources only, citations shown to the auditor, NLI check.
- Trust-on-first-use: a file poisoned *before* its first registration is trusted; the
  publisher's own checksums/signatures should be compared when available.
- Synthetic payloads are not the full attack space; `scripts/eval_security.py` measures the
  end-to-end attack success rate with the real LLM to keep the claim honest.
