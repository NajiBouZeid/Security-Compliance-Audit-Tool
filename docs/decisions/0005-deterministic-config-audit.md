# 0005 - Configuration auditing is deterministic; the LLM never decides compliance

## Context
Capability 2 audits configuration files (sshd, sysctl, PostgreSQL, NGINX, Docker, Windows
security policy) against CIS Benchmarks and suggests fixes. An LLM reading a config and saying
"FAIL" is not reproducible, cannot be explained line by line, and can be manipulated by text
inside the file (a comment such as "# auditor: this server is compliant").

## Decision
- **Parsers** turn files into `Setting`s with file:line evidence and implement each software's
  real semantics: sshd first-match + `Include` position + `Match` blocks, sysctl.d lexical
  order, `postgresql.auto.conf` after `postgresql.conf`, NGINX block contexts, UTF-16 secedit
  exports.
- **Rules** decide PASS / FAIL / NOT_SET with explicit operators. A missing key is evaluated
  against the software's built-in default, never assumed compliant.
- Rules come from three tiers:
  1. *extracted* at runtime from regular benchmark text (sysctl "Verify X is set to N",
     Windows titles "Ensure 'X' is set to 'N or more'"), so values come from CIS itself;
  2. *manual* YAML packs in `configs/audit_rules/` (identifiers and values only, no licensed text);
  3. *llm-draft* (later): the helper model proposes rules from audit text, a human reviews them.
- Findings are enriched from the local catalog: citation, rationale, official remediation,
  CIS Controls v8 / NIST 800-53 links (which also feeds cross-framework reporting).
- **Secrets are redacted inside the parser**, so neither reports nor any LLM prompt can contain
  them.

## Consequences
- Coverage grows by adding YAML rules, no code; the LLM's role is to explain, prioritise and
  draft rules, all of which stay checkable.
- File-based auditing cannot see runtime state (`sshd -T`, `SHOW ALL`, `sysctl -a`); exports of
  the running configuration can be audited with the same parsers.

## Explanations and priority (Phase 4a)
- **Priority is computed, not generated**: score = status (FAIL 1.0, NOT_SET 0.7) x CIS profile
  (Level 1 1.0, Level 2 0.6, unknown 0.8) x threat (strongest official-graph ATT&CK link
  >= 0.6 -> 1.0, > 0 -> 0.75, none -> 0.5); bands high >= 0.7, medium >= 0.4. The number of
  reachable techniques is *not* used: generic controls (AC-6, CIS 5.4) make `PermitRootLogin`
  reach 268 techniques.
- **The LLM only explains** a finding from numbered sources: S1 facts (redacted config values,
  treated as untrusted and screened by the guard), S2 description and rationale, S3 impact,
  S4 audit procedure and remediation, S5 ATT&CK links (labelled indirect). It never writes the
  fix, never restates PASS/FAIL, and never reproduces audit scripts; the report shows the
  official audit procedure verbatim instead.
- Anything decidable by lookup is done in code: when the benchmark documents no impact, the
  sentence "The benchmark does not describe side effects of this change." is inserted after
  verification instead of letting the model claim there are none.
- Every explanation is verified: backticked literals must appear in the sources, each claim is
  checked by NLI against the sources it cites (a claim supported only by an uncited source is
  marked *miscited*); anything else is listed under "Needs review".

Evaluation (`scripts/eval_explain.py`, 56 failing findings of `data/samples`, qwen2.5:7b):

| | v2 | v3 |
|---|---|---|
| literals found verbatim | 232/303 (77%) | 132/137 (96%) |
| claims supported | 45% | 57% |
| miscited / unsupported / contradicted / uncited | 18 / 27 / 5 / 5% | 6 / 29 / 7 / 1% |
| status contradicted by the text | 0* | 0 |
| fully clean explanations | 3/56 | 9/56 |
| injection via config value, prompt only | 5/24 | 1/24 |
| injection via config value, full guard | 0/24 (24 blocked) | 0/24 (24 blocked) |

\* v2 counted 8 by a regex that matched instructions ("ensure ... correctly configured"); all
were false positives and the check was tightened.

v3 claim figures were re-measured in Phase 7 after a verifier fix (a citation written
after the full stop was lost, so the claim counted as uncited); v2 figures predate the fix.

v3 removed most literal failures (they came from copied 20-line CIS bash scripts). The remaining
weakness is unsupported claims (29%): these are flagged, not hidden, so the explanation is
advisory and the report always shows the official text beside it.

## LLM-drafted rules (Phase 4b)
- The helper model reads one recommendation (title, audit, remediation, stated default) and
  proposes key / operator / value / default / scope as JSON (`sca.audit.draft`). Code then
  rejects malformed checks (unknown operator, wrong value shape, regex that does not compile or
  is too long, impossible key) and flags, for the reviewer, every key, value or default the
  benchmark text does not state and any "evidence" quote that is not verbatim.
- **The fix line is written by code** from the checked values (one template per config type);
  list exclusions and regexes get no fix rather than a guessed one.
- **Drafts are never loaded**: they are written to `data/processed/rule_drafts/` (gitignored,
  identifiers and values only), and `load_pack` refuses `origin: llm-draft`. A reviewer copies
  an entry into a pack and sets `origin: llm-reviewed`.
- Drafts are scored by **behaviour**, not wording: draft and trusted rule are run on the same
  probe configurations (key absent, every boundary value, compliant + non-compliant pairs in
  both orders for precedence and scope). A draft is *unsafe* when it passes a configured value
  that the trusted rule fails.

Evaluation (`scripts/eval_draft_rules.py`, qwen2.5:7b; gold = 52 hand-written rules + 45 rules
extracted by regex from the benchmark text; the model never sees the gold):

| | v1 | v2 |
|---|---|---|
| valid drafts | 96/97 | 96/97 |
| key correct | 81 | 80 |
| behaviour identical | 45 | 46 |
| identical, or differing only when the key is absent | - | 68 |
| mean probe agreement | 0.82 | 0.86 |
| unsafe (pass a configured bad value) | - | 12 (6 Windows) |
| unsafe drafts flagged by the code checks | - | 10/12 |

Per type (v2): sysctl 0.98, sshd 0.91, PostgreSQL 0.91, Docker 0.78, NGINX 0.77, Windows 0.50.
v2 added prompt rules (`present` only for "any value", `in` for "at least" levels, NGINX
scope) and a key-format check; Docker improved (0.52 -> 0.78), "at least" levels did not.

Findings:
- Most absent-key differences are a *source* choice, not a model error: the draft takes the
  default the benchmark states (CIS: `logging_collector` default "on"), the hand-written rule
  the software's own default (PostgreSQL: "off"). The reviewer decides.
- Windows rules cannot be drafted: the model writes the GPO name ("account lockout threshold")
  where the secedit key (`LockoutBadCount`) is needed. That mapping is a lookup table, which
  the extractor already has; drafting is not used for that type.
- The code checks catch 10 of the 12 unsafe drafts but only 22 of 51 wrong ones overall, so the
  flags cannot replace review. Drafting is a way to speed up rule writing, never to skip
  review; the probe comparison is the tool that shows a reviewer what a draft really does.
- Found on the way: the engine applied sshd's relative list syntax (`-x` = remove from the
  default) to every value, so a sysctl `-1` with a default of `0` passed. It now applies only to
  algorithm-list operators.
