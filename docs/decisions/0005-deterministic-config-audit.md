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
