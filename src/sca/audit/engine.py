"""Deterministic audit engine: ConfigDoc + Rules -> Findings.

Three subtleties an auditor would check us on:
  * ABSENT is not PASS. If a key is missing, the software's built-in default applies
    (OpenSSH: PermitRootLogin defaults to prohibit-password -> FAIL against CIS "no").
    When no default is known the status is NOT_SET: CIS expects an explicit setting.
  * Precedence: sshd keeps the FIRST occurrence, most other software the LAST
    (handled by ConfigDoc.effective).
  * sshd algorithm lists may be relative to the default: "+x" appends, "-x" removes,
    "^x" prepends. We expand them before checking for weak algorithms.
"""

from __future__ import annotations

import re
from pathlib import Path

from sca.audit.models import (
    AuditReport,
    Check,
    CheckResult,
    ConfigDoc,
    Finding,
    Op,
    Rule,
    Setting,
    Status,
)
from sca.audit.parsers.formats import detect, parse
from sca.audit.rules import rules_for
from sca.core.schemas import Control

DEFAULT_BENCHMARK = {
    "sshd": "cis-bench-debian-12",
    "sysctl": "cis-bench-debian-12",
    "postgresql": "cis-bench-postgresql-16",
    "nginx": "cis-bench-nginx",
    "docker-daemon": "cis-bench-docker",
    "secedit": "cis-bench-windows-11",
}
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def to_number(value: str) -> float:
    """'14' -> 14, '1m' -> 60 (sshd time format), '2h' -> 7200."""
    m = re.fullmatch(r"\s*(-?\d+(?:\.\d+)?)\s*([smhdw]?)\s*", value.lower())
    if not m:
        raise ValueError(f"not a number: {value!r}")
    return float(m.group(1)) * _UNITS[m.group(2)]


def split_list(value: str) -> list[str]:
    return [x for x in re.split(r"[,\s]+", value.strip().lower()) if x]


def expand_relative(value: str, default: str | None) -> str:
    """sshd '+alg' / '-alg' / '^alg' syntax relative to the default list."""
    if not value or value[0] not in "+-^" or default is None:
        return value
    base, items = split_list(default), split_list(value[1:])
    if value[0] == "+":
        return ",".join(base + [i for i in items if i not in base])
    if value[0] == "^":
        return ",".join(items + [b for b in base if b not in items])
    return ",".join(b for b in base if b not in items)


def compare(op: Op, actual: str, expected) -> bool:
    a = actual.strip().lower()
    if op == Op.EQ:
        return a == str(expected).lower()
    if op == Op.IN:
        return a in {str(x).lower() for x in expected}
    if op == Op.NOT_IN:
        return a not in {str(x).lower() for x in expected}
    if op == Op.GE:
        return to_number(a) >= float(expected)
    if op == Op.LE:
        return to_number(a) <= float(expected)
    if op == Op.BETWEEN:
        lo, hi = expected
        return float(lo) <= to_number(a) <= float(hi)
    if op == Op.REGEX:
        return re.fullmatch(str(expected), actual.strip()) is not None
    if op == Op.NONE_OF:
        return not set(split_list(a)) & {str(x).lower() for x in expected}
    if op == Op.ALL_OF:
        return {str(x).lower() for x in expected} <= set(split_list(a))
    if op == Op.COLON_LE:
        parts = [to_number(p) for p in a.split(":")]
        return len(parts) == len(expected) and all(
            p <= float(e) for p, e in zip(parts, expected, strict=True)
        )
    if op == Op.PRESENT:
        return bool(a)
    raise ValueError(f"operator {op} cannot compare a value")


def _result(check: Check, actual: str, evidence: Setting | None, used_default=False):
    try:
        # '+x' / '-x' / '^x' only means 'relative to the default' for algorithm lists;
        # elsewhere '-1' is a number (sysctl, PostgreSQL) and must be compared as is
        if check.op in (Op.NONE_OF, Op.ALL_OF):
            actual_cmp = expand_relative(actual, check.default)
        else:
            actual_cmp = actual
        ok = compare(check.op, actual_cmp, check.value)
    except (ValueError, TypeError) as exc:
        return CheckResult(check=check, status=Status.ERROR, actual=actual, evidence=evidence,
                           used_default=used_default, reason=str(exc))
    return CheckResult(
        check=check,
        status=Status.PASS if ok else Status.FAIL,
        actual=actual,
        evidence=evidence,
        used_default=used_default,
        reason=("default value" if used_default else "") if ok else
        f"expected {check.op.value} {check.value}",
    )


def evaluate_check(check: Check, doc: ConfigDoc) -> CheckResult:
    occurrences = doc.lookup(check.key)
    if check.op == Op.ABSENT:
        if occurrences:
            s = occurrences[0]
            return CheckResult(check=check, status=Status.FAIL, actual=s.value, evidence=s,
                               reason="must not be configured")
        return CheckResult(check=check, status=Status.PASS, reason="not configured")

    if check.scope == "effective":
        result = _effective(check, doc, occurrences)
        # CIS: a Match block must not re-enable what the global setting disables
        if result.status == Status.PASS:
            for cond in doc.lookup(check.key, include_conditional=True):
                if cond.context.lower().startswith("match"):
                    r = _result(check, cond.value, cond)
                    if r.status != Status.PASS:
                        r.reason = f"overridden in '{cond.context}'"
                        return r
        return result

    if not occurrences:
        return _absent(check)
    if check.scope == "every":
        results = [_result(check, s.value, s) for s in occurrences]
        bad = [r for r in results if r.status != Status.PASS]
        return bad[0] if bad else results[0]
    if check.scope == "any":
        results = [_result(check, s.value, s) for s in occurrences]
        good = [r for r in results if r.status == Status.PASS]
        if good:
            return good[0]
        return CheckResult(check=check, status=Status.FAIL, actual=None,
                           reason=f"no {check.key} directive matches")
    raise ValueError(f"unknown scope {check.scope!r}")


def _absent(check: Check) -> CheckResult:
    if check.default is not None:
        return _result(check, check.default, None, used_default=True)
    status = Status.FAIL if check.op == Op.PRESENT else Status.NOT_SET
    return CheckResult(check=check, status=status, reason="not configured")


def _effective(check: Check, doc: ConfigDoc, occurrences: list[Setting]) -> CheckResult:
    if not occurrences:
        return _absent(check)
    s = doc.effective(check.key)
    return _result(check, s.value, s)


def rule_status(results: list[CheckResult]) -> Status:
    for status in (Status.ERROR, Status.FAIL, Status.NOT_SET):
        if any(r.status == status for r in results):
            return status
    return Status.PASS


def enrich(finding: Finding, ctl: Control | None) -> Finding:
    """Attach the official text from the local catalog (citation, why, how to fix)."""
    if ctl is None:
        finding.title = f"{finding.rule.benchmark} {finding.rule.rec}"
        return finding
    finding.uid, finding.title, finding.citation = ctl.uid, ctl.title, ctl.citation()
    finding.rationale = ctl.guidance
    finding.remediation = ctl.extra.get("remediation", "")
    finding.audit = ctl.extra.get("audit", "")
    finding.profiles = ctl.extra.get("profiles", [])
    finding.mapped = [f"CIS Controls v8 {x}" for x in ctl.extra.get("cis_controls_v8", [])] + [
        f"NIST SP 800-53 {x}" for x in ctl.extra.get("nist_800_53", [])
    ]
    return finding


def run_rules(doc: ConfigDoc, rules: list[Rule], controls: list[Control]) -> list[Finding]:
    by_id = {c.control_id: c for c in controls}
    findings = []
    for rule in rules:
        results = [evaluate_check(c, doc) for c in rule.checks]
        f = Finding(rule=rule, status=rule_status(results), results=results)
        findings.append(enrich(f, by_id.get(rule.rec)))
    return findings


def audit(
    paths: list[Path], benchmark: str | None = None, kind: str | None = None,
    controls: list[Control] | None = None,
) -> AuditReport:
    from sca.ingestion.pipeline import load_catalog

    doc = parse(paths, kind)
    benchmark = benchmark or DEFAULT_BENCHMARK[doc.kind]
    warnings = list(doc.warnings)
    if controls is None:
        controls = load_catalog([benchmark])
    if not controls:
        warnings.append(f"catalog for {benchmark} not built: no titles/remediation, "
                        "and rules extracted from the benchmark text are unavailable")
    rules = rules_for(benchmark, doc.kind, controls)
    if not rules:
        warnings.append(f"no rules for {doc.kind} in {benchmark}")
    order = {Status.FAIL: 0, Status.NOT_SET: 1, Status.ERROR: 2, Status.PASS: 3}
    findings = sorted(run_rules(doc, rules, controls),
                      key=lambda f: (order[f.status], _rec_key(f.rule.rec)))
    return AuditReport(target=f"{doc.kind} ({benchmark})", files=doc.files,
                       findings=findings, warnings=warnings)


def group_by_kind(paths: list[Path], kind: str | None = None) -> dict[str, list[Path]]:
    """Files (or folders, searched recursively) grouped by config type. In a folder, files of
    unknown type are skipped; a single file of unknown type is an error."""
    groups: dict[str, list[Path]] = {}
    for p in paths:
        files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
        for f in files:
            k = kind or detect(f)
            if k:
                groups.setdefault(k, []).append(f)
            elif not p.is_dir():
                raise ValueError(f"cannot detect the type of {f.name}; choose the config type")
    return groups


def _rec_key(rec: str) -> tuple[int, ...]:
    return tuple(int(x) if x.isdigit() else 0 for x in rec.split("."))
