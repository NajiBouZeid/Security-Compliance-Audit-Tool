"""Data model of Capability 2: configuration auditing.

    config file --parser--> Settings --+
                                       +--> engine --> Findings --> report
    benchmark  --rules----> Rules -----+

A `Setting` is one directive read from a file, with its line number (the evidence an auditor
needs). A `Rule` says which benchmark recommendation it implements and how to check it.
The PASS/FAIL decision is always deterministic: an LLM never decides compliance.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Setting(BaseModel):
    key: str                         # normalised (lower-case) directive name
    value: str
    file: str
    line: int
    context: str = ""                # e.g. "Match User bob", "http > server"
    raw: str = ""                    # original line (redacted before reaching an LLM)


class ConfigDoc(BaseModel):
    kind: str                        # parser name: sshd | sysctl | postgresql | nginx ...
    files: list[str]
    settings: list[Setting] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    precedence: str = "last"         # which occurrence wins: "first" (sshd) or "last"

    def lookup(self, key: str, include_conditional: bool = False) -> list[Setting]:
        hits = [s for s in self.settings if s.key == key.lower()]
        if not include_conditional:
            hits = [s for s in hits if not s.context.lower().startswith("match")]
        return hits

    def effective(self, key: str) -> Setting | None:
        """The value the software will actually use (respects first/last-wins)."""
        hits = self.lookup(key)
        if not hits:
            return None
        return hits[0] if self.precedence == "first" else hits[-1]


class Op(StrEnum):
    EQ = "eq"                  # equal (case-insensitive)
    IN = "in"                  # one of
    NOT_IN = "not_in"
    GE = "ge"                  # numeric >=
    LE = "le"                  # numeric <=
    BETWEEN = "between"        # numeric, inclusive [a, b]
    REGEX = "regex"            # full match
    NONE_OF = "none_of"        # comma/space separated list contains none of the values
    ALL_OF = "all_of"          # list contains every value
    COLON_LE = "colon_le"      # "10:30:60": every field <= its limit (sshd MaxStartups)
    PRESENT = "present"        # any value
    ABSENT = "absent"


class Check(BaseModel):
    key: str
    op: Op
    value: Any = None
    default: str | None = None       # software default used when the key is absent
    scope: str = "effective"         # effective (winning value) | every | any occurrence


class Rule(BaseModel):
    id: str                          # e.g. "deb12-ssh-permitrootlogin"
    benchmark: str                   # source id in configs/sources.yaml
    rec: str                         # recommendation id in that benchmark, e.g. "5.1.20"
    target: str                      # parser kind
    checks: list[Check]
    fix: str = ""                    # line(s) to put in the config
    fix_file: str = ""               # where the fix goes
    origin: str = "manual"           # manual | extracted | llm-draft (needs review)
    note: str = ""


class Status(StrEnum):
    PASS = "pass"  # noqa: S105  (audit status, not a password)
    FAIL = "fail"
    NOT_SET = "not_set"              # absent and no known default: CIS requires explicit config
    ERROR = "error"                  # value could not be interpreted


class CheckResult(BaseModel):
    check: Check
    status: Status
    actual: str | None = None
    evidence: Setting | None = None
    used_default: bool = False
    reason: str = ""


class Finding(BaseModel):
    rule: Rule
    status: Status
    results: list[CheckResult]
    uid: str = ""                    # catalog uid of the recommendation
    title: str = ""
    citation: str = ""
    rationale: str = ""
    remediation: str = ""            # official remediation text (local catalog)
    audit: str = ""                  # official audit procedure (local catalog)
    profiles: list[str] = Field(default_factory=list)
    mapped: list[str] = Field(default_factory=list)   # CIS Controls v8 / NIST 800-53 ids
    priority: Any = None             # audit.priority.Priority (deterministic), set on demand
    explanation: Any = None          # audit.explain.Explanation (LLM, verified), on demand


class AuditReport(BaseModel):
    target: str
    files: list[str]
    findings: list[Finding]
    warnings: list[str] = Field(default_factory=list)

    @property
    def score(self) -> float:
        scored = [f for f in self.findings if f.status != Status.ERROR]
        return sum(f.status == Status.PASS for f in scored) / max(len(scored), 1)
