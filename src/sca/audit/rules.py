"""Where audit rules come from.

1. Hand-written packs: configs/audit_rules/<benchmark>.yaml (identifiers + expected values).
2. Extracted at runtime from the benchmark text in the local catalog, when the text is regular
   enough to parse without an LLM:
     * Linux sysctl:  "Verify net.ipv4.ip_forward is set to 0" / "set to a value of: 1, 2, or 3"
     * Windows:       "Ensure 'Minimum password length' is set to '14 or more character(s)'"
   Expected values then come from the benchmark itself, not from anyone's memory.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from sca.audit.models import Check, Op, Rule
from sca.core.config import PROJECT_ROOT
from sca.core.schemas import Control

RULES_DIR = PROJECT_ROOT / "configs" / "audit_rules"


# --- 1. YAML packs ------------------------------------------------------------------------------
def load_pack(path: Path) -> list[Rule]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    bench, target = data["benchmark"], data["target"]
    rules = []
    for r in data["rules"]:
        if r.get("origin") == "llm-draft":
            raise ValueError(f"{path.name}: rec {r.get('rec')} is an unreviewed LLM draft; "
                             "review it and set origin: llm-reviewed")
        checks = r.get("checks") or [
            {k: r[k] for k in ("key", "op", "value", "default", "scope") if k in r}
        ]
        rules.append(
            Rule(
                id=f"{bench}:{r['rec']}:{checks[0]['key']}",
                benchmark=bench,
                rec=str(r["rec"]),
                target=r.get("target", target),
                checks=[Check(**c) for c in checks],
                fix=r.get("fix", ""),
                fix_file=r.get("fix_file", data.get("fix_file", "")),
                origin=r.get("origin", "manual"),
                note=r.get("note", ""),
            )
        )
    return rules


def load_packs() -> list[Rule]:
    rules: list[Rule] = []
    for path in sorted(RULES_DIR.glob("*.yaml")):
        rules.extend(load_pack(path))
    return rules


# --- 2a. sysctl rules from Linux benchmark audit text ---------------------------------------------
SYSCTL_TITLE_RE = re.compile(r"^Ensure ((?:net|kernel|fs|vm)\.[\w.]+) is configured$")
SYSCTL_VERIFY_RE = re.compile(
    r"[Vv]erify (?P<key>(?:net|kernel|fs|vm)\.[\w.]+) is set to (?:a value of:\s*)?"
    r"(?P<vals>\d+(?:\s*(?:,|or|, or)\s*\d+)*)"
)


def sysctl_rules(benchmark: str, controls: list[Control]) -> list[Rule]:
    rules = []
    for c in controls:
        m = SYSCTL_TITLE_RE.match(c.title)
        if not m:
            continue
        v = SYSCTL_VERIFY_RE.search(c.extra.get("audit", ""))
        if not v or v["key"] != m.group(1):
            continue
        values = re.findall(r"\d+", v["vals"])
        key = v["key"]
        rules.append(
            Rule(
                id=f"{benchmark}:{c.control_id}:{key}",
                benchmark=benchmark,
                rec=c.control_id,
                target="sysctl",
                checks=[Check(key=key, op=Op.IN, value=values)],
                fix=f"{key} = {values[0]}",
                fix_file="/etc/sysctl.d/60-cis.conf  (then: sysctl --system)",
                origin="extracted",
            )
        )
    return rules


# --- 2b. Windows account policies from benchmark titles ------------------------------------------
# GPO name -> key in a `secedit /export /cfg` file ([System Access] section)
SECEDIT_KEYS = {
    "Enforce password history": "PasswordHistorySize",
    "Maximum password age": "MaximumPasswordAge",
    "Minimum password age": "MinimumPasswordAge",
    "Minimum password length": "MinimumPasswordLength",
    "Password must meet complexity requirements": "PasswordComplexity",
    "Store passwords using reversible encryption": "ClearTextPassword",
    "Account lockout duration": "LockoutDuration",
    "Account lockout threshold": "LockoutBadCount",
    "Allow Administrator account lockout": "AllowAdministratorLockout",
    "Reset account lockout counter after": "ResetLockoutCount",
    "Accounts: Guest account status": "EnableGuestAccount",
    "Network access: Allow anonymous SID/Name translation": "LSAAnonymousNameLookup",
}
WIN_TITLE_RE = re.compile(r"^Ensure '(?P<name>[^']+)' is set to '(?P<expect>[^']+)'")


def _windows_check(key: str, expect: str) -> Check | None:
    e = expect.lower()
    if e == "enabled":
        return Check(key=key, op=Op.EQ, value="1")
    if e == "disabled":
        return Check(key=key, op=Op.EQ, value="0")
    m = re.match(r"(\d+) or (more|fewer)\b.*?(, but not 0)?$", e)
    if not m:
        return None
    n = int(m.group(1))
    if m.group(2) == "more":
        return Check(key=key, op=Op.GE, value=n)
    if m.group(3):
        return Check(key=key, op=Op.BETWEEN, value=[1, n])
    return Check(key=key, op=Op.LE, value=n)


def windows_rules(benchmark: str, controls: list[Control]) -> list[Rule]:
    rules = []
    for c in controls:
        m = WIN_TITLE_RE.match(c.title)
        if not m or m["name"] not in SECEDIT_KEYS:
            continue
        key = SECEDIT_KEYS[m["name"]]
        check = _windows_check(key.lower(), m["expect"])
        if check is None:
            continue
        rules.append(
            Rule(
                id=f"{benchmark}:{c.control_id}:{key}",
                benchmark=benchmark,
                rec=c.control_id,
                target="secedit",
                checks=[check],
                fix=f"GPO: {m['name']} = {m['expect']}   (secedit [System Access] {key})",
                fix_file="Group Policy / Local Security Policy (secpol.msc)",
                origin="extracted",
            )
        )
    return rules


def rules_for(benchmark: str, target: str, controls: list[Control]) -> list[Rule]:
    """All rules of one benchmark for one config type (packs + extracted)."""
    rules = [r for r in load_packs() if r.benchmark == benchmark and r.target == target]
    if target == "sysctl":
        rules += sysctl_rules(benchmark, controls)
    elif target == "secedit":
        rules += windows_rules(benchmark, controls)
    return rules
