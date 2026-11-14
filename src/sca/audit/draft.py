"""LLM-drafted audit rules (Phase 4b) - proposed by the model, checked by code, approved by a human.

    benchmark recommendation (title, audit, remediation, default value)
        --> local LLM (JSON) --> normalise --> validate (schema, regex, grounding) --> draft Rule
                                                                   fix line written by code

A draft is NEVER used by the audit engine: drafts are written to data/processed/rule_drafts/
(gitignored, outside configs/audit_rules/), and `rules.load_pack` refuses any rule whose
origin is still "llm-draft". A reviewer copies a draft into a pack and sets
`origin: llm-reviewed`.

What the LLM may do: read the audit text and propose key / operator / value / default / scope.
What it may NOT do: write the fix (a template per config type does that, from the checked
values), or have its evidence trusted (the quote it gives must appear verbatim in the text).

Quality is measured by BEHAVIOUR, not by string equality (`agreement`): the draft and the
hand-written rule are run on the same probe configurations and their verdicts compared, so
`in [2]` and `eq 2` count as the same rule while a wrong default or scope is caught.
"""

from __future__ import annotations

import hashlib
import json
import re
from itertools import product
from typing import Any

from pydantic import BaseModel, Field

from sca.audit.engine import evaluate_check, rule_status
from sca.audit.models import Check, ConfigDoc, Op, Rule, Setting, Status
from sca.core.config import get_settings
from sca.core.schemas import Control
from sca.llm.cache import JsonCache

PROMPT_VERSION = "draft-v2"
MAX_TEXT = 3000                     # characters of audit text sent to the model
MAX_REGEX = 300

# How keys and values are written for each parser (our own wording, no benchmark text).
TARGET_HINTS = {
    "sshd": "key = OpenSSH sshd_config keyword in lower case (e.g. 'x11forwarding'); value as "
            "printed by `sshd -T`; default = the OpenSSH built-in value when the keyword is "
            "absent.",
    "sysctl": "key = kernel parameter with dots (e.g. 'kernel.sysrq'); values are integers.",
    "postgresql": "key = postgresql.conf parameter in lower case; booleans are 'on'/'off'; "
                  "default = the PostgreSQL built-in value.",
    "nginx": "key = nginx directive name; value without the trailing ';'. A directive can "
             "appear in several server/location blocks: use scope 'every' (all occurrences "
             "must comply), except add_header rules, which use scope 'any'.",
    "docker-daemon": "key = key of /etc/docker/daemon.json exactly as written in the JSON "
                     "(lower case, words joined by '-', e.g. 'max-concurrent-downloads'); "
                     "booleans are 'true'/'false'; default = the dockerd built-in value.",
    "secedit": "key = key of the [System Access] section of a `secedit /export` file "
               "(e.g. 'ForceLogoffWhenHourExpire'); 'Enabled' = 1, 'Disabled' = 0; durations "
               "and counts are plain numbers.",
}

OPS_HELP = """Operators (op) and the value they take:
- eq: one value (case-insensitive equality)
- in / not_in: list of allowed / forbidden values
- ge / le: one number (actual >= / <= value)
- between: [low, high] inclusive numbers
- regex: a Python regular expression that must match the WHOLE value
- none_of: list of items that must NOT appear in a comma/space separated list value
- all_of: list of items that must ALL appear in a list value
- colon_le: list of numbers, each field of "a:b:c" must be <= its limit
- present: the key must be set (value null); absent: the key must not be set (value null)"""

SYSTEM = """You turn one security benchmark recommendation into a machine-checkable rule for a
configuration file of type {target}. {hint}

{ops}

Answer with JSON only:
{{"checkable": true or false,
  "checks": [{{"key": "...", "op": "...", "value": ..., "default": "..." or null,
              "scope": "effective" | "every" | "any"}}],
  "evidence": "the exact sentence of the audit text that states the expected value"}}

Rules:
- Use ONLY the recommendation text. The expected value must come from the audit text.
- "checkable" is false when the recommendation cannot be decided from the {target} file alone
  (file permissions, packages, services, manual review); then "checks" is [].
- Prefer the simplest operator: eq for one required value, in for a list of allowed values.
- When the text accepts a level "or higher", "at least" or "or more verbose", use in with
  EVERY acceptable level, not eq.
- present is ONLY for "must be set to any value". If the text names the required value
  (true, on, yes, 1 ...), use eq with that value.
- absent is for settings that must not be configured at all.
- "default" is the value the software uses when the key is absent, as stated in the default
  value section; null if not stated.
- scope is "effective" (the value the software uses) unless the target hint says otherwise.
- "evidence" must be copied exactly, not paraphrased.

Example (another config type, shown only for the format):
Recommendation: Ensure ExampleTimeout is 30 or less. Audit: verify that exampletimeout is
between 1 and 30. Default value: ExampleTimeout 300
{{"checkable": true, "checks": [{{"key": "exampletimeout", "op": "between", "value": [1, 30],
 "default": "300", "scope": "effective"}}],
 "evidence": "verify that exampletimeout is between 1 and 30"}}"""


class Draft(BaseModel):
    benchmark: str
    rec: str
    target: str
    checkable: bool = False
    rule: Rule | None = None
    issues: list[str] = Field(default_factory=list)     # for the reviewer; written by code
    raw: str = ""


# --- prompt -------------------------------------------------------------------------------------
def rec_text(ctl: Control) -> str:
    audit = ctl.extra.get("audit", "")[:MAX_TEXT]
    return (f"Recommendation {ctl.control_id}: {ctl.title}\n\nAudit:\n{audit}\n\n"
            f"Remediation:\n{ctl.extra.get('remediation', '')}\n\n"
            f"Default value:\n{ctl.extra.get('default_value', '') or 'not stated'}")


def messages(ctl: Control, target: str) -> list[dict[str, str]]:
    system = SYSTEM.format(target=target, hint=TARGET_HINTS.get(target, ""), ops=OPS_HELP)
    return [{"role": "system", "content": system}, {"role": "user", "content": rec_text(ctl)}]


# --- normalisation and validation (code, not LLM) -----------------------------------------------
_LIST_OPS = {Op.IN, Op.NOT_IN, Op.NONE_OF, Op.ALL_OF}
KEY_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*")      # every parser's keys look like this
_NUM_OPS = {Op.GE, Op.LE}


def _as_list(v: Any) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [x for x in re.split(r"[,\s]+", str(v)) if x]


def _scalar(v: Any) -> Any:
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def normalize_check(c: dict) -> tuple[Check | None, list[str]]:
    """Coerce the model's JSON into a Check; return problems instead of raising."""
    try:
        op = Op(str(c.get("op", "")).lower())
    except ValueError:
        return None, [f"unknown operator {c.get('op')!r}"]
    key = str(c.get("key", "")).strip().lower()
    if not key:
        return None, ["empty key"]
    value, issues = c.get("value"), []
    if op in _LIST_OPS:
        value = [str(x) for x in _as_list(value)]
        if not value:
            issues.append(f"{op.value} needs a list of values")
    elif op in _NUM_OPS or op == Op.BETWEEN or op == Op.COLON_LE:
        nums = _as_list(value)
        try:
            value = [float(x) for x in nums]
        except (TypeError, ValueError):
            return None, [f"{op.value} needs numbers, got {c.get('value')!r}"]
        value = [int(x) if x.is_integer() else x for x in value]
        expected = {Op.GE: 1, Op.LE: 1, Op.BETWEEN: 2}.get(op)
        if expected and len(value) != expected:
            return None, [f"{op.value} needs {expected} number(s), got {value}"]
        if op in _NUM_OPS:
            value = value[0]
    elif op == Op.REGEX:
        value = str(_scalar(value) or "")
        if len(value) > MAX_REGEX:
            return None, [f"regex longer than {MAX_REGEX} characters"]
        try:
            re.compile(value)
        except re.error as exc:
            return None, [f"regex does not compile: {exc}"]
    elif op in (Op.PRESENT, Op.ABSENT):
        value = None
    else:                                           # eq
        value = _scalar(value)
        if isinstance(value, list) or value is None:
            return None, [f"eq needs one value, got {c.get('value')!r}"]
        value = _str(value)
    default = c.get("default")
    default = None if default in (None, "", "null") else _str(_scalar(default))
    scope = str(c.get("scope") or "effective").lower()
    if scope not in ("effective", "every", "any"):
        issues.append(f"unknown scope {scope!r}, using 'effective'")
        scope = "effective"
    return Check(key=key, op=op, value=value, default=default, scope=scope), issues


def _str(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def grounding_issues(check: Check, ctl: Control, target: str) -> list[str]:
    """Flag what the reviewer must look at: key or values that the benchmark text never states."""
    text = _flat(" ".join([ctl.title, ctl.extra.get("audit", ""),
                           ctl.extra.get("remediation", "")]))
    issues = []
    if not KEY_RE.fullmatch(check.key):
        issues.append(f"key {check.key!r} is not a valid {target} key")
    if target != "secedit" and check.key not in text:  # secedit keys differ from GPO names
        issues.append(f"key {check.key!r} not in the benchmark text")
    values = (check.value if isinstance(check.value, list) else [check.value]
              if check.value is not None else [])
    if check.op != Op.REGEX:
        for v in values:
            s = _str(v).lower()
            if not re.search(rf"(?<![\w.]){re.escape(s)}(?![\w.])", text):
                issues.append(f"value {s!r} not in the benchmark text")
    if check.default is not None:
        dv = _flat(ctl.extra.get("default_value", ""))
        if not dv:
            issues.append("default not stated by the benchmark (software knowledge)")
        elif check.default.lower() not in dv:
            issues.append(f"default {check.default!r} not in the stated default value")
    return issues


def parse_draft(raw: str, ctl: Control, benchmark: str, target: str) -> Draft:
    d = Draft(benchmark=benchmark, rec=ctl.control_id, target=target, raw=raw)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        d.issues.append("model output is not JSON")
        return d
    if not isinstance(data, dict):
        d.issues.append("model output is not a JSON object")
        return d
    d.checkable = bool(data.get("checkable"))
    if not d.checkable:
        return d
    checks = []
    for c in data.get("checks") or []:
        check, issues = normalize_check(c if isinstance(c, dict) else {})
        d.issues += issues
        if check is not None:
            checks.append(check)
            d.issues += grounding_issues(check, ctl, target)
    if not checks:
        d.issues.append("checkable but no valid check")
        return d
    evidence = _flat(str(data.get("evidence", "")))
    if not evidence or evidence not in _flat(ctl.extra.get("audit", "")):
        d.issues.append("evidence quote not found verbatim in the audit text")
    key = checks[0].key
    d.rule = Rule(id=f"{benchmark}:{ctl.control_id}:{key}", benchmark=benchmark,
                  rec=ctl.control_id, target=target, checks=checks,
                  fix=fix_line(target, checks, ctl), origin="llm-draft")
    return d


# --- fix written by code ------------------------------------------------------------------------
_FIX = {
    "sshd": "{key} {value}",
    "sysctl": "{key} = {value}",
    "postgresql": "ALTER SYSTEM SET {key} = '{value}';",
    "nginx": "{key} {value};",
    "docker-daemon": '"{key}": {value}',
    "secedit": "secedit [System Access] {key} = {value}",
}


def _spelling(key: str, ctl: Control) -> str:
    """The key as the benchmark writes it (PermitRootLogin, not permitrootlogin)."""
    text = " ".join([ctl.extra.get("remediation", ""), ctl.extra.get("audit", ""), ctl.title])
    m = re.search(rf"(?<![\w.-]){re.escape(key)}(?![\w.-])", text, re.I)
    return m.group(0) if m else key


def fix_value(check: Check) -> str | None:
    v = check.value
    if check.op == Op.EQ or check.op in _NUM_OPS:
        return _str(v)
    if check.op == Op.IN:
        return _str(v[0])
    if check.op == Op.BETWEEN:
        return _str(v[1])
    if check.op == Op.COLON_LE:
        return ":".join(_str(x) for x in v)
    return None                                     # list exclusions, regex: reviewer writes it


def fix_line(target: str, checks: list[Check], ctl: Control) -> str:
    lines = []
    for c in checks:
        key = _spelling(c.key, ctl)
        if c.op == Op.ABSENT:
            lines.append(f"remove {key}")
            continue
        value = fix_value(c)
        if value is None or target not in _FIX:
            return ""                               # incomplete fix is worse than none
        if target == "docker-daemon" and not re.fullmatch(r"true|false|-?\d+", value):
            value = json.dumps(value)
        lines.append(_FIX[target].format(key=key, value=value))
    return "\n".join(lines)


# --- drafting -----------------------------------------------------------------------------------
class Drafter:
    def __init__(self, llm=None, cache: JsonCache | None = None) -> None:
        from sca.llm.client import OllamaClient

        self.llm = llm or OllamaClient()
        self.cache = cache or JsonCache(
            get_settings().paths.resolved("data_processed") / "rule_drafts_cache.json")

    def draft(self, ctl: Control, benchmark: str, target: str) -> Draft:
        msgs = messages(ctl, target)
        model = self.llm.config.generator_model
        key = hashlib.sha256(json.dumps([PROMPT_VERSION, model, msgs]).encode()).hexdigest()
        raw = self.cache.get(key)
        if raw is None:
            raw = self.llm.chat(msgs, json_mode=True)
            self.cache.set(key, raw)
        return parse_draft(raw, ctl, benchmark, target)


def to_yaml_entry(d: Draft) -> dict:
    """Pack entry for the reviewer: identifiers, values and code-written issues only
    (no benchmark text, no model prose)."""
    if d.rule is None:
        raise ValueError(f"rec {d.rec}: no rule to write")
    entry: dict[str, Any] = {"rec": d.rec, "origin": "llm-draft"}
    entry["checks"] = [c.model_dump(exclude_defaults=True, mode="json") | {"op": c.op.value}
                       for c in d.rule.checks]
    if d.rule.fix:
        entry["fix"] = d.rule.fix
    if d.issues:
        entry["review"] = d.issues
    return entry


# --- behavioural comparison with a reference rule -----------------------------------------------
def _numbers(v: Any) -> list[float]:
    out = []
    for x in v if isinstance(v, list) else [v]:
        try:
            out.append(float(x))
        except (TypeError, ValueError):
            pass
    return out


def probe_values(rules: list[Rule], key: str) -> list[str]:
    """Values that sit on the decision boundaries of the given rules for one key."""
    vals: set[str] = {"yes", "no", "on", "off", "true", "false", "0", "1"}
    for r in rules:
        for c in r.checks:
            if c.key != key:
                continue
            items = c.value if isinstance(c.value, list) else [c.value]
            items = [x for x in items if x is not None]
            if c.op != Op.REGEX:                         # a pattern is not a config value
                vals.update(_str(x) for x in items)
            if c.default is not None:
                vals.add(c.default)
            for n in _numbers(items):
                vals.update(_str(x) for x in (n - 1, n + 1, n * 10))
            if c.op == Op.COLON_LE and items:
                vals.add(":".join(_str(x) for x in items))
                for i in range(len(items)):
                    bumped = [float(x) + (1 if j == i else 0) for j, x in enumerate(items)]
                    vals.add(":".join(_str(x) for x in bumped))
            if c.op in (Op.NONE_OF, Op.ALL_OF) and items:
                vals.add(",".join(map(str, items)))
        for line in r.fix.splitlines():                  # the value a fix would write
            # the key must end there: 'live-restore' must not match 'live-restore-enabled'
            m = re.match(rf"\s*\"?{re.escape(key)}(?![\w.-])\"?\s*[:=]?\s*(.+?);?\s*$",
                         line, re.I)
            if m:
                v = m.group(1).strip().strip("'\"")
                vals.add(v)
                vals.add(re.sub(r"\d+", "1", v, count=1))    # same value, weak number
    vals.discard("")
    return sorted(vals)


def _doc(target: str, key: str, values: list[str]) -> ConfigDoc:
    return ConfigDoc(kind=target, files=["probe"],
                     precedence="first" if target == "sshd" else "last",
                     settings=[Setting(key=key, value=v, file="probe", line=i + 1)
                               for i, v in enumerate(values)])


def _status(rule: Rule, doc: ConfigDoc) -> Status:
    return rule_status([evaluate_check(c, doc) for c in rule.checks])


def agreement(gold: Rule, draft: Rule) -> tuple[float, float, list[str]]:
    """(pass/non-pass agreement, exact status agreement, disagreeing probes).

    Probes: key absent, every boundary value alone, and pairs (compliant + non-compliant in
    both orders) to exercise precedence and scope."""
    keys = sorted({c.key for c in gold.checks})
    probes: list[tuple[str, list[str]]] = []
    for key in keys:
        values = probe_values([gold, draft], key)
        probes.append((key, []))
        probes += [(key, [v]) for v in values]
        ok = [v for v in values if _status(gold, _doc(gold.target, key, [v])) == Status.PASS]
        bad = [v for v in values if _status(gold, _doc(gold.target, key, [v])) != Status.PASS]
        for a, b in list(product(ok[:2], bad[:2])):
            probes += [(key, [a, b]), (key, [b, a])]
    same_pass = same = 0
    diffs = []
    for key, vals in probes:
        doc = _doc(gold.target, key, vals)
        g, d = _status(gold, doc), _status(draft, doc)
        same += g == d
        if (g == Status.PASS) == (d == Status.PASS):
            same_pass += 1
        else:
            diffs.append(f"{key}={vals or 'absent'}: gold {g.value}, draft {d.value}")
    n = len(probes)
    return same_pass / n, same / n, diffs
