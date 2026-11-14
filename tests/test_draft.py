"""LLM-drafted rules: everything around the model is deterministic and tested here."""

import json

import pytest

from sca.audit.draft import Drafter, agreement, normalize_check, parse_draft, to_yaml_entry
from sca.audit.models import Check, Op, Rule
from sca.audit.rules import load_pack
from sca.core.schemas import Control, SourceRef

CTL = Control(
    framework="cis-benchmark", version="x", control_id="5.1.16", kind="recommendation",
    title="Ensure sshd MaxAuthTries is configured", text="t",
    source=SourceRef(file="f", sha256="0"),
    extra={"audit": "Run the following command and verify that MaxAuthTries is 4 or less:\n"
                    "# sshd -T | grep maxauthtries",
           "remediation": "set the MaxAuthTries parameter to 4 or less:\nMaxAuthTries 4",
           "default_value": "MaxAuthTries 6"},
)
GOLD = Rule(id="g", benchmark="b", rec="5.1.16", target="sshd",
            checks=[Check(key="maxauthtries", op=Op.LE, value=4, default="6")])


def raw(**check):
    return json.dumps({"checkable": True, "checks": [check],
                       "evidence": "verify that MaxAuthTries is 4 or less"})


def test_good_draft_is_clean_and_fix_is_written_by_code():
    d = parse_draft(raw(key="MaxAuthTries", op="le", value="4", default=6), CTL, "b", "sshd")
    assert d.issues == []
    assert d.rule.origin == "llm-draft"
    assert d.rule.checks[0] == Check(key="maxauthtries", op=Op.LE, value=4, default="6")
    assert d.rule.fix == "MaxAuthTries 4"                  # benchmark's spelling of the key


def test_ungrounded_values_and_fake_evidence_are_flagged():
    out = json.dumps({"checkable": True, "evidence": "verify it is 3",
                      "checks": [{"key": "maxauthtries", "op": "le", "value": 3, "default": "10"}]})
    issues = parse_draft(out, CTL, "b", "sshd").issues
    assert "value '3' not in the benchmark text" in issues
    assert "default '10' not in the stated default value" in issues
    assert "evidence quote not found verbatim in the audit text" in issues


@pytest.mark.parametrize("check, problem", [
    ({"key": "k", "op": "regex", "value": "(unclosed"}, "regex does not compile"),
    ({"key": "k", "op": "between", "value": [1]}, "between needs 2 number(s)"),
    ({"key": "k", "op": "ge", "value": "four"}, "ge needs numbers"),
    ({"key": "k", "op": "greater"}, "unknown operator"),
])
def test_invalid_checks_are_rejected(check, problem):
    c, issues = normalize_check(check)
    assert c is None and problem in issues[0]


def test_not_json_and_not_checkable():
    assert parse_draft("sure! here is", CTL, "b", "sshd").issues == ["model output is not JSON"]
    d = parse_draft('{"checkable": false, "checks": []}', CTL, "b", "sshd")
    assert d.rule is None and not d.checkable


def test_agreement_is_behavioural():
    same = Rule(id="d", benchmark="b", rec="5.1.16", target="sshd",
                checks=[Check(key="maxauthtries", op=Op.IN, value=["0", "1", "2", "3", "4"],
                              default="6")])
    p, _, diffs = agreement(GOLD, same)
    assert p < 1.0 and diffs and all("'-1'" in d for d in diffs)    # le 4 also lets -1 in
    same = same.model_copy(update={"checks": [Check(key="maxauthtries", op=Op.LE, value=4.0,
                                                    default="6")]})
    assert agreement(GOLD, same)[0] == 1.0
    no_default = same.model_copy(update={"checks": [Check(key="maxauthtries", op=Op.LE, value=4)]})
    p, exact, diffs = agreement(GOLD, no_default)
    assert p == 1.0 and exact < 1.0                       # absent: FAIL vs NOT_SET
    wrong = same.model_copy(update={"checks": [Check(key="maxauthtries", op=Op.LE, value=6,
                                                     default="6")]})
    p, _, diffs = agreement(GOLD, wrong)
    assert p < 1.0 and any("absent" in d for d in diffs)


def test_scope_difference_is_caught():
    gold = Rule(id="g", benchmark="b", rec="2.5.1", target="nginx", checks=[
        Check(key="server_tokens", op=Op.EQ, value="off", default="on", scope="every")])
    draft = gold.model_copy(update={"checks": [gold.checks[0].model_copy(
        update={"scope": "effective"})]})
    assert agreement(gold, draft)[0] < 1.0


def test_yaml_entry_has_no_model_prose_and_loader_refuses_drafts(tmp_path):
    d = parse_draft(raw(key="maxauthtries", op="le", value=4, default="6"), CTL, "b", "sshd")
    entry = to_yaml_entry(d)
    assert set(entry) == {"rec", "origin", "checks", "fix"}
    import yaml
    pack = tmp_path / "p.yaml"
    pack.write_text(yaml.safe_dump({"benchmark": "b", "target": "sshd", "rules": [entry]}))
    with pytest.raises(ValueError, match="unreviewed LLM draft"):
        load_pack(pack)
    entry["origin"] = "llm-reviewed"
    pack.write_text(yaml.safe_dump({"benchmark": "b", "target": "sshd", "rules": [entry]}))
    assert load_pack(pack)[0].checks[0].value == 4


def test_drafter_caches_model_output(tmp_path):
    from sca.llm.cache import JsonCache

    class FakeLLM:
        calls = 0

        class config:
            generator_model = "fake"

        def chat(self, messages, json_mode=False):
            FakeLLM.calls += 1
            return raw(key="maxauthtries", op="le", value=4, default="6")

    drafter = Drafter(llm=FakeLLM(), cache=JsonCache(tmp_path / "c.json"))
    assert drafter.draft(CTL, "b", "sshd").rule is not None
    drafter.draft(CTL, "b", "sshd")
    assert FakeLLM.calls == 1


def test_probe_values_respect_key_boundary():
    from sca.audit.draft import probe_values

    other = Rule(id="d", benchmark="b", rec="2.16", target="docker-daemon",
                 checks=[Check(key="live-restore-enabled", op=Op.EQ, value="true")],
                 fix='"live-restore-enabled": true')
    assert not any("enabled" in v for v in probe_values([other], "live-restore"))
