"""Audit explanations and priority: the deterministic parts around the LLM."""

from sca.audit import priority
from sca.audit.explain import (
    NO_IMPACT,
    build_sources,
    facts,
    insert_no_impact,
    normalize,
    split_guidance,
    system_prompt,
)
from sca.audit.models import Check, CheckResult, Finding, Op, Rule, Setting, Status
from sca.audit.redact import MASK
from sca.qa.verify import check_literals


def finding(status=Status.FAIL, profiles=("Level 1 - Server",), value="yes",
            rationale="Rationale: Root logins are risky.\n\nImpact: Scripts using root break."):
    check = Check(key="permitrootlogin", op=Op.EQ, value="no")
    ev = Setting(key="permitrootlogin", value=value, file="/etc/ssh/sshd_config", line=3)
    return Finding(
        rule=Rule(id="r", benchmark="cis-bench-debian-12", rec="5.1.20", target="sshd",
                  checks=[check], fix="PermitRootLogin no",
                  fix_file="/etc/ssh/sshd_config.d/00-cis.conf"),
        status=status, uid="cis-benchmark:debian-12-v2.0.0:5.1.20",
        title="Ensure sshd PermitRootLogin is disabled", rationale=rationale,
        profiles=list(profiles),
        results=[CheckResult(check=check, status=status, actual=value, evidence=ev)])


def test_normalize_citations_and_headings():
    out = normalize("**Why it matters** - Root is risky [S2, S4]. See [S4, T1011].")
    assert out.startswith("**Why it matters**\nRoot is risky [S2][S4].")
    assert out.endswith("See [S4].")


def test_split_guidance_separates_impact():
    assert split_guidance("Rationale: A.\n\nImpact: B.") == ("A.", "B.")
    assert split_guidance("Rationale: only a rationale.") == ("only a rationale.", "")


def test_impact_source_only_when_documented():
    with_impact = build_sources(finding(), {}, [], {})
    without = build_sources(finding(rationale="Rationale: x."), {}, [], {})
    assert any(lbl.startswith("Benchmark impact") for lbl, _ in with_impact)
    assert not any(lbl.startswith("Benchmark impact") for lbl, _ in without)
    # the model is only asked about impact when the benchmark documents it
    assert "Impact of the change" in system_prompt(True)
    assert "Impact of the change" not in system_prompt(False)


def test_no_impact_inserted_before_verification_section():
    text = insert_no_impact("**Why it matters**\nA [S2].\n\n**How to verify**\nRun x [S3].")
    assert text.index(NO_IMPACT) < text.index("**How to verify**")


def test_facts_are_redacted():
    f = finding(value="secret")
    f.results[0].actual = "db_password=hunter2"
    assert "hunter2" not in facts(f) and MASK in facts(f)
    assert "Audit status: FAIL" in facts(f)


def test_priority_factors(monkeypatch):
    monkeypatch.setattr(priority, "top_techniques", lambda uid, k=3: (0.64, ["T1078 Valid"]))
    p = priority.prioritize(finding())
    assert p.band == "high" and p.score == 1.0 and p.techniques == ["T1078 Valid"]
    p2 = priority.prioritize(finding(status=Status.NOT_SET, profiles=("Level 2 - Server",)))
    assert p2.score == round(0.7 * 0.6 * 1.0, 3) and p2.band == "medium"
    assert priority.prioritize(finding(status=Status.PASS)) is None
    monkeypatch.setattr(priority, "top_techniques", lambda uid, k=3: (0.0, []))
    assert priority.prioritize(finding()).factors["threat"] == 0.5


def test_long_literal_survives_pdf_wrap_but_not_edits():
    corpus = "sshd -T | grep -Pi -- '^ciphers\\h+(aes(128|192|256))-\ncbc|arcfour)\\b'"
    ok = "sshd -T | grep -Pi -- '^ciphers\\h+(aes(128|192|256))-cbc|arcfour)\\b'"
    edited = ok.replace("\\h", "\\s")
    assert check_literals(f"`{ok}`", corpus)[0].found
    assert not check_literals(f"`{edited}`", corpus)[0].found


def test_corrupt_cache_is_treated_as_empty(tmp_path):
    from sca.audit.explain import Explainer

    cache = tmp_path / "explanations.json"
    cache.write_text("", encoding="utf-8")          # truncated by a full disk
    ex = Explainer(llm=object(), guard=object(), cache_path=cache)
    assert ex._cache == {}
    ex._cache["k"] = "v"
    ex._save_cache()
    assert Explainer(llm=object(), guard=object(), cache_path=cache)._cache == {"k": "v"}
    assert not cache.with_suffix(".json.tmp").exists()
