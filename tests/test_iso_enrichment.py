"""ISO descriptions from NIST OLIR proxies: ordering, budget and leakage exclusion."""

import pytest

from sca.core.schemas import (
    Control,
    ControlKind,
    ControlMapping,
    Framework,
    MappingRelation,
    SourceRef,
)
from sca.mapping import enrich

SRC = SourceRef(file="x", sha256="0")


def ctl(fw: Framework, ver: str, cid: str, title: str, text: str = "") -> Control:
    return Control(framework=fw, version=ver, control_id=cid, kind=ControlKind.CONTROL,
                   title=title, text=text, source=SRC)


ISO_A = ctl(Framework.ISO_27001, "2022", "A.5.17", "Authentication information")
ISO_B = ctl(Framework.ISO_27001, "2022", "5.2", "Policy")
IA5 = ctl(Framework.NIST_800_53, "rev5", "IA-5", "Authenticator Management",
          "Manage system authenticators by verifying identity before distribution.")
IA5_1 = ctl(Framework.NIST_800_53, "rev5", "IA-5(1)", "Password-based Authentication",
            "Maintain a list of commonly-used or compromised passwords.")
AC1 = ctl(Framework.NIST_800_53, "rev5", "AC-1", "Policy and Procedures",
          "Develop, document, and disseminate an access control policy.")
CAT = {c.uid: c for c in (ISO_A, ISO_B, IA5, IA5_1, AC1)}


@pytest.fixture(autouse=True)
def olir(monkeypatch):
    links = [(AC1, ISO_A), (IA5, ISO_A), (IA5_1, ISO_A), (AC1, ISO_B)]
    monkeypatch.setattr(enrich, "load_mappings", lambda: [
        ControlMapping(source_uid=n.uid, target_uid=i.uid, relation=MappingRelation.RELATED,
                       origin="nist-olir") for n, i in links])
    enrich.proxies.cache_clear()
    yield
    enrich.proxies.cache_clear()


def test_family_strips_enhancement():
    assert enrich.nist_family(IA5_1.uid) == IA5.uid
    assert enrich.nist_family(IA5.uid) == IA5.uid


def test_specific_proxies_first():
    # AC-1 is linked to two ISO controls -> less specific -> last
    assert enrich.proxies()[ISO_A.uid][-1] == AC1.uid


def test_description_contains_proxy_text_within_budget():
    d = enrich.describe(ISO_A, CAT, budget=400)
    assert d.startswith("ISO/IEC 27001 A.5.17 Authentication information.")
    assert "IA-5 Authenticator Management" in d and len(d) <= 400


def test_exclusion_removes_whole_family_no_leak():
    d = enrich.describe(ISO_A, CAT, exclude=frozenset({IA5.uid}))
    assert "IA-5" not in d and "compromised passwords" not in d
    assert "AC-1" in d                                   # other proxies remain
    assert enrich.affected(frozenset({IA5.uid})) == {ISO_A.uid}


def test_no_proxy_left_falls_back_to_title():
    assert enrich.describe(ISO_B, CAT, exclude=frozenset({AC1.uid})) == \
        "ISO/IEC 27001 5.2 Policy."
