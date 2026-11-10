import pytest

from sca.ingestion.text import clean_markdown, clean_pdf_text, normalize_nist_id


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("AC-02", "AC-2"),
        ("AC-02(01)", "AC-2(1)"),
        ("ac-7.2", "AC-7(2)"),
        ("SI-4", "SI-4"),
        ("PM-30(1)", "PM-30(1)"),
    ],
)
def test_normalize_nist_id(raw, expected):
    assert normalize_nist_id(raw) == expected


def test_clean_markdown_strips_citations_and_links():
    raw = "Use [MFA](https://attack.mitre.org/x) <code>now</code>.(Citation: Foo 2020)"
    assert clean_markdown(raw) == "Use MFA now."


def test_clean_pdf_text_joins_hyphenation_and_soft_wraps():
    raw = "Le guide d'hygiène infor-\nmatique s'adresse aux\nentités publiques.\nNouvelle phrase."
    assert clean_pdf_text(raw) == (
        "Le guide d'hygiène informatique s'adresse aux entités publiques.\nNouvelle phrase."
    )
