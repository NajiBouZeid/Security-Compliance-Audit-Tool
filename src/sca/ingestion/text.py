"""Small text-normalization helpers shared by parsers."""

from __future__ import annotations

import re

_MD_LINK = re.compile(r"\[([^\]]+)\]\((?:https?://|/)[^)]*\)")
_CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
_HTML_TAG = re.compile(r"</?(code|b|i|em|strong)>")
_HYPHEN_BREAK = re.compile(r"(\w)-\n(\w)")
_MULTI_SPACE = re.compile(r"[ \t   ]+")
# a line break inside a sentence: previous line doesn't end a sentence, next starts lowercase
_SOFT_WRAP = re.compile(r"(?<![.:;!?\n])\n(?=[a-zà-ÿ0-9(«\"'’])")


def clean_markdown(text: str | None) -> str:
    """ATT&CK descriptions: drop '(Citation: ...)' markers, unwrap links and inline HTML."""
    if not text:
        return ""
    text = _CITATION.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = _HTML_TAG.sub("", text)
    return text.strip()


def clean_pdf_text(text: str) -> str:
    """Join hyphenated line breaks, collapse spaces and blank lines (PDF extractions)."""
    text = _HYPHEN_BREAK.sub(r"\1\2", text)
    text = _MULTI_SPACE.sub(" ", text)
    lines = [ln.strip() for ln in text.split("\n")]
    out: list[str] = []
    for ln in lines:
        if ln or (out and out[-1]):
            out.append(ln)
    return _SOFT_WRAP.sub(" ", "\n".join(out)).strip()


def normalize_nist_id(raw: str) -> str:
    """'AC-02' -> 'AC-2', 'AC-02(01)' -> 'AC-2(1)', 'ac-2.1' -> 'AC-2(1)'."""
    s = raw.strip().upper()
    m = re.fullmatch(r"([A-Z]{2})-0*(\d+)(?:\s*[(.]\s*0*(\d+)\)?)?", s)
    if not m:
        return s
    fam, num, enh = m.groups()
    return f"{fam}-{num}" + (f"({enh})" if enh else "")
