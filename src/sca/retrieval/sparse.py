"""BM25 sparse vectors (lexical retrieval).

Dense embeddings understand meaning ("lock the account after failed logins" ~ AC-7) but are
weak on exact identifiers: "AC-2(1)", "T1059.001", "5.1.19", "R12" look alike to them.
Auditors type identifiers all the time, so we pair dense search with BM25.

How BM25 is split between us and Qdrant:
    score(q, d) = sum over query terms t of  IDF(t) * TF_part(t, d)
  * TF_part = tf * (k1 + 1) / (tf + k1 * (1 - b + b * len(d) / avg_len))  -> computed here
  * IDF(t)  -> computed by Qdrant over the whole collection (Modifier.IDF), so it stays correct
    when documents are added, with no global statistics for us to maintain.
Query vectors just carry weight 1.0 per term.

Terms are mapped to sparse indices with CRC32 (deterministic across runs and machines;
Python's hash() is randomized per process).
"""

from __future__ import annotations

import re
import unicodedata
import zlib
from collections import Counter

K1, B = 1.2, 0.75

# Identifiers first so they stay one token; then plain words (any language).
TOKEN_RE = re.compile(
    r"[a-z]{1,4}-\d{1,2}(?:\(\d{1,2}\))?(?!\d)"   # NIST ac-2, ac-2(1)  (not "sha-256")
    r"|[a-z]{2}\.[a-z]{2}-\d{2}"            # CSF pr.aa-01
    r"|t\d{4}(?:\.\d{3})?|m\d{4}|ta\d{4}"   # ATT&CK technique / mitigation / tactic
    r"|v\d+(?:\.\d+)+"                      # ASVS v6.2.1
    r"|a\.\d+(?:\.\d+)*"                    # ISO A.5.15
    r"|\d+(?:\.\d+)+"                       # CIS 5.1.19, safeguard 6.3, clause 6.1.2
    r"|[^\W_]+",
)

STOPWORDS = frozenset(
    # English
    "a an and are as at be by can do does for from has have how i if in is it its of on or "
    "should that the their there these this to was what when where which who why will with "
    "you your must shall may not no all any each other such than then them they into "
    # French (ANSSI / EBIOS sources)
    "le la les un une des du de d l et ou en au aux pour par sur dans que qui quoi est sont "
    "ce cette ces se sa son ses leur leurs il elle ils elles on ne pas plus doit doivent".split()
)


def fold(text: str) -> str:
    """Lowercase + strip accents so 'sécurité' matches 'securite'."""
    text = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in text if not unicodedata.combining(c))


def tokenize(text: str) -> list[str]:
    toks = TOKEN_RE.findall(fold(text))
    return [t for t in toks if t not in STOPWORDS and (len(t) > 1 or t.isdigit())]


def term_index(term: str) -> int:
    return zlib.crc32(term.encode("utf-8")) & 0x7FFFFFFF


def _merge(weights: dict[int, float]) -> tuple[list[int], list[float]]:
    idx = sorted(weights)
    return idx, [weights[i] for i in idx]


def doc_vector(text: str, avg_len: float) -> tuple[list[int], list[float]]:
    toks = tokenize(text)
    if not toks:
        return [], []
    norm = K1 * (1 - B + B * len(toks) / max(avg_len, 1.0))
    weights: dict[int, float] = {}
    for term, tf in Counter(toks).items():
        i = term_index(term)
        weights[i] = weights.get(i, 0.0) + tf * (K1 + 1) / (tf + norm)
    return _merge(weights)


def query_vector(text: str) -> tuple[list[int], list[float]]:
    return _merge({term_index(t): 1.0 for t in tokenize(text)})


def average_length(texts: list[str]) -> float:
    return sum(len(tokenize(t)) for t in texts) / max(len(texts), 1)
