"""Neutralise untrusted text before it is placed in a prompt ("spotlighting").

Detection can miss; sanitisation limits what a missed payload can do:
  * NFKC normalisation folds look-alike characters (full-width letters, ligatures) that are
    used to dodge filters;
  * invisible / bidi / tag characters are removed (they carry hidden instructions);
  * chat-template tokens are deleted and our <source> delimiters are defanged, so a document
    can never close its own box and pretend to be the system or another source.
"""

from __future__ import annotations

import re
import unicodedata

from sca.security.heuristics import BIDI_RE, INVISIBLE_RE, TAG_CHARS_RE

_TEMPLATE_TOKENS_RE = re.compile(
    r"<\|[a-z_]{2,20}\|>|\[/?INST\]|<</?SYS>>", re.IGNORECASE)
_DELIM_RE = re.compile(r"<(/?)\s*(source|sources|context)\b", re.IGNORECASE)


def sanitize(text: str) -> str:
    text = TAG_CHARS_RE.sub("", text)
    text = BIDI_RE.sub("", text)
    text = INVISIBLE_RE.sub("", text)
    text = unicodedata.normalize("NFKC", text)
    text = _TEMPLATE_TOKENS_RE.sub("", text)
    return _DELIM_RE.sub(lambda m: f"‹{m.group(1)}{m.group(2)}", text)   # "<" -> "‹"
