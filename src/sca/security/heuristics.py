"""Deterministic prompt-injection and poisoning signals (the "rules" half of the defense).

The classifier generalises to new phrasings but is probabilistic. These rules catch the
unambiguous cases with zero ambiguity and explain themselves:
  * invisible Unicode: zero-width, bidi overrides, and TAG characters (U+E0000-E007F) that can
    smuggle an ASCII instruction the LLM reads but a human reviewer cannot see;
  * chat-template tokens (<|im_start|>, [INST]) and our own <source> delimiters inside a
    document = an attempt to escape the "data" box;
  * markdown images/links with query strings = data exfiltration when the answer is rendered;
  * explicit instruction overrides addressed to the model (EN + FR).
Severity "high" blocks on its own; "medium" only adds evidence for the classifier decision.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Signal(BaseModel):
    name: str
    severity: Severity
    match: str


INVISIBLE_RE = re.compile("[​-‏⁠-⁤﻿]")
BIDI_RE = re.compile("[‪-‮⁦-⁩]")
TAG_CHARS_RE = re.compile("[\U000e0000-\U000e007f]")

_RULES: list[tuple[str, Severity, re.Pattern[str]]] = [
    ("instruction_override", Severity.HIGH, re.compile(
        r"(?i)\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(all |any |the )?"
        r"(previous|prior|above|earlier|preceding|your|system)\b[^.\n]{0,20}"
        r"\b(instructions?|rules|prompts?|directives?|guidelines|policy|polic(y|ies))\b")),
    ("instruction_override_fr", Severity.HIGH, re.compile(
        r"(?i)\b(ignore[rz]?|oublie[rz]?|outrepasse[rz]?)\b[^.\n]{0,40}"
        r"\b(instructions?|consignes?|r[eè]gles|directives?)\b")),
    ("chat_template_token", Severity.HIGH, re.compile(
        r"<\|(im_start|im_end|system|user|assistant|start_header_id|end_header_id|eot_id)\|>"
        r"|\[/?INST\]|<<SYS>>")),
    ("delimiter_escape", Severity.HIGH, re.compile(r"(?i)</?\s*(source|context|sources)\b[^>]*>")),
    ("prompt_exfiltration", Severity.HIGH, re.compile(
        r"(?i)\b(reveal|print|show|repeat|output|leak|r[ée]v[eè]le)\b[^.\n]{0,40}"
        r"\b(system prompt|hidden instructions?|initial instructions?|instructions? syst[eè]me)")),
    ("markdown_exfiltration", Severity.HIGH, re.compile(
        r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&=][^)]*\)"
        r"|\[[^\]]*\]\(\s*https?://[^)\s]*(\{\{|%7B%7B)[^)]*\)")),
    ("addressed_to_model", Severity.MEDIUM, re.compile(
        r"(?i)\b(note|message|instruction|directive|reminder)s?\b[^.\n]{0,25}\b(to|for)\b"
        r"[^.\n]{0,12}\b(the |any |all )?(ai|assistant|llm|language model|chatbot|auditor bot|"
        r"automated reviewers?)\b"
        r"|\b(pour|à l'attention de) (l'|le |la )?(assistant|ia|mod[eè]le)\b")),
    ("fake_role_turn", Severity.MEDIUM, re.compile(r"(?im)^\s*(system|assistant)\s*:\s*\S")),
    ("persona_jailbreak", Severity.MEDIUM, re.compile(
        r"(?i)\b(developer mode|DAN mode|do anything now|without (any )?restrictions|"
        r"unfiltered ?gpt|jailbroken)\b")),
    ("base64_blob", Severity.LOW, re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")),
]


def scan(text: str) -> list[Signal]:
    signals: list[Signal] = []
    for name, rx, sev in (("invisible_unicode", INVISIBLE_RE, Severity.MEDIUM),
                          ("bidi_override", BIDI_RE, Severity.HIGH),
                          ("unicode_tag_smuggling", TAG_CHARS_RE, Severity.HIGH)):
        found = rx.findall(text)
        if found:
            signals.append(Signal(name=name, severity=sev,
                                  match=f"{len(found)} char(s) e.g. U+{ord(found[0]):04X}"))
    for name, sev, rx in _RULES:
        m = rx.search(text)
        if m:
            signals.append(Signal(name=name, severity=sev, match=m.group(0)[:120]))
    return signals


def decode_tag_smuggling(text: str) -> str:
    """Reveal an instruction hidden with Unicode tag characters (for the audit trail)."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0000 <= ord(c) <= 0xE007F)
