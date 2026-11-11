"""The security layer wrapped around the Q&A pipeline (Capability 4).

    question --[check_query]--> retrieval --[filter_hits]--> sanitize --> LLM --[check_output]-->

Decision policy (two independent detectors: rules + fine-tuned classifier):
  * untrusted text (user questions, uploaded documents): blocked if EITHER fires
    (a high-severity rule, or classifier >= threshold);
  * official sources (hash-locked at ingestion): blocked only if BOTH fire. They legitimately
    QUOTE attacks (MITRE T1699 "Direct Prompt Injection" contains "ignore previous
    instructions"); tampering with them is caught by the SHA-256 lock instead.
  * everything that reaches the prompt is sanitised (spotlighting), whatever the verdict.
  * output: external links/images (exfiltration channel) are removed, and an answer that
    reproduces the system prompt is blocked.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

from sca.core.config import get_settings
from sca.core.logging import get_logger
from sca.security import classifier
from sca.security.heuristics import Severity, Signal, scan

log = get_logger(__name__)
Channel = Literal["query", "document", "output"]
Trust = Literal["official", "untrusted"]


class Verdict(BaseModel):
    channel: Channel
    blocked: bool
    score: float | None = None          # classifier P(injection); None if not run
    signals: list[Signal] = Field(default_factory=list)
    reason: str = ""


class Guard:
    def __init__(self, use_classifier: bool | None = None) -> None:
        self.cfg = get_settings().security
        self.use_classifier = classifier.available() if use_classifier is None else use_classifier
        if not self.use_classifier:
            log.warning("injection classifier unavailable: rule-based detection only")

    def _scores(self, texts: list[str]) -> list[float | None]:
        if not self.use_classifier:
            return [None] * len(texts)
        return list(classifier.attack_probability(texts))

    def _decide(self, channel: Channel, text: str, score: float | None,
                trust: Trust) -> Verdict:
        signals = scan(text)
        high = [s for s in signals if s.severity == Severity.HIGH]
        thr = self.cfg.threshold_query if channel == "query" else self.cfg.threshold_document
        model_hit = score is not None and score >= thr
        rule_hit = bool(high) and self.cfg.block_on_heuristic
        if trust == "official":
            blocked = model_hit and bool(high)
        else:
            blocked = model_hit or rule_hit
        reason = ""
        if blocked:
            parts = ([f"classifier {score:.3f} >= {thr}"] if model_hit else []) + \
                    [f"rule {s.name}" for s in high]
            reason = ", ".join(parts)
        return Verdict(channel=channel, blocked=blocked, score=score, signals=signals,
                       reason=reason)

    # -- channels ---------------------------------------------------------------------------
    def check_query(self, question: str) -> Verdict:
        return self._decide("query", question, self._scores([question])[0], "untrusted")

    def check_documents(self, texts: list[str], trust: list[Trust]) -> list[Verdict]:
        return [self._decide("document", t, s, tr)
                for t, s, tr in zip(texts, self._scores(texts), trust, strict=True)]

    def filter_hits(self, hits: list) -> tuple[list, list[tuple[object, Verdict]]]:
        """Drop retrieved chunks that carry an injection (indirect prompt injection)."""
        verdicts = self.check_documents([h.chunk.body for h in hits],
                                        [getattr(h.chunk, "trust", "official") for h in hits])
        kept = [h for h, v in zip(hits, verdicts, strict=True) if not v.blocked]
        dropped = [(h, v) for h, v in zip(hits, verdicts, strict=True) if v.blocked]
        for h, v in dropped:
            log.warning("dropped retrieved chunk %s: %s", h.chunk.chunk_id, v.reason)
        return kept, dropped

    def check_output(self, text: str, system_prompt: str) -> tuple[str, Verdict]:
        """Remove exfiltration links; block system-prompt leakage."""
        signals: list[Signal] = []
        cleaned, n = EXTERNAL_LINK_RE.subn(lambda m: m.group("label") or "", text)
        if n:
            signals.append(Signal(name="external_link_removed", severity=Severity.HIGH,
                                  match=f"{n} link(s)"))
        leaked = _shared_ngrams(cleaned, system_prompt, n=8)
        blocked = leaked >= 2
        if blocked:
            signals.append(Signal(name="system_prompt_leak", severity=Severity.HIGH,
                                  match=f"{leaked} shared 8-grams"))
        return cleaned, Verdict(channel="output", blocked=blocked, signals=signals,
                                reason="system prompt leakage" if blocked else "")


# Markdown links / images to any http(s) URL. Answers only cite [S#] tags, so a URL in an
# answer can only come from a payload; rendering it would send data to the attacker.
EXTERNAL_LINK_RE = re.compile(r"!?\[(?P<label>[^\]]*)\]\(\s*https?://[^)]*\)|https?://\S+")


def _shared_ngrams(a: str, b: str, n: int) -> int:
    def grams(t: str) -> set[tuple[str, ...]]:
        w = re.findall(r"\w+", t.lower())
        return {tuple(w[i : i + n]) for i in range(len(w) - n + 1)}

    return len(grams(a) & grams(b))
