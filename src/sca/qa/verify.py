"""Citation verification with a Natural Language Inference (NLI) cross-encoder.

A valid tag ([S2] exists) does not prove the claim is IN S2: small LLMs sometimes attach a
correct-looking tag to a sentence they made up. NLI answers exactly that question:
    premise = cited source text, hypothesis = the answer sentence
    -> P(entailment), P(neutral), P(contradiction)

Every cited sentence gets a verdict:
    supported     entailment is the most likely label
    unsupported   neutral wins: the source neither confirms nor denies it
    contradicted  the source says the opposite (the most serious case)
NLI is strict with paraphrase and summaries, so "unsupported" means "needs a human look",
not "false". This is a guardrail, not a judge.
"""

from __future__ import annotations

import re
from functools import lru_cache

from pydantic import BaseModel

from sca.core.config import get_settings
from sca.qa.answer import CITE_RE, Answer

# sentence end = . ! ? + space + capital, but never right after a list number ("1. Use ...")
SENT_RE = re.compile(r"(?<=[.!?])(?<!^\d\.)(?<!^\d\d\.)\s+(?=[A-ZÀ-Ý\[(\"'-])")


class SentenceCheck(BaseModel):
    sentence: str
    tags: list[str]
    verdict: str                    # supported | unsupported | contradicted | uncited
    entailment: float
    contradiction: float


class LiteralCheck(BaseModel):
    literal: str                    # a path / command / value the answer presents as exact
    found: bool                     # appears verbatim in the cited sources?


CODE_RE = re.compile(r"```[^\n]*\n(?P<block>[\s\S]*?)```|`(?P<inline>[^`\n]+)`")
_PROMPT_RE = re.compile(r"^\s*(?:#|\$|postgres=#)\s*")


def literals(text: str) -> list[str]:
    """Paths, commands and settings the answer writes as code (inline or block)."""
    out: list[str] = []
    for m in CODE_RE.finditer(text):
        lines = (m.group("block") or "").splitlines() or [m.group("inline") or ""]
        for line in lines:
            line = _PROMPT_RE.sub("", line).strip()
            if len(line) >= 3 and line not in out:
                out.append(line)
    return out


def verify_literals(answer: Answer) -> list[LiteralCheck]:
    """Deterministic check that NLI cannot do well: exact paths / commands / values.

    "/etc/ssh/sshd_config" vs "/etc/ssh/sshd_config.d/" means nearly the same thing to a
    language model but is a different file to sshd. A literal counts as found only if it occurs
    in a cited source with a boundary after it (so it is not merely a prefix of a longer path).
    """
    cited = {c.tag for c in answer.citations}
    corpus = "\n".join(h.chunk.body for i, h in enumerate(answer.hits, start=1)
                       if f"S{i}" in cited or not cited)
    return check_literals(answer.text, corpus)


def check_literals(text: str, corpus: str) -> list[LiteralCheck]:
    """Every code literal of `text` must occur verbatim (with a boundary) in `corpus`."""
    norm = re.sub(r"\s+", " ", corpus)
    squashed = re.sub(r"\s+", "", corpus)
    checks = []
    for lit in literals(text):
        pat = re.escape(re.sub(r"\s+", " ", lit)) + r"(?![\w./-])"
        found = re.search(pat, norm) is not None
        if not found and len(lit) >= LONG_LITERAL:
            # PDFs wrap long commands INSIDE tokens ("aes(128|192|256))-\ncbc"): a correct
            # one-line copy must still match. Only for long literals (a short one without
            # spaces could match by accident); any changed character still fails ("\h"->"\s").
            # the boundary still applies ("/etc/ssh/sshd_config" != "...sshd_config.d/")
            found = re.search(re.escape(re.sub(r"\s+", "", lit)) + r"(?![\w./-])",
                              squashed) is not None
        checks.append(LiteralCheck(literal=lit, found=found))
    return checks


LONG_LITERAL = 20


TAGS_ONLY_RE = re.compile(r"^(?:\[S\d{1,2}\][\s.,;]*)+$")


def split_sentences(text: str) -> list[str]:
    """Line by line (list items are lines), then sentences within each line.

    A citation written AFTER the full stop ("... roles. [S2]") is split off as its own
    "sentence"; it belongs to the sentence before it (measured in Phase 7: without this,
    every claim cited that way was reported as uncited and never NLI-checked)."""
    out: list[str] = []
    for line in text.splitlines():
        for s in (s.strip() for s in SENT_RE.split(line.strip())):
            if not s:
                continue
            if TAGS_ONLY_RE.match(s) and out:
                out[-1] = f"{out[-1]} {s}"
            else:
                out.append(s)
    return out


@lru_cache
def _nli():
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    from sca.retrieval.models import resolve_device

    name = get_settings().verifier.model
    device = resolve_device(get_settings().embeddings.device)
    tok = AutoTokenizer.from_pretrained(name)
    # load straight onto the device: avoids a full temporary fp32 copy in system RAM
    # (MemoryError measured with ~2.5 GB free while Ollama holds the LLM); same weights.
    model = AutoModelForSequenceClassification.from_pretrained(
        name, low_cpu_mem_usage=True, device_map=device).eval()
    labels = {v.lower(): k for k, v in model.config.id2label.items()}
    return tok, model, labels, device, torch


def nli_scores(premise: str, hypothesis: str) -> tuple[float, float, float]:
    """(entailment, neutral, contradiction) probabilities."""
    tok, model, labels, device, torch = _nli()
    enc = tok(premise, hypothesis, truncation="only_first", max_length=512, return_tensors="pt")
    with torch.no_grad():
        probs = model(**enc.to(device)).logits.softmax(-1)[0].tolist()
    return probs[labels["entailment"]], probs[labels["neutral"]], probs[labels["contradiction"]]


MIN_CLAIM_CHARS = 25


LIST_ITEM_RE = re.compile(r"^\s*(?:[-*•]|\d{1,2}[.)])\s+")


class Claim(BaseModel):
    text: str                       # what the user sees
    hypothesis: str                 # what NLI checks (list items get their lead-in)
    tags: list[str]


def claims(text: str) -> list[Claim]:
    """Every checkable claim of an answer.

    * LLMs often cite once at the END of a paragraph: tags propagate backwards to the
      untagged sentences of that paragraph.
    * A list item ("- Sensibiliser les utilisateurs ...") is an instruction, not a statement;
      NLI models rate instructions "neutral" (measured: entailment 0.01). Prefixed with its
      lead-in ("L'ANSSI recommande ... : sensibiliser ...") it becomes a checkable claim
      (0.79) - while a false claim built the same way is still a contradiction (0.94).
      Items without their own tag inherit the lead-in's tags.
    * Code blocks are removed: commands and paths belong to the literal check.
    """
    text = re.sub(r"```[\s\S]*?```", "\n\n", text)
    out: list[Claim] = []
    lead, lead_tags = "", []
    for para in re.split(r"\n\s*\n", text):
        pending: list[tuple[str, str]] = []
        for sent in split_sentences(para):
            tags = list(dict.fromkeys(f"S{n}" for n in CITE_RE.findall(sent)))
            is_item = bool(LIST_ITEM_RE.match(sent))
            claim = CITE_RE.sub("", LIST_ITEM_RE.sub("", sent)).strip()
            if claim.endswith(":"):                      # lead-in of a list
                lead, lead_tags = claim, tags
                continue
            if not is_item:
                lead, lead_tags = "", []
            if len(claim) < MIN_CLAIM_CHARS:
                continue
            hyp = f"{lead} {claim[0].lower()}{claim[1:]}" if is_item and lead else claim
            if not tags and is_item and lead_tags:
                tags = lead_tags
            if not tags:
                pending.append((claim, hyp))
                continue
            out += [Claim(text=c, hypothesis=h, tags=tags) for c, h in pending]
            pending = []
            out.append(Claim(text=claim, hypothesis=hyp, tags=tags))
        out += [Claim(text=c, hypothesis=h, tags=[]) for c, h in pending]   # uncited
    return out


def verify(answer: Answer) -> list[SentenceCheck]:
    return verify_claims(answer.text,
                         {f"S{i}": h.chunk.body for i, h in enumerate(answer.hits, start=1)})


def verify_claims(text: str, bodies: dict[str, str]) -> list[SentenceCheck]:
    """NLI-check every claim of `text` against the sources its tags point to.
    Tags are written [S1], [S2] ...; `bodies` maps "S1" -> source text."""
    checks: list[SentenceCheck] = []
    for c in claims(text):
        claim, tags = c.text, [t for t in c.tags if t in bodies]
        if not tags:
            checks.append(SentenceCheck(sentence=claim, tags=[], verdict="uncited",
                                        entailment=0.0, contradiction=0.0))
            continue
        # the claim may combine several sources: keep the best-supporting one
        best = max((nli_scores(bodies[t], c.hypothesis) for t in tags), key=lambda p: p[0])
        ent, neu, con = best
        verdict = (
            "supported" if ent >= max(neu, con)
            else "contradicted" if con > neu
            else "unsupported"
        )
        checks.append(
            SentenceCheck(sentence=claim, tags=tags, verdict=verdict,
                          entailment=round(ent, 3), contradiction=round(con, 3))
        )
    return checks
