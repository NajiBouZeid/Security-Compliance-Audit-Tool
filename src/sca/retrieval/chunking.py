"""Control -> Chunks (the unit that is embedded, indexed and cited).

Why chunk per control instead of fixed-size windows over the PDFs?
  * a citation must point to ONE control ("NIST AC-7"), never to "page 412, lines 3-40";
  * a fixed window would glue the end of AC-6 to the start of AC-7 and mix two requirements.

Each chunk text starts with a short header (framework, id, title, breadcrumb) so the embedding
"knows" which control it is reading even when the body is generic ("The organization shall...").
Long records (EBIOS sections, NIST controls with long discussion) are split on paragraph
boundaries; CIS Benchmark audit/remediation commands get their own chunk so that
"how do I fix X?" questions land directly on the commands.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Iterator

from pydantic import BaseModel, Field

from sca.core.schemas import FRAMEWORK_LABELS, Control, ControlKind

MAX_CHARS = 1800            # ~450 tokens: precise embeddings and still fits the reranker (512)
_GROUP_KINDS = {ControlKind.FAMILY, ControlKind.CATEGORY, ControlKind.TACTIC}
_NAMESPACE = uuid.UUID("5b2f3c1e-9a4d-4e57-8c0b-3d6f1a2b7c90")   # fixed: stable point ids


class Chunk(BaseModel):
    chunk_id: str                   # "<control uid>#<field><n>"
    uid: str                        # control uid -> used for citations and mappings
    framework: str
    version: str
    control_id: str
    kind: str
    title: str
    citation: str
    field: str                      # main | guidance | remediation
    body: str                       # the text shown to the LLM
    embed_text: str                 # header + body: what is embedded / BM25-indexed
    section_path: list[str] = Field(default_factory=list)
    source_file: str
    locator: str | None = None
    language: str = "en"
    trust: str = "official"         # official (hash-locked catalog) | untrusted (uploads)

    @property
    def point_id(self) -> str:
        """Qdrant wants an int or UUID id; uuid5 makes it deterministic (re-index = upsert)."""
        return str(uuid.uuid5(_NAMESPACE, self.chunk_id))


def split_text(text: str, max_chars: int = MAX_CHARS) -> list[str]:
    """Split on paragraph, then line, then sentence boundaries; never mid-word."""
    text = text.strip()
    if len(text) <= max_chars:
        return [text] if text else []
    pieces: list[str] = []
    for sep in ("\n\n", "\n", ". "):
        parts = text.split(sep)
        if len(parts) > 1:
            break
    else:                                   # one giant "word": hard cut
        return [text[i : i + max_chars] for i in range(0, len(text), max_chars)]

    buf = ""
    for part in parts:
        candidate = f"{buf}{sep}{part}" if buf else part
        if len(candidate) <= max_chars:
            buf = candidate
            continue
        if buf:
            pieces.append(buf)
        if len(part) > max_chars:           # a single paragraph is still too long
            pieces.extend(split_text(part, max_chars))
            buf = ""
        else:
            buf = part
    if buf:
        pieces.append(buf)
    return [p.strip() for p in pieces if p.strip()]


def _header(ctl: Control) -> str:
    label = FRAMEWORK_LABELS[ctl.framework]
    head = f"{label} {ctl.version} - {ctl.control_id} {ctl.title}"
    crumbs = [c for c in ctl.section_path[:-1] if c]
    if bench := ctl.extra.get("benchmark"):
        crumbs.insert(0, str(bench))
    return head + (f"\n{' > '.join(crumbs)}" if crumbs else "")


def _fields(ctl: Control) -> list[tuple[str, str]]:
    fields = [("main", ctl.text), ("guidance", ctl.guidance)]
    audit, fix = ctl.extra.get("audit", ""), ctl.extra.get("remediation", "")
    if audit or fix:
        parts = [f"Audit:\n{audit}" if audit else "", f"Remediation:\n{fix}" if fix else ""]
        fields.append(("remediation", "\n\n".join(p for p in parts if p)))
    return fields


def chunk_control(ctl: Control) -> list[Chunk]:
    if ctl.extra.get("withdrawn"):
        return []                                   # withdrawn NIST controls: noise
    fields = [(name, body) for name, body in _fields(ctl) if body.strip()]
    if not fields:
        if ctl.kind in _GROUP_KINDS:
            return []                               # empty grouping record ("AC", "TA0006")
        fields = [("main", "")]                     # title-only control (ISO Annex A)

    header = _header(ctl)
    out: list[Chunk] = []
    for name, body in fields:
        pieces = split_text(body) or [""]
        for n, piece in enumerate(pieces, start=1):
            out.append(
                Chunk(
                    chunk_id=f"{ctl.uid}#{name}{n}",
                    uid=ctl.uid,
                    framework=ctl.framework.value,
                    version=ctl.version,
                    control_id=ctl.control_id,
                    kind=ctl.kind.value,
                    title=ctl.title,
                    citation=ctl.citation(),
                    field=name,
                    body=piece or ctl.title,
                    embed_text=f"{header}\n\n{piece}".strip(),
                    section_path=ctl.section_path,
                    source_file=ctl.source.file,
                    locator=ctl.source.locator,
                    language=str(ctl.extra.get("language", "en")),
                )
            )
    return out


def chunk_catalog(controls: Iterable[Control]) -> Iterator[Chunk]:
    for ctl in controls:
        yield from chunk_control(ctl)


_WS_RE = re.compile(r"\s+")


def preview(text: str, n: int = 160) -> str:
    text = _WS_RE.sub(" ", text).strip()
    return text if len(text) <= n else text[: n - 3] + "..."
