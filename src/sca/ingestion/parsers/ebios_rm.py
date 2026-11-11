"""EBIOS Risk Manager (ANSSI) guide + "fiches methodes" -> methodology sections.

EBIOS RM is a risk-analysis METHOD (5 workshops), not a list of controls, so records are
`ControlKind.SECTION`: one per heading, used for Q&A ("what are the outputs of workshop 3?").

The PDFs have no usable outline, so we segment by typography:
  * the running header at the top of each page ("... / WORKSHOP 1 - Scope ...") names the part;
  * headings are large bold lines (>= HEADING_MIN pt); body text is ~10 pt;
  * huge decorative glyphs (drop caps, big workshop numbers) are ignored.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

import pymupdf

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register
from sca.ingestion.text import clean_pdf_text

HEADING_MIN, DECORATIVE_MIN, RUNNING_HEADER_MAX = 13.0, 28.0, 8.5
HEADER_SPLIT_RE = re.compile(r"^\s*\d+\s*[—–-]\s*(.+?)\s*/\s*(.+)$")   # "16 — Ebios ... / PART"
PART_CODE_RES = [
    (re.compile(r"WORKSHOP\s+(\d)", re.I), "WS{}"),
    (re.compile(r"ATELIER\s+(\d)", re.I), "WS{}"),
    (re.compile(r"FICHE\s+M[ÉE]THODE\s+(\d+)", re.I), "FM{}"),
]
MIN_SECTION_CHARS = 120
BULLETS = {"■", "•", "▪", "●"}


def _part_code(part: str, fallback_index: int) -> str:
    for rx, fmt in PART_CODE_RES:
        m = rx.search(part)
        if m:
            return fmt.format(m.group(1))
    return f"P{fallback_index:02d}"


class EbiosParser(BaseParser):
    framework = Framework.EBIOS_RM
    language = "en"

    def _lines(self) -> Iterator[tuple[int, str | None, float, bool, str]]:
        """Yield (page, running-header part, font size, bold, text) for each text line."""
        doc = pymupdf.open(self.path)
        for pno, page in enumerate(doc, start=1):
            part = None
            for block in page.get_text("dict")["blocks"]:
                for line in block.get("lines", []):
                    spans = [s for s in line["spans"] if s["text"].strip()]
                    if not spans:
                        continue
                    text = "".join(s["text"] for s in spans).strip()
                    size = max(s["size"] for s in spans)
                    bold = any("Bold" in s["font"] for s in spans)
                    m = HEADER_SPLIT_RE.match(text)
                    if size <= RUNNING_HEADER_MAX and m and part is None:
                        part = m.group(2).strip()
                        continue
                    yield pno, part, size, bold, text

    def parse(self) -> Iterator[Control]:
        sections: list[dict] = []
        current: dict | None = None
        part_codes: dict[str, str] = {}
        last_part = "Introduction"
        drop_cap, bullet = "", False

        for pno, part, size, bold, text in self._lines():
            part = part or last_part
            last_part = part
            if size >= DECORATIVE_MIN:
                if len(text) == 1 and text.isalpha():
                    drop_cap = text            # big first letter of a paragraph ("E" + "BIOS")
                continue
            if text in BULLETS:
                bullet = True
                continue
            if drop_cap:
                text, drop_cap = drop_cap + text, ""
            if bullet:
                text, bullet = "- " + text, False
            if size >= HEADING_MIN and bold and len(text) > 2:
                if current and current["part"] == part and not current["body"]:
                    current["title"] += " " + text      # heading wrapped over 2 lines
                    continue
                current = {"part": part, "title": text, "page": pno, "body": []}
                sections.append(current)
                continue
            if current is None or current["part"] != part:
                current = {"part": part, "title": part.title(), "page": pno, "body": []}
                sections.append(current)
            current["body"].append(text)

        counters: dict[str, int] = {}
        seen_parts: list[str] = []
        for s in sections:
            body = clean_pdf_text("\n".join(s["body"]))
            if len(body) < MIN_SECTION_CHARS:
                continue
            part = s["part"]
            if part not in part_codes:
                seen_parts.append(part)
                part_codes[part] = _part_code(part, len(seen_parts))
                yield Control(
                    framework=self.framework,
                    version=self.version,
                    control_id=part_codes[part],
                    kind=ControlKind.FAMILY,
                    title=part.title() if part.isupper() else part,
                    section_path=[part],
                    extra={"language": self.language},
                    source=self.ref(f"page {s['page']}"),
                )
            code = part_codes[part]
            counters[code] = counters.get(code, 0) + 1
            title = re.sub(r"\s+", " ", s["title"]).strip()
            title = re.sub(r"(\D)\d{1,2}$", r"\1", title)   # strip footnote markers
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=f"{code}.{counters[code]:02d}",
                kind=ControlKind.SECTION,
                title=title,
                text=body,
                parent_id=code,
                section_path=[part, title],
                extra={"language": self.language},
                source=self.ref(f"page {s['page']}"),
            )


@register
class EbiosGuideParser(EbiosParser):
    source_id = "ebios-rm-guide"
    language = "en"


@register
class EbiosFichesParser(EbiosParser):
    source_id = "ebios-rm-fiches"
    language = "fr"
