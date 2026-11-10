"""ANSSI "Guide d'hygiene informatique" (42 measures, French PDF, 2017) -> Controls.

Strategy (PDF text order is unreliable on some pages):
  * titles + chapters come from the clean summary table "OUTIL DE SUIVI" at the end;
  * each measure's body comes from its own page(s), from the first "/Standard" marker on,
    split into the "Standard" and "Renforce" (reinforced) levels.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

import pymupdf

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register
from sca.ingestion.text import clean_pdf_text

N_MEASURES = 42
ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X"]
LEVEL_RE = re.compile(r"/\s*(standard|renforc[ée])", re.IGNORECASE)
CHAPTER_RE = re.compile(r"^(I|II|III|IV|V|VI|VII|VIII|IX|X)\s*-\s*(.+)$")
HEADER_NOISE = re.compile(r"^(\d+|guide d.hygi[eè]ne informatique|[IVX]+)$", re.IGNORECASE)


@register
class AnssiHygieneParser(BaseParser):
    source_id = "anssi-hygiene"
    framework = Framework.ANSSI_HYGIENE

    def parse(self) -> Iterator[Control]:
        doc = pymupdf.open(self.path)
        pages = [doc[i].get_text() for i in range(len(doc))]
        table_start = next(i for i, t in enumerate(pages) if "OUTIL DE SUIVI" in t)
        titles, chapters, chapter_of = self._summary_table(pages[table_start:])
        bodies, first_page = self._bodies(pages[:table_start], titles)

        for roman, name in chapters.items():
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=roman,
                kind=ControlKind.FAMILY,
                title=name,
                section_path=[f"{roman} - {name}"],
                extra={"language": "fr"},
                source=self.ref(roman),
            )

        for n in range(1, N_MEASURES + 1):
            roman = chapter_of[n]
            standard, renforce = bodies.get(n, ("", ""))
            levels = (["standard"] if standard else []) + (["renforcé"] if renforce else [])
            text = standard
            if renforce:
                text += "\n\n[Renforcé] " + renforce
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=f"R{n}",
                kind=ControlKind.MEASURE,
                title=titles[n],
                text=text.strip(),
                parent_id=roman,
                section_path=[f"{roman} - {chapters[roman]}", f"Mesure {n} {titles[n]}"],
                extra={
                    "language": "fr",
                    "levels": levels,
                },
                source=self.ref(f"page {first_page.get(n, '?')}"),
            )

    # -- summary table -------------------------------------------------------------------
    @staticmethod
    def _summary_table(pages: list[str]):
        lines = [ln.strip() for p in pages for ln in p.split("\n") if ln.strip()]
        titles: dict[int, str] = {}
        chapters: dict[str, str] = {}
        chapter_of: dict[int, str] = {}
        current_ch, current_n, buf = None, None, []

        def flush():
            if current_n is not None and buf:
                titles[current_n] = " ".join(buf).replace("- ", "-").strip()

        for ln in lines:
            if ln.upper().startswith("BIBLIOGRAPHIE"):
                break
            m = CHAPTER_RE.match(ln)
            if m:
                flush()
                current_n, buf = None, []
                current_ch = m.group(1)
                chapters[current_ch] = m.group(2).strip()
                continue
            if ln in ("Standard", "Renforcé", "OUTIL DE SUIVI"):
                continue
            if re.fullmatch(r"\d{1,2}", ln):
                num = int(ln)
                expected = (current_n or 0) + 1 if current_n else len(titles) + 1
                if num == expected and num <= N_MEASURES:
                    flush()
                    current_n, buf = num, []
                    chapter_of[num] = current_ch
                continue  # page numbers are ignored
            if current_n is not None:
                buf.append(ln)
        flush()
        missing = [n for n in range(1, N_MEASURES + 1) if n not in titles]
        if missing:
            raise ValueError(f"ANSSI summary table: measures not found {missing}")
        return titles, chapters, chapter_of

    # -- measure bodies ------------------------------------------------------------------
    @staticmethod
    def _bodies(pages: list[str], titles: dict[int, str]):
        bodies: dict[int, tuple[str, str]] = {}
        first_page: dict[int, int] = {}
        raw: dict[int, list[str]] = {}
        current = 0
        for i, text in enumerate(pages):
            lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
            if len(lines) <= 4:            # chapter cover page or blank
                continue
            nxt = current + 1
            numbers = {ln for ln in lines[1:] if re.fullmatch(r"\d{1,2}", ln)}
            if str(nxt) in numbers and nxt <= N_MEASURES:
                current = nxt
                first_page[current] = i + 1
                raw[current] = []
            elif current == 0:
                continue                   # front matter
            raw[current].append(text)

        for n, chunks in raw.items():
            text = "\n".join(chunks)
            m = LEVEL_RE.search(text)
            text = text[m.start():] if m else text
            # drop running headers, page numbers and title fragments
            title_words = set(re.findall(r"\w+", titles[n].lower()))
            kept = []
            for ln in text.split("\n"):
                s = ln.strip()
                if HEADER_NOISE.match(s) or s.upper() == s and len(s) > 3 and s.isalpha():
                    continue
                words = re.findall(r"\w+", s.lower())
                if words and len(words) <= 8 and set(words) <= title_words:
                    continue               # a line of the title repeated in the body
                kept.append(ln)
            text = "\n".join(kept)
            parts = LEVEL_RE.split(text)
            standard, renforce = [], []
            # parts = [before, level, body, level, body, ...]
            for level, body in zip(parts[1::2], parts[2::2], strict=False):
                (standard if level.lower() == "standard" else renforce).append(body)
            bodies[n] = (
                clean_pdf_text("\n".join(standard)),
                clean_pdf_text("\n".join(renforce)),
            )
        return bodies, first_page
