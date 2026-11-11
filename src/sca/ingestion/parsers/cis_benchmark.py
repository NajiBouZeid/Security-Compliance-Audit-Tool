"""CIS Benchmark PDFs -> Controls (one record per recommendation).

Every recommendation follows the same template:
    <id> <title> (Automated|Manual)
    Profile Applicability: / Description: / Rationale: / Impact: / Audit: / Remediation: /
    Default Value: / References: / Additional Information: / CIS Controls: / MITRE ATT&CK Mappings:

We keep Description as `text`, Rationale+Impact as `guidance`, and store Audit / Remediation /
Default Value in `extra` - those feed the configuration-audit rules (Capability 2).
Official links found in the PDF (CIS Controls v8 safeguards, NIST 800-53 references) become
mappings.

One parser class is generated per benchmark listed in configs/sources.yaml
(framework: cis-benchmark), so adding a benchmark needs no code.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

import pymupdf

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register
from sca.ingestion.provenance import load_sources
from sca.ingestion.text import clean_pdf_text, normalize_nist_id

FIELDS = [
    "Profile Applicability",
    "Description",
    "Rationale",
    "Impact",
    "Audit",
    "Remediation",
    "Default Value",
    "References",
    "Additional Information",
    "CIS Controls",
    "MITRE ATT&CK Mappings",
]
FIELD_RE = re.compile(r"(?m)^(" + "|".join(re.escape(f) for f in FIELDS) + r"):\s*$")
REC_ID = r"\d+(?:\.\d+)+"
# id + title (may wrap over several lines) + (Automated|Manual) + "Profile Applicability:"
HEADER_RE = re.compile(
    # the lookahead must guard EVERY character, newlines included, so a title can never run
    # across the start of another numbered line (e.g. "9.2 Use DNS ..." in a CIS Controls table)
    rf"(?m)^(?P<id>{REC_ID}) (?P<title>(?:(?!\n{REC_ID} )[\s\S]){{3,400}}?)\s*"
    r"\((?P<mode>Automated|Manual)\)\s*\n\s*Profile Applicability:",
)
SECTION_RE = re.compile(r"(?m)^(?P<id>\d+(?:\.\d+)*) (?P<title>[A-Z][^\n]{2,150}?)\s*$")
PAGE_NOISE_RE = re.compile(r"(?m)^\s*(Page \d+|Internal Only - General)\s*$")
NIST_REF_RE = re.compile(r"NIST SP 800-53 Rev\.? ?5:\s*([^\n]+)")
NIST_ID_RE = re.compile(r"\b([A-Z]{2}-\d{1,2}(?:\s?\(\d{1,2}\))?)")
V8_RE = re.compile(r"(?m)^v8\s*\n?\s*(\d{1,2}\.\d{1,2})\s")
PROFILE_RE = re.compile(r"Level \d[^\n•]*|BitLocker[^\n•]*|Next Generation Windows Security[^\n•]*")


class CisBenchmarkParser(BaseParser):
    framework = Framework.CIS_BENCHMARK

    def _full_text(self) -> tuple[str, list[int]]:
        """Whole document as one string (page noise removed) + start offset of each page."""
        doc = pymupdf.open(self.path)
        chunks, offsets, pos = [], [], 0
        for page in doc:
            t = PAGE_NOISE_RE.sub("", page.get_text())
            t = re.sub(r"[ \t]+\n", "\n", t)        # trailing spaces
            offsets.append(pos)
            chunks.append(t)
            pos += len(t)
        return "".join(chunks), offsets

    @staticmethod
    def _page_of(offset: int, offsets: list[int]) -> int:
        lo, hi = 0, len(offsets) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if offsets[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def parse(self) -> Iterator[Control]:
        text, offsets = self._full_text()
        headers = list(HEADER_RE.finditer(text))
        if not headers:
            raise ValueError(f"{self.source.id}: no recommendations found")
        rec_ids = {h["id"] for h in headers}

        # Section titles ("5.1 Configure SSH Server"): ids that prefix a recommendation id.
        sections: dict[str, str] = {}
        body_start = headers[0].start()
        prefixes = {".".join(r.split(".")[:i]) for r in rec_ids for i in range(1, r.count(".") + 1)}
        for m in SECTION_RE.finditer(text):
            sid, title = m["id"], m["title"].strip()
            if sid in prefixes and sid not in sections and "...." not in title:
                if m.start() >= body_start or sid not in sections:
                    sections[sid] = title

        benchmark = self.source.instructions or self.source.id
        for sid in sorted(sections, key=_sort_key):
            parent = sid.rsplit(".", 1)[0] if "." in sid else None
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=sid,
                kind=ControlKind.FAMILY if parent is None else ControlKind.CATEGORY,
                title=sections[sid],
                parent_id=parent,
                section_path=self._path(sid, sections),
                extra={"benchmark": benchmark},
                source=self.ref("sections"),
            )

        seen: set[str] = set()
        for i, h in enumerate(headers):
            rid = h["id"]
            if rid in seen:          # e.g. a summary table repeating headers
                continue
            seen.add(rid)
            end = headers[i + 1].start() if i + 1 < len(headers) else len(text)
            body = text[h.end() - len("Profile Applicability:"): end]
            fields = self._fields(body)
            title = " ".join(h["title"].split())
            parent = rid.rsplit(".", 1)[0]
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=rid,
                kind=ControlKind.RECOMMENDATION,
                title=title,
                text=fields.get("Description", ""),
                guidance="\n\n".join(
                    f"{k}: {fields[k]}" for k in ("Rationale", "Impact") if fields.get(k)
                ),
                parent_id=parent if parent in sections else None,
                section_path=[*self._path(parent, sections), f"{rid} {title}"],
                extra={
                    "benchmark": benchmark,
                    "assessment": h["mode"].lower(),          # automated | manual
                    "profiles": PROFILE_RE.findall(fields.get("Profile Applicability", "")),
                    "audit": fields.get("Audit", ""),
                    "remediation": fields.get("Remediation", ""),
                    "default_value": fields.get("Default Value", ""),
                    "cis_controls_v8": _v8_ids(fields.get("CIS Controls", "")),
                    "nist_800_53": _nist_ids(fields.get("References", "")),
                },
                source=self.ref(f"page {self._page_of(h.start(), offsets)}"),
            )

    @staticmethod
    def _fields(body: str) -> dict[str, str]:
        parts = FIELD_RE.split(body)
        out: dict[str, str] = {}
        for name, value in zip(parts[1::2], parts[2::2], strict=False):
            value = value.strip()
            if name in ("CIS Controls", "References", "MITRE ATT&CK Mappings"):
                out[name] = value          # structured: parsed from raw text, never re-wrapped
            elif name in ("Audit", "Remediation"):
                # keep commands/scripts line-by-line (no paragraph re-wrapping)
                out[name] = re.sub(r"\n{3,}", "\n\n", value)
            else:
                out[name] = clean_pdf_text(value)
        return out

    @staticmethod
    def _path(sid: str, sections: dict[str, str]) -> list[str]:
        parts = sid.split(".")
        ids = [".".join(parts[: i + 1]) for i in range(len(parts))]
        return [f"{s} {sections[s]}" for s in ids if s in sections]


def _sort_key(cid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in cid.split("."))


def _v8_ids(cis_controls_field: str) -> list[str]:
    # "0.0" is CIS's placeholder for "Explicitly Not Mapped"
    ids = set(V8_RE.findall(cis_controls_field)) - {"0.0"}
    return sorted(ids, key=_sort_key)


def _nist_ids(references: str) -> list[str]:
    ids: set[str] = set()
    for line in NIST_REF_RE.findall(references):
        ids.update(normalize_nist_id(x.replace(" ", "")) for x in NIST_ID_RE.findall(line))
    return sorted(ids)


# One registered parser per benchmark in sources.yaml.
for _src in load_sources():
    if _src.framework == Framework.CIS_BENCHMARK.value:
        register(type(f"CisBenchmark_{_src.id}", (CisBenchmarkParser,), {"source_id": _src.id}))
