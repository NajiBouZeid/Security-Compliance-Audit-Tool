"""ISO/IEC 27001:2022 -> Controls (identifiers and titles only).

The full text is copyrighted, so the local CSV holds only clause/control ids and titles:
    control_id,kind,theme,title
    e.g. A.8.5,control,Technological controls,Secure authentication
If you later get a licensed copy, add a `text` column: it is picked up automatically.
"""

from __future__ import annotations

import csv
from collections.abc import Iterator

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register

THEMES = {
    "A.5": "Organizational controls",
    "A.6": "People controls",
    "A.7": "Physical controls",
    "A.8": "Technological controls",
}
TEXT_NOTE = "Full text not included (ISO copyright). Title only."


@register
class Iso27001Parser(BaseParser):
    source_id = "iso-27001-2022"
    framework = Framework.ISO_27001

    def parse(self) -> Iterator[Control]:
        with self.path.open(encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        titles = {r["control_id"]: r["title"] for r in rows}

        for theme_id, theme in THEMES.items():
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=theme_id,
                kind=ControlKind.FAMILY,
                title=theme,
                section_path=["Annex A", f"{theme_id} {theme}"],
                source=self.ref("Annex A"),
            )

        for i, r in enumerate(rows, start=2):
            cid, title, kind = r["control_id"], r["title"], r["kind"]
            text = (r.get("text") or "").strip()
            if kind == "control":
                parent = cid.rsplit(".", 1)[0]                     # A.8.5 -> A.8
                path = ["Annex A", f"{parent} {THEMES[parent]}", f"{cid} {title}"]
                ckind = ControlKind.CONTROL
            else:
                parent = cid.rsplit(".", 1)[0] if "." in cid else None   # 6.1.2 -> 6.1
                path = [f"Clause {p} {titles[p]}" for p in _ancestors(cid) if p in titles]
                ckind = ControlKind.REQUIREMENT if parent else ControlKind.FAMILY
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=cid,
                kind=ckind,
                title=title,
                text=text,
                parent_id=parent,
                section_path=path,
                extra={"theme": r["theme"], "text_available": bool(text),
                       **({} if text else {"note": TEXT_NOTE})},
                source=self.ref(f"row{i}"),
            )


def _ancestors(cid: str) -> list[str]:
    """'6.1.2' -> ['6', '6.1', '6.1.2']"""
    parts = cid.split(".")
    return [".".join(parts[: i + 1]) for i in range(len(parts))]
