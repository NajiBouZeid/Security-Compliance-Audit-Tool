"""NIST Cybersecurity Framework 2.0 (OSCAL JSON) -> Controls.

Hierarchy: function (GV) -> category (GV.OC) -> subcategory / outcome (GV.OC-01).
"""

from __future__ import annotations

import json
from collections.abc import Iterator

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers import oscal
from sca.ingestion.parsers.base import BaseParser, register


@register
class NistCsfParser(BaseParser):
    source_id = "nist-csf-2.0"
    framework = Framework.NIST_CSF

    def parse(self) -> Iterator[Control]:
        catalog = json.loads(self.path.read_text(encoding="utf-8"))["catalog"]
        renderer = oscal.ProseRenderer(oscal.collect_params(catalog))

        def prose(node: dict, part_name: str) -> str:
            part = oscal.find_part(node, part_name)
            return renderer.render_parts(part) if part else ""

        for fn in catalog["groups"]:
            fn_id = fn["id"]
            fn_title = fn["title"].title()               # "GOVERN" -> "Govern"
            fn_path = [f"{fn_title} ({fn_id})"]
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=fn_id,
                kind=ControlKind.FAMILY,
                title=fn_title,
                text=prose(fn, "overview"),
                section_path=fn_path,
                source=self.ref(f"groups[{fn_id}]"),
            )
            for cat in fn.get("controls", []):
                cat_path = [*fn_path, f"{cat['title']} ({cat['id']})"]
                yield Control(
                    framework=self.framework,
                    version=self.version,
                    control_id=cat["id"],
                    kind=ControlKind.CATEGORY,
                    title=cat["title"],
                    text=prose(cat, "statement"),
                    parent_id=fn_id,
                    section_path=cat_path,
                    source=self.ref(f"controls[{cat['id']}]"),
                )
                for sub in cat.get("controls", []):
                    withdrawn = oscal.is_withdrawn(sub)
                    text = prose(sub, "statement")
                    yield Control(
                        framework=self.framework,
                        version=self.version,
                        control_id=sub["id"],
                        kind=ControlKind.OUTCOME,
                        # Subcategories have no title of their own (title == id), so the
                        # outcome statement is the meaningful title.
                        title=text if sub["title"] == sub["id"] and text else sub["title"],
                        text=text or ("Withdrawn." if withdrawn else ""),
                        # Each "guidance" part is one CSF Implementation Example.
                        guidance="\n".join(
                            f"Ex{i}: {renderer.render(p.get('prose'))}"
                            for i, p in enumerate(oscal.find_parts(sub, "guidance"), 1)
                        ),
                        parent_id=cat["id"],
                        section_path=[*cat_path, sub["id"]],
                        extra={"withdrawn": withdrawn},
                        source=self.ref(f"controls[{sub['id']}]"),
                    )
