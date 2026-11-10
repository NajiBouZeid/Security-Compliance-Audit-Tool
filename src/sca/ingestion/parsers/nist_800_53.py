"""NIST SP 800-53 Rev. 5 (OSCAL JSON) -> Controls.

Hierarchy: family (AC) -> control (AC-7) -> enhancement (AC-7(2)).
"""

from __future__ import annotations

import json
from collections.abc import Iterator

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers import oscal
from sca.ingestion.parsers.base import BaseParser, register


@register
class Nist80053Parser(BaseParser):
    source_id = "nist-800-53-rev5"
    framework = Framework.NIST_800_53

    def parse(self) -> Iterator[Control]:
        catalog = json.loads(self.path.read_text(encoding="utf-8"))["catalog"]
        renderer = oscal.ProseRenderer(oscal.collect_params(catalog))

        # OSCAL ids ("ac-7.2") -> printed labels ("AC-7(2)"), needed to resolve links.
        labels = {
            n["id"]: oscal.prop(n, "label") or n["id"].upper() for n in oscal.iter_tree(catalog)
        }

        for family in catalog["groups"]:
            fam_id = family["id"].upper()
            fam_path = [f"{family['title']} ({fam_id})"]
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=fam_id,
                kind=ControlKind.FAMILY,
                title=family["title"],
                section_path=fam_path,
                source=self.ref(f"groups[{family['id']}]"),
            )
            for ctl in family.get("controls", []):
                yield from self._control(ctl, fam_id, fam_path, renderer, labels)

    def _control(self, ctl, parent_id, path, renderer, labels) -> Iterator[Control]:
        cid = labels[ctl["id"]]
        is_enh = "." in ctl["id"]
        statement = oscal.find_part(ctl, "statement")
        guidance = oscal.find_part(ctl, "guidance")
        withdrawn = oscal.is_withdrawn(ctl)

        extra: dict = {
            "oscal_id": ctl["id"],
            "withdrawn": withdrawn,
            "related": [labels.get(t, t.upper()) for t in oscal.link_targets(ctl, "related")],
        }
        level = oscal.prop(ctl, "implementation-level", cls=None)
        if level:
            extra["implementation_level"] = level

        text = renderer.render_parts(statement) if statement else ""
        if withdrawn:
            moved = oscal.link_targets(ctl, "incorporated-into") + oscal.link_targets(
                ctl, "moved-to"
            )
            extra["incorporated_into"] = [labels.get(t, t.upper()) for t in moved]
            text = "Withdrawn." + (
                f" Incorporated into {', '.join(extra['incorporated_into'])}." if moved else ""
            )

        my_path = [*path, f"{cid} {ctl['title']}"]
        yield Control(
            framework=self.framework,
            version=self.version,
            control_id=cid,
            kind=ControlKind.ENHANCEMENT if is_enh else ControlKind.CONTROL,
            title=ctl["title"],
            text=text,
            guidance=renderer.render(guidance.get("prose")) if guidance else "",
            parent_id=parent_id,
            section_path=my_path,
            extra=extra,
            source=self.ref(f"controls[{ctl['id']}]"),
        )
        for enh in ctl.get("controls", []):
            yield from self._control(enh, cid, my_path, renderer, labels)
