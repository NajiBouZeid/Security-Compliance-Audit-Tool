"""OWASP ASVS 5.0 (JSON export) -> Controls.

Hierarchy: chapter (V6 Authentication) -> section (V6.2) -> requirement (V6.2.1, level L1-L3).
"""

from __future__ import annotations

import json
from collections.abc import Iterator

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register


@register
class OwaspAsvsParser(BaseParser):
    source_id = "owasp-asvs-5.0"
    framework = Framework.OWASP_ASVS

    def parse(self) -> Iterator[Control]:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        for ch in data["Requirements"]:
            ch_id, ch_name = ch["Shortcode"], ch["Name"]
            ch_path = [f"{ch_id} {ch_name}"]
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=ch_id,
                kind=ControlKind.FAMILY,
                title=ch_name,
                section_path=ch_path,
                source=self.ref(ch_id),
            )
            for sec in ch.get("Items", []):
                sec_id, sec_name = sec["Shortcode"], sec["Name"]
                sec_path = [*ch_path, f"{sec_id} {sec_name}"]
                yield Control(
                    framework=self.framework,
                    version=self.version,
                    control_id=sec_id,
                    kind=ControlKind.CATEGORY,
                    title=sec_name,
                    parent_id=ch_id,
                    section_path=sec_path,
                    source=self.ref(sec_id),
                )
                for req in sec.get("Items", []):
                    rid = req["Shortcode"]
                    level = str(req.get("L", "")).strip()
                    yield Control(
                        framework=self.framework,
                        version=self.version,
                        control_id=rid,
                        kind=ControlKind.REQUIREMENT,
                        # Requirements have no title: use the section name + id.
                        title=f"{sec_name} ({rid})",
                        text=req["Description"].strip(),
                        parent_id=sec_id,
                        section_path=[*sec_path, rid],
                        extra={"level": f"L{level}" if level else None},
                        source=self.ref(rid),
                    )
