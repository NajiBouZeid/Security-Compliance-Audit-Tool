"""CIS Critical Security Controls v8.1.2 (Excel) -> Controls.

Hierarchy: control (6 Access Control Management) -> safeguard (6.3, IG1/IG2/IG3).

Pitfall handled here: Excel stores safeguard ids as numbers, so "3.10" is read as 3.1 and would
collide with the real 3.1. We rebuild ids from their order inside each control and cross-check.
"""

from __future__ import annotations

from collections.abc import Iterator

import openpyxl

from sca.core.schemas import Control, ControlKind, Framework
from sca.ingestion.parsers.base import BaseParser, register

SHEET_PREFIX = "Controls v"


def _s(v) -> str:
    return str(v).replace("\xa0", " ").strip() if v is not None else ""


@register
class CisControlsParser(BaseParser):
    source_id = "cis-controls-8.1.2"
    framework = Framework.CIS_CONTROLS

    def parse(self) -> Iterator[Control]:
        wb = openpyxl.load_workbook(self.path, read_only=True, data_only=True)
        ws = next(ws for ws in wb.worksheets if ws.title.startswith(SHEET_PREFIX))
        rows = ws.iter_rows(values_only=True)
        header = [_s(h) for h in next(rows)]
        col = {name: i for i, name in enumerate(header)}

        control_id, control_title, n = None, "", 0
        for excel_row, r in enumerate(rows, start=2):
            ctl, sg = _s(r[col["CIS Control"]]), r[col["CIS Safeguard"]]
            if not ctl:
                continue
            title, desc = _s(r[col["Title"]]), _s(r[col["Description"]])
            if sg is None:  # a control row
                control_id, control_title, n = ctl, title, 0
                yield Control(
                    framework=self.framework,
                    version=self.version,
                    control_id=control_id,
                    kind=ControlKind.CONTROL,
                    title=title,
                    text=desc,
                    section_path=[f"Control {control_id} {title}"],
                    source=self.ref(f"{ws.title}!row{excel_row}"),
                )
                continue

            n += 1
            sg_id = f"{control_id}.{n}"
            if abs(float(sg) - float(sg_id)) > 1e-9:
                raise ValueError(f"row {excel_row}: safeguard {sg!r} != expected {sg_id}")
            igs = [ig for ig in ("IG1", "IG2", "IG3") if _s(r[col[ig]]).lower() == "x"]
            yield Control(
                framework=self.framework,
                version=self.version,
                control_id=sg_id,
                kind=ControlKind.SAFEGUARD,
                title=title,
                text=desc,
                parent_id=control_id,
                section_path=[
                    f"Control {control_id} {control_title}",
                    f"Safeguard {sg_id} {title}",
                ],
                extra={
                    "asset_class": _s(r[col["Asset Class"]]),
                    "security_function": _s(r[col["Security Function"]]),
                    "implementation_groups": igs,
                },
                source=self.ref(f"{ws.title}!row{excel_row}"),
            )
