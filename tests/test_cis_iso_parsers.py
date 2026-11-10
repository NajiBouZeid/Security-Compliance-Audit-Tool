"""CIS Controls and ISO parsers on tiny synthetic files."""

import openpyxl
import pytest

from sca.core.schemas import ControlKind
from sca.ingestion.parsers.cis_controls import CisControlsParser
from sca.ingestion.parsers.iso27001 import Iso27001Parser
from sca.ingestion.provenance import Source

HEADER = ["CIS Control", "CIS Safeguard", "Asset Class", "Security Function", "Title",
          "Description", "IG1", "IG2", "IG3"]


def _cis_file(tmp_path, safeguards):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Controls v8.1.2"
    ws.append(HEADER)
    ws.append(["3\xa0", None, None, None, "Data Protection", "Protect data.", None, None, None])
    for sg in safeguards:
        ws.append(["3", sg, "Data", "Protect", f"Safeguard {sg}", "desc", "x", "x", None])
    path = tmp_path / "cis.xlsx"
    wb.save(path)
    src = Source(id="cis-controls-8.1.2", framework="cis-controls", version="8.1.2",
                 method="manual", file=str(path))
    return CisControlsParser(source=src, check_integrity=False)


def test_cis_safeguard_ids_survive_excel_floats(tmp_path):
    # Excel stores 3.10 as the float 3.1 - ids must be rebuilt from order, not the cell value
    floats = [3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 3.1]
    controls = list(_cis_file(tmp_path, floats).parse())
    ids = [c.control_id for c in controls]
    assert ids == ["3"] + [f"3.{i}" for i in range(1, 11)]
    assert len(set(ids)) == len(ids)
    assert controls[1].extra["implementation_groups"] == ["IG1", "IG2"]
    assert controls[1].parent_id == "3"


def test_cis_detects_unexpected_numbering(tmp_path):
    with pytest.raises(ValueError):
        list(_cis_file(tmp_path, [3.1, 3.5]).parse())


def test_iso_titles_only(tmp_path):
    f = tmp_path / "iso.csv"
    f.write_text(
        "control_id,kind,theme,title\n"
        "6,clause,Planning,Planning\n"
        "6.1,clause,Planning,Actions to address risks and opportunities\n"
        "6.1.2,clause,Planning,Information security risk assessment\n"
        "A.8.5,control,Technological controls,Secure authentication\n",
        encoding="utf-8",
    )
    src = Source(id="iso-27001-2022", framework="iso-27001", version="2022",
                 method="manual", file=str(f))
    by_id = {c.control_id: c for c in Iso27001Parser(source=src, check_integrity=False).parse()}
    assert by_id["A.8.5"].kind == ControlKind.CONTROL
    assert by_id["A.8.5"].parent_id == "A.8"
    assert by_id["A.8.5"].extra["text_available"] is False
    assert by_id["6.1.2"].parent_id == "6.1"
    assert by_id["6.1.2"].section_path[0] == "Clause 6 Planning"
