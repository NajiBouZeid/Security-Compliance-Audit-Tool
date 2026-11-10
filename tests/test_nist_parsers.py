"""Parser tests on a tiny synthetic OSCAL catalog (no licensed/downloaded data needed)."""

import json

from sca.core.schemas import ControlKind
from sca.ingestion.parsers.nist_800_53 import Nist80053Parser
from sca.ingestion.parsers.oscal import ProseRenderer
from sca.ingestion.provenance import Source

MINI_CATALOG = {
    "catalog": {
        "groups": [
            {
                "id": "ac",
                "title": "Access Control",
                "controls": [
                    {
                        "id": "ac-7",
                        "title": "Unsuccessful Logon Attempts",
                        "params": [
                            {"id": "p1", "label": "number"},
                            {"id": "p2", "select": {"how-many": "one-or-more",
                                                    "choice": ["lock the account", "notify"]}},
                        ],
                        "props": [{"name": "label", "value": "AC-07", "class": "zero-padded"},
                                  {"name": "label", "value": "AC-7"}],
                        "links": [{"href": "#ac-2", "rel": "related"}],
                        "parts": [
                            {"name": "statement", "parts": [
                                {"name": "item", "props": [{"name": "label", "value": "a."}],
                                 "prose": "Enforce {{ insert: param, p1 }} attempts ; and"},
                                {"name": "item", "props": [{"name": "label", "value": "b."}],
                                 "prose": "Automatically {{ insert: param, p2 }}."},
                            ]},
                            {"name": "guidance", "prose": "Applies to all logons."},
                        ],
                        "controls": [
                            {"id": "ac-7.1", "title": "Automatic Account Lock",
                             "props": [{"name": "label", "value": "AC-7(1)"},
                                       {"name": "status", "value": "withdrawn"}],
                             "links": [{"href": "#ac-7", "rel": "incorporated-into"}]},
                        ],
                    },
                    {"id": "ac-2", "title": "Account Management",
                     "props": [{"name": "label", "value": "AC-2"}], "parts": []},
                ],
            }
        ]
    }
}


def make_parser(tmp_path):
    f = tmp_path / "catalog.json"
    f.write_text(json.dumps(MINI_CATALOG), encoding="utf-8")
    src = Source(id="nist-800-53-rev5", framework="nist-800-53", version="rev5",
                 method="auto", file=str(f))
    return Nist80053Parser(source=src, check_integrity=False)


def test_parses_hierarchy(tmp_path):
    controls = {c.control_id: c for c in make_parser(tmp_path).parse()}
    assert controls["AC"].kind == ControlKind.FAMILY
    assert controls["AC-7"].kind == ControlKind.CONTROL
    assert controls["AC-7(1)"].kind == ControlKind.ENHANCEMENT
    assert controls["AC-7(1)"].parent_id == "AC-7"
    assert controls["AC-7"].uid == "nist-800-53:rev5:AC-7"


def test_renders_params_like_the_printed_standard(tmp_path):
    ac7 = next(c for c in make_parser(tmp_path).parse() if c.control_id == "AC-7")
    assert "a. Enforce [Assignment: organization-defined number] attempts; and" in ac7.text
    assert "[Selection (one or more): lock the account; notify]" in ac7.text
    assert ac7.extra["related"] == ["AC-2"]
    assert ac7.guidance == "Applies to all logons."


def test_withdrawn_controls_point_to_replacement(tmp_path):
    enh = next(c for c in make_parser(tmp_path).parse() if c.control_id == "AC-7(1)")
    assert enh.extra["withdrawn"] is True
    assert enh.text == "Withdrawn. Incorporated into AC-7."


def test_unknown_param_falls_back():
    assert ProseRenderer({}).render("{{ insert: param, x }}") == (
        "[Assignment: organization-defined value]"
    )
