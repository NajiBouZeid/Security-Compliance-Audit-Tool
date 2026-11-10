"""Shared data contracts.

``Control`` is the backbone of the whole project: every parser must output Controls, and every
capability (Q&A, mapping, audit, security) consumes them. Keeping one schema for seven very
different standards is what makes cross-framework work possible.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Framework(StrEnum):
    NIST_800_53 = "nist-800-53"
    NIST_CSF = "nist-csf"
    CIS_CONTROLS = "cis-controls"
    CIS_BENCHMARK = "cis-benchmark"
    ISO_27001 = "iso-27001"
    OWASP_ASVS = "owasp-asvs"
    MITRE_ATTACK = "mitre-attack"
    ANSSI_HYGIENE = "anssi-hygiene"    # ANSSI "Guide d'hygiene informatique" (42 measures, FR)
    EBIOS_RM = "ebios-rm"              # EBIOS Risk Manager methodology (ANSSI)


class ControlKind(StrEnum):
    """What a record represents inside its framework."""

    FAMILY = "family"              # grouping: NIST "AC", CSF function "PR", ASVS chapter
    CONTROL = "control"            # NIST AC-7, ISO A.5.15, CIS Control 6
    ENHANCEMENT = "enhancement"    # NIST AC-7(2)
    SAFEGUARD = "safeguard"        # CIS Safeguard 6.3
    CATEGORY = "category"          # CSF PR.AA
    OUTCOME = "outcome"            # CSF subcategory PR.AA-01
    REQUIREMENT = "requirement"    # ASVS V6.2.1
    RECOMMENDATION = "recommendation"  # CIS Benchmark 5.1.20
    TECHNIQUE = "technique"        # ATT&CK T1110
    SUBTECHNIQUE = "subtechnique"  # ATT&CK T1110.001
    MITIGATION = "mitigation"      # ATT&CK M1032
    TACTIC = "tactic"              # ATT&CK TA0006
    MEASURE = "measure"            # ANSSI hygiene measure R12
    SECTION = "section"            # methodology text (EBIOS RM workshop / step)


class SourceRef(BaseModel):
    """Where a control came from: needed for citations and for poisoning detection."""

    file: str                       # path relative to data/raw
    sha256: str                     # hash of the source file at ingestion time
    locator: str | None = None      # page number, JSON path, sheet/row ...


class Control(BaseModel):
    framework: Framework
    version: str                    # "rev5", "2.0", "8.1", "2022", "v18" ...
    control_id: str                 # official identifier as printed in the standard
    kind: ControlKind
    title: str
    text: str = ""                  # main statement / description
    guidance: str = ""              # supplemental guidance, discussion, rationale
    parent_id: str | None = None    # control_id of the parent (family, base control ...)
    section_path: list[str] = Field(default_factory=list)  # human breadcrumb for citations
    extra: dict[str, Any] = Field(default_factory=dict)    # framework-specific fields
    source: SourceRef

    @computed_field  # type: ignore[prop-decorator]
    @property
    def uid(self) -> str:
        """Globally unique id, e.g. 'nist-800-53:rev5:AC-7'."""
        return f"{self.framework.value}:{self.version}:{self.control_id}"

    def citation(self) -> str:
        """Human-readable citation, e.g. 'NIST SP 800-53 rev5 - AC-7 Unsuccessful Logon ...'."""
        return f"{FRAMEWORK_LABELS[self.framework]} {self.version} - {self.control_id} {self.title}"


FRAMEWORK_LABELS: dict[Framework, str] = {
    Framework.NIST_800_53: "NIST SP 800-53",
    Framework.NIST_CSF: "NIST CSF",
    Framework.CIS_CONTROLS: "CIS Controls",
    Framework.CIS_BENCHMARK: "CIS Benchmark",
    Framework.ISO_27001: "ISO/IEC 27001",
    Framework.OWASP_ASVS: "OWASP ASVS",
    Framework.MITRE_ATTACK: "MITRE ATT&CK",
    Framework.ANSSI_HYGIENE: "ANSSI Guide d'hygiene informatique",
    Framework.EBIOS_RM: "EBIOS Risk Manager",
}


class MappingRelation(StrEnum):
    EQUIVALENT = "equivalent"
    SUBSET = "subset"              # source is narrower than target
    SUPERSET = "superset"
    RELATED = "related"
    MITIGATES = "mitigates"        # control mitigates an ATT&CK technique


class ControlMapping(BaseModel):
    """A link between two controls (official crosswalk or model-predicted)."""

    source_uid: str
    target_uid: str
    relation: MappingRelation
    origin: str                    # "ctid", "nist-olir", "cis-official", "model:<name>"
    confidence: float = 1.0        # 1.0 for official mappings
    note: str = ""
