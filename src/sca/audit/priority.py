"""Deterministic, explainable priority for audit findings.

CIS Benchmarks publish no severity, so any priority is OUR heuristic - it must therefore be
reproducible and show its factors, never an LLM opinion (a ranking that changes between two
runs is not audit evidence). Three factors, multiplied:

    status   FAIL 1.0 | NOT_SET 0.7      not set = relying on an implicit default
    profile  Level 1 1.0 | Level 2 0.6   CIS: L1 = baseline for every system, L2 = defence
                                         in depth with more operational impact
    threat   >= 0.6 -> 1.0 | > 0 -> 0.75 | none -> 0.5
             strength of the strongest ATT&CK link in the OFFICIAL graph
             (benchmark -> CIS Controls v8 / NIST -> ATT&CK, CTID mappings)

Why the STRONGEST link and not the NUMBER of techniques: generic controls inflate counts.
"PermitRootLogin" reaches 268 techniques only because it maps to AC-6 / CIS 5.4 (least
privilege), while the specific "sshd Ciphers" rule reaches 19 - a count would rank generic
mappings first.

band: high >= 0.7, medium >= 0.4, else low.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from sca.audit.models import AuditReport, Finding, Status

STATUS_W = {Status.FAIL: 1.0, Status.NOT_SET: 0.7}
STRONG_LINK = 0.6


class Priority(BaseModel):
    score: float
    band: str                                    # high | medium | low
    factors: dict[str, float] = Field(default_factory=dict)
    techniques: list[str] = Field(default_factory=list)   # "T1078 Valid Accounts" (top 3)


def profile_weight(profiles: list[str]) -> float:
    if not profiles:
        return 0.8                               # unknown (e.g. no catalog): neutral
    return 1.0 if any("level 1" in p.lower() for p in profiles) else 0.6


def threat_weight(best_link: float) -> float:
    if best_link >= STRONG_LINK:
        return 1.0
    return 0.75 if best_link > 0 else 0.5


def top_techniques(uid: str, k: int = 3) -> tuple[float, list[str]]:
    """Strongest official-graph ATT&CK links of a benchmark recommendation.
    Parent techniques preferred over sub-techniques (T1078 rather than T1078.001-004)."""
    if not uid:
        return 0.0, []
    from sca.mapping.graph import graph
    from sca.mapping.predict import catalog

    cat = catalog()
    links = graph().map(uid, "mitre-attack")
    if not links:
        return 0.0, []
    best = max(m.confidence for m in links)
    ranked = sorted(links, key=lambda m: (-m.confidence, "." in m.uid.rsplit(":", 1)[-1], m.uid))
    names = []
    for m in ranked[:k]:
        tid = m.uid.rsplit(":", 1)[-1]
        names.append(f"{tid} {cat[m.uid].title}" if m.uid in cat else tid)
    return best, names


def prioritize(f: Finding) -> Priority | None:
    if f.status not in STATUS_W:
        return None                              # PASS / ERROR: nothing to prioritise
    best, techs = top_techniques(f.uid)
    factors = {"status": STATUS_W[f.status], "profile": profile_weight(f.profiles),
               "threat": threat_weight(best)}
    score = round(factors["status"] * factors["profile"] * factors["threat"], 3)
    band = "high" if score >= 0.7 else "medium" if score >= 0.4 else "low"
    return Priority(score=score, band=band, factors=factors, techniques=techs)


def prioritize_report(report: AuditReport) -> list[Finding]:
    """Attach priorities; return failing findings, highest priority first (stable on rec)."""
    for f in report.findings:
        f.priority = prioritize(f)
    failing = [f for f in report.findings if f.priority is not None]
    return sorted(failing, key=lambda f: -f.priority.score)
