"""Describe ISO 27001 controls with public-domain NIST 800-53 text (via the NIST OLIR crosswalk).

Why: ISO 27001 text is copyrighted, so our ISO records are titles only ("Authentication
information"). Three words give a mapping model almost nothing to match against: ANSSI R10
(password rules) missed ISO A.5.17. NIST SP 800-53 is public domain, and NIST OLIR publishes
which NIST controls relate to each ISO control, so we can borrow their wording as a *proxy
description* of the ISO control (IA-5 Authenticator Management -> A.5.17).

    A.5.17 Authentication information. Related NIST SP 800-53: IA-5 Authenticator
    Management: Manage system authenticators by ...

Proxy order: most SPECIFIC first. A NIST control that OLIR links to one ISO control
describes that control better than one linked to ten (AC-1 "Policy and Procedures" is linked
to many ISO clauses and says little about any one of them).

LEAKAGE (evaluation only): when the query is itself a NIST control, its own text sits inside
the description of the very ISO controls it maps to -> trivial match, meaningless score.
`exclude` removes whole NIST families (IA-5 and IA-5(1)...) from every description, so the
model has to match on the *other* proxies plus the title, as it would for a control nobody
has crosswalked yet. In production nothing is excluded: the source is ANSSI, a CIS benchmark,
etc., whose text is never part of a description.
"""

from __future__ import annotations

from collections import defaultdict
from functools import lru_cache

from sca.core.schemas import Control
from sca.ingestion.mappings import load_mappings

ISO = "iso-27001"
NIST = "nist-800-53"
OLIR_ORIGIN = "nist-olir"


def nist_family(uid: str) -> str:
    """'nist-800-53:rev5:IA-5(1)' -> 'nist-800-53:rev5:IA-5' (identity for base controls)."""
    return uid[: uid.rindex("(")] if uid.endswith(")") and "(" in uid else uid


@lru_cache
def proxies() -> dict[str, tuple[str, ...]]:
    """ISO uid -> NIST uids that OLIR relates to it, most specific (fewest ISO links) first."""
    iso_to_nist: dict[str, set[str]] = defaultdict(set)
    fan_out: dict[str, int] = defaultdict(int)
    for m in load_mappings():
        if m.origin != OLIR_ORIGIN:
            continue
        nist, iso = (m.source_uid, m.target_uid) if m.source_uid.startswith(NIST) else (
            m.target_uid, m.source_uid)
        iso_to_nist[iso].add(nist)
        fan_out[nist] += 1
    return {iso: tuple(sorted(ns, key=lambda n: (fan_out[n], n)))
            for iso, ns in iso_to_nist.items()}


def _proxy_snippet(ctl: Control, chars: int) -> str:
    body = " ".join((ctl.text or ctl.guidance or "").split())
    return f"{ctl.control_id} {ctl.title}: {body}"[:chars].rstrip()


def describe(iso: Control, catalog: dict[str, Control], budget: int = 1000,
             exclude: frozenset[str] = frozenset()) -> str:
    """Title + proxy NIST wording, at most `budget` chars. `exclude` = NIST family uids."""
    head = f"ISO/IEC 27001 {iso.control_id} {iso.title}."
    used = [catalog[n] for n in proxies().get(iso.uid, ())
            if n in catalog and nist_family(n) not in exclude]
    if not used:
        return head
    room = budget - len(head) - len(" Related NIST SP 800-53: ")
    # give every proxy a fair share (>= 120 chars) instead of letting the first one eat all
    per = max(120, room // len(used))
    parts, left = [], room
    for ctl in used:
        if left < 60:
            break
        snip = _proxy_snippet(ctl, min(per, left))
        parts.append(snip)
        left -= len(snip) + 3
    return f"{head} Related NIST SP 800-53: " + " | ".join(parts)


def affected(exclude: frozenset[str]) -> set[str]:
    """ISO uids whose description changes when `exclude` is applied (re-embed only these)."""
    return {iso for iso, ns in proxies().items() if any(nist_family(n) in exclude for n in ns)}


__all__ = ["affected", "describe", "nist_family", "proxies"]
