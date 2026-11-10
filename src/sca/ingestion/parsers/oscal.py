"""Helpers for NIST OSCAL catalogs (shared by SP 800-53 and CSF 2.0).

OSCAL text contains placeholders like ``{{ insert: param, ac-07_odp.01 }}``. We render them the way
the published standard prints them, e.g. ``[Assignment: organization-defined number]``, so the
LLM and the user read the real control wording.
"""

from __future__ import annotations

import re
from typing import Any

INSERT_RE = re.compile(r"\{\{\s*insert:\s*param,\s*([\w.\-]+)\s*\}\}")
SPACE_BEFORE_PUNCT_RE = re.compile(r"\s+([;,.:])")


def prop(obj: dict, name: str, cls: str | None = "__none__") -> str | None:
    """Return the value of prop `name`.

    cls="__none__" (default) picks the prop WITHOUT a class (e.g. the plain label "AC-7" rather
    than the zero-padded "AC-07"); cls=None picks the first match regardless of class.
    """
    fallback = None
    for p in obj.get("props", []):
        if p.get("name") != name:
            continue
        if cls is None or p.get("class") == (None if cls == "__none__" else cls):
            return p.get("value")
        fallback = fallback or p.get("value")
    return fallback


def collect_params(catalog: dict) -> dict[str, dict]:
    """Index every parameter in the catalog by id."""
    params: dict[str, dict] = {}

    def walk(node: dict) -> None:
        for p in node.get("params", []):
            params[p["id"]] = p
        for key in ("groups", "controls"):
            for child in node.get(key, []):
                walk(child)

    walk(catalog)
    return params


class ProseRenderer:
    def __init__(self, params: dict[str, dict]) -> None:
        self.params = params

    def param_text(self, pid: str, depth: int = 0) -> str:
        p = self.params.get(pid)
        if p is None or depth > 5:
            return "[Assignment: organization-defined value]"
        if "select" in p:
            sel = p["select"]
            how = " (one or more)" if sel.get("how-many") == "one-or-more" else ""
            choices = "; ".join(self.render(c, depth + 1) for c in sel.get("choice", []))
            return f"[Selection{how}: {choices}]"
        label = self.render(p.get("label") or "value", depth + 1)
        if not label.startswith("organization-defined"):
            label = f"organization-defined {label}"  # matches the printed standard
        return f"[Assignment: {label}]"

    def render(self, text: str | None, depth: int = 0) -> str:
        if not text:
            return ""
        out = INSERT_RE.sub(lambda m: self.param_text(m.group(1), depth), text)
        return SPACE_BEFORE_PUNCT_RE.sub(r"\1", out).strip()

    def render_parts(self, part: dict, indent: int = 0) -> str:
        """Render a statement tree ('a.', '1.', '(a)') as indented text."""
        lines: list[str] = []
        label = prop(part, "label", cls=None)
        prose = self.render(part.get("prose"))
        if prose or label:
            prefix = f"{label} " if label else ""
            lines.append("  " * indent + (prefix + prose).strip())
        for sub in part.get("parts", []):
            child = self.render_parts(sub, indent + (1 if (prose or label) else 0))
            if child:
                lines.append(child)
        return "\n".join(lines)


def find_part(obj: dict, name: str) -> dict | None:
    return next(iter(find_parts(obj, name)), None)


def find_parts(obj: dict, name: str) -> list[dict]:
    return [p for p in obj.get("parts", []) if p.get("name") == name]


def is_withdrawn(obj: dict) -> bool:
    return prop(obj, "status", cls=None) == "withdrawn"


def link_targets(obj: dict, rel: str) -> list[str]:
    """OSCAL links look like {'href': '#ac-2', 'rel': 'related'}; return the target ids."""
    return [ln["href"].lstrip("#") for ln in obj.get("links", []) if ln.get("rel") == rel]


def iter_tree(node: dict[str, Any]):
    """Yield every group/control in document order."""
    for key in ("groups", "controls"):
        for child in node.get(key, []):
            yield child
            yield from iter_tree(child)
