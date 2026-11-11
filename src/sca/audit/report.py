"""Render an AuditReport as Markdown (for humans) or JSON (for tools / the API)."""

from __future__ import annotations

from pathlib import Path

from sca.audit.models import AuditReport, Finding, Status

ICON = {Status.PASS: "PASS", Status.FAIL: "FAIL", Status.NOT_SET: "NOT SET",
        Status.ERROR: "ERROR"}


def actual_of(f: Finding) -> str:
    parts = []
    for r in f.results:
        if r.evidence is not None:
            where = f"{Path(r.evidence.file).name}:{r.evidence.line}"
            ctx = f" [{r.evidence.context}]" if r.evidence.context else ""
            parts.append(f"{r.check.key} = {r.actual} ({where}{ctx})")
        elif r.used_default:
            parts.append(f"{r.check.key} = {r.actual} (default, not set)")
        else:
            parts.append(f"{r.check.key}: {r.reason}")
    return "; ".join(parts)


def expected_of(f: Finding) -> str:
    return "; ".join(
        f"{r.check.key} {r.check.op.value} {r.check.value if r.check.value is not None else ''}"
        .strip()
        for r in f.results
    )


def to_markdown(report: AuditReport, show_pass: bool = True) -> str:
    counts = {s: sum(f.status == s for f in report.findings) for s in Status}
    lines = [
        f"# Configuration audit - {report.target}",
        "",
        f"Files: {', '.join(Path(p).name for p in report.files)}  ",
        f"Score: **{report.score:.0%}** ({counts[Status.PASS]} pass, {counts[Status.FAIL]} fail, "
        f"{counts[Status.NOT_SET]} not set, {counts[Status.ERROR]} error)",
        "",
    ]
    if report.warnings:
        lines += ["## Warnings", *[f"- {w}" for w in report.warnings], ""]
    lines += ["## Findings", "", "| Status | Rec | Title | Actual | Fix |", "|---|---|---|---|---|"]
    for f in report.findings:
        if f.status == Status.PASS and not show_pass:
            continue
        fix = f.rule.fix.replace("\n", "<br>") if f.status != Status.PASS else ""
        lines.append(f"| {ICON[f.status]} | {f.rule.rec} | {f.title} | "
                     f"{actual_of(f).replace('|', '/')} | `{fix}` |" if fix else
                     f"| {ICON[f.status]} | {f.rule.rec} | {f.title} | "
                     f"{actual_of(f).replace('|', '/')} | |")
    failing = [f for f in report.findings if f.status in (Status.FAIL, Status.NOT_SET)]
    if failing:
        lines += ["", "## Remediation details", ""]
        for f in failing:
            lines += [f"### {f.rule.rec} {f.title}", ""]
            if f.citation:
                lines.append(f"*{f.citation}*" + (f" - profiles: {', '.join(f.profiles)}"
                                                   if f.profiles else ""))
            if f.mapped:
                lines.append(f"Maps to: {', '.join(f.mapped)}")
            lines += ["", f"**Suggested fix** (`{f.rule.fix_file}`):", "```", f.rule.fix, "```"]
            if f.remediation:
                lines += ["", "<details><summary>Official remediation</summary>", "",
                          "```", f.remediation.strip(), "```", "</details>"]
            lines.append("")
    return "\n".join(lines)
