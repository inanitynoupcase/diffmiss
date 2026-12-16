"""Canonical renderers for text CLI output, JSON (`diffmiss/v1`), review.md, and SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from typing import Any

from . import __version__
from .models import Report


def _escape_md_inline(text: str) -> str:
    return re.sub(r"[`*_<>|\[\]]", lambda m: f"\\{m.group(0)}", text)


def render_text(report: Report) -> str:
    lines = [
        f"diffmiss :: {report.repo} ({report.stamp.merge_base}..{report.stamp.head_rev}) "
        f"[{report.changed_files_count} changed files, {report.elapsed_ms:.1f} ms]",
        f"Policy: {report.policy.source} "
        f"(active={str(report.policy.active).lower()}) | "
        f"Complete: {str(report.complete).lower()}",
    ]
    if report.incomplete_reasons:
        for reason in report.incomplete_reasons:
            lines.append(f"  [INCOMPLETE] {reason}")
    if report.blind_spots.skipped_reason:
        lines.append(f"  [3WAY_BLIND_SPOT skipped: {report.blind_spots.skipped_reason}]")
    if report.hint:
        lines.append(f"  {report.hint}")

    if report.findings:
        lines.append("")
        for f in report.findings:
            blast = f" [blast={f.blast_radius}]" if f.blast_radius else ""
            lines.append(
                f"[{f.severity.upper()}:{f.rule_id}] {f.file}:{f.line} ({f.symbol}){blast} — {f.title}"
            )
            lines.append(f"  Detail: {f.message}")
            lines.append(f"  Fix:    {f.remedy}")
    else:
        lines.append("Findings: 0")

    lines.append("")
    lines.append(f"Stamp [{report.stamp.digest}]: {report.stamp.summary}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_review_md(report: Report, *, max_chars: int = 24000) -> str:
    lines = [
        f"## diffmiss report: `{report.repo}` (`{report.stamp.merge_base}..{report.stamp.head_rev}`)",
        "",
        f"- **Audit Stamp:** `{report.stamp.digest}` — {report.stamp.summary}",
        f"- **Policy:** `{report.policy.source}` (`active={str(report.policy.active).lower()}`)",
    ]
    if report.incomplete_reasons:
        lines.append("- **Incomplete reasons:**")
        for r in report.incomplete_reasons:
            lines.append(f"  - {_escape_md_inline(r)}")
    if report.hint:
        lines.append(f"- **Note:** {_escape_md_inline(report.hint)}")

    lines.append("")
    if not report.findings:
        lines.append(
            "No off-diff omissions, weakened tests, silent fallbacks, or fence breaches flagged."
        )
    else:
        lines.append(f"### Findings ({len(report.findings)}, sorted by severity and blast radius)")
        lines.append("")
        for idx, f in enumerate(report.findings, 1):
            blast = f" | blast={f.blast_radius}" if f.blast_radius else ""
            sym_esc = _escape_md_inline(f.symbol)
            title_esc = _escape_md_inline(f.title)
            lines.append(
                f"{idx}. **`[{f.severity.upper()}:{f.rule_id}]`** "
                f"`{f.file}:{f.line}` (`{sym_esc}`{blast}) — {title_esc}"
            )
            lines.append(f"   - {_escape_md_inline(f.message)}")
            lines.append(f"   - Action: {_escape_md_inline(f.remedy)}")

    out = "\n".join(lines) + "\n"
    if len(out) > max_chars:
        suffix = "\n\n*(truncated to max_chars)*\n"
        out = out[: max(0, max_chars - len(suffix))] + suffix
    return out


def render_sarif(report: Report) -> str:
    sev_to_sarif = {"breach": "error", "review": "warning", "info": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sev_to_sarif.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Fix: {f.remedy}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "confidence": f.confidence,
                    "blastRadius": f.blast_radius,
                    "symbol": f.symbol,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "diffmiss",
                        "version": __version__,
                        "informationUri": "https://github.com/inanitynoupcase/diffmiss",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
                "properties": {
                    "complete": report.complete,
                    "stamp": report.stamp.digest,
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
