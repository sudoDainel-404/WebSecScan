"""Aggregates findings into a console summary, a JSON file, and an HTML report."""

import html
import json
from datetime import datetime, timezone
from typing import List

from config import SEVERITY_ORDER
from modules.finding import Finding
from utils.colors import bold, grey, severity as color_severity


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: f.sort_key())


def print_console_report(target: str, findings: List[Finding]) -> None:
    findings = sort_findings(findings)
    counts = {lvl: 0 for lvl in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(bold(f"\n=== WebSecScan report for {target} ==="))
    summary = "  ".join(
        color_severity(lvl, f"{lvl.upper()}: {counts.get(lvl, 0)}")
        for lvl in ("critical", "high", "medium", "low", "info")
    )
    print(summary)
    print(grey("-" * 70))

    if not findings:
        print(grey("No issues found by the checks performed."))
        return

    for f in findings:
        print(color_severity(f.severity, f"[{f.severity.upper()}] {f.title}"))
        print(f"    module   : {f.module}")
        if f.url:
            print(f"    url      : {f.url}")
        print(f"    detail   : {f.detail}")
        if f.evidence:
            print(f"    evidence : {f.evidence}")
        if f.recommendation:
            print(f"    fix      : {f.recommendation}")
        print()


def write_json_report(target: str, findings: List[Finding], path: str) -> None:
    findings = sort_findings(findings)
    data = {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "finding_count": len(findings),
        "findings": [
            {
                "module": f.module,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "evidence": f.evidence,
                "recommendation": f.recommendation,
                "url": f.url,
            }
            for f in findings
        ],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


_SEVERITY_BADGE_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309",
    "low": "#1d4ed8", "info": "#374151",
}

_HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WebSecScan report - {target}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0b1021; color:#e5e7eb; margin:0; padding:2rem; }}
  h1 {{ font-size: 1.4rem; }}
  .meta {{ color:#9ca3af; margin-bottom:1.5rem; }}
  .summary {{ display:flex; gap:.5rem; margin-bottom:1.5rem; flex-wrap:wrap; }}
  .badge {{ padding:.25rem .6rem; border-radius:999px; font-size:.85rem; font-weight:600; color:#fff; }}
  .finding {{ background:#111827; border-left:4px solid #374151; border-radius:6px; padding:1rem 1.2rem; margin-bottom:.9rem; }}
  .finding.critical, .finding.high {{ border-left-color:#dc2626; }}
  .finding.medium {{ border-left-color:#d97706; }}
  .finding.low {{ border-left-color:#2563eb; }}
  .finding.info {{ border-left-color:#6b7280; }}
  .ftitle {{ font-weight:700; margin-bottom:.35rem; }}
  .frow {{ font-size:.92rem; color:#d1d5db; margin:.15rem 0; }}
  .frow b {{ color:#9ca3af; font-weight:600; }}
  code {{ background:#1f2937; padding:.1rem .35rem; border-radius:4px; }}
</style>
</head>
<body>
  <h1>WebSecScan report</h1>
  <div class="meta">Target: <code>{target}</code> &middot; Generated: {generated_at}</div>
  <div class="summary">{summary_badges}</div>
  {findings_html}
</body>
</html>
"""


def write_html_report(target: str, findings: List[Finding], path: str) -> None:
    findings = sort_findings(findings)
    counts = {lvl: 0 for lvl in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    badges = "".join(
        f'<span class="badge" style="background:{_SEVERITY_BADGE_COLOR[lvl]}">'
        f'{lvl.upper()}: {counts.get(lvl, 0)}</span>'
        for lvl in ("critical", "high", "medium", "low", "info")
    )

    blocks = []
    if not findings:
        blocks.append('<div class="finding info"><div class="ftitle">No issues found by the checks performed.</div></div>')
    for f in findings:
        rows = [f'<div class="frow"><b>module:</b> {html.escape(f.module)}</div>']
        if f.url:
            rows.append(f'<div class="frow"><b>url:</b> {html.escape(f.url)}</div>')
        rows.append(f'<div class="frow"><b>detail:</b> {html.escape(f.detail)}</div>')
        if f.evidence:
            rows.append(f'<div class="frow"><b>evidence:</b> <code>{html.escape(f.evidence)}</code></div>')
        if f.recommendation:
            rows.append(f'<div class="frow"><b>fix:</b> {html.escape(f.recommendation)}</div>')
        blocks.append(
            f'<div class="finding {f.severity}">'
            f'<div class="ftitle">[{f.severity.upper()}] {html.escape(f.title)}</div>'
            + "".join(rows) + "</div>"
        )

    html_out = _HTML_TEMPLATE.format(
        target=html.escape(target),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        summary_badges=badges,
        findings_html="\n".join(blocks),
    )
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_out)
