"""Report generators: JSON, HTML, SARIF, and plain text."""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from datetime import datetime, timezone

from offline_code_reviewer.models import Finding, ReviewStats
from offline_code_reviewer.rules import SUGGESTIONS, _html_escape

logger = logging.getLogger("offline_code_reviewer")


def report_json(findings: list[Finding], stats: ReviewStats) -> str:
    """Generate a JSON report."""
    err_count = sum(1 for f in findings if f.severity in ("critical", "high"))
    warn_count = sum(1 for f in findings if f.severity == "warning")
    info_count = sum(1 for f in findings if f.severity == "info")

    return json.dumps(
        {
            "summary": {
                "total_files": stats.files,
                "total_issues": len(findings),
                "by_severity": {
                    "error": err_count,
                    "warning": warn_count,
                    "info": info_count,
                },
            },
            "findings": sorted(
                [
                    {
                        "file": f.file,
                        "line": f.line,
                        "column": f.column,
                        "severity": f.severity,
                        "code": f.rule_id,
                        "message": f.rule_name,
                        "suggestion": SUGGESTIONS.get(
                            f.rule_id, "Review this issue and follow best practices."
                        ),
                    }
                    for f in findings
                ],
                key=lambda x: (
                    {"critical": 0, "high": 1, "warning": 2, "info": 3}.get(
                        x["severity"], 4
                    ),
                    x["file"],
                    x["line"],
                ),
            ),
        },
        indent=2,
    )


def report_txt(
    findings: list[Finding], stats: ReviewStats, use_color: bool = False
) -> str:
    """Generate a plain text report."""

    def _c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    if not findings:
        check = _c("1;32", "\u2713")
        return f"\n  {check} {stats.files} files reviewed. No issues found.\n"

    lines: list[str] = []
    severity_label = {"critical": "ERROR", "high": "ERROR", "warning": "WARNING", "info": "INFO"}
    color_map = {"ERROR": "1;31", "WARNING": "1;33", "INFO": "1;36"}

    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.file].append(f)

    for filepath, file_findings in sorted(by_file.items()):
        lines.append(f"Reviewing: {filepath}")
        for f in file_findings:
            sev = severity_label.get(f.severity, f.severity.upper())
            sev_str = _c(color_map.get(sev, "0"), sev)
            suggestion = SUGGESTIONS.get(
                f.rule_id, "Review this issue and follow best practices."
            )
            lines.append(
                f"  {sev_str} Line {f.line}: {f.rule_name} [{f.rule_id}]"
            )
            lines.append(f"           Suggestion: {suggestion}")
        lines.append("")

    err_count = sum(1 for f in findings if f.severity in ("critical", "high"))
    warn_count = sum(1 for f in findings if f.severity == "warning")
    style_count = sum(1 for f in findings if f.severity == "info")

    head = _c("1;37", "Summary:")
    lines.append(head)
    lines.append(f"  Files: {stats.files}")
    lines.append(f"  Total issues: {len(findings)}")
    lines.append(f"  Errors: {err_count}")
    lines.append(f"  Warnings: {warn_count}")
    lines.append(f"  Style: {style_count}")

    return "\n".join(lines)


def report_html(findings: list[Finding], stats: ReviewStats) -> str:
    """Generate an HTML report with proper escaping."""
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_file[f.file].append(f)

    files_html = ""
    for fp, ffs in sorted(by_file.items()):
        escaped_fp = _html_escape(fp)
        issues_html = ""
        for f in ffs:
            escaped_match = _html_escape(f.match[:50])
            escaped_rule_name = _html_escape(f.rule_name)
            escaped_rule_id = _html_escape(f.rule_id)
            issues_html += f"""<div class="issue">
                    [{escaped_rule_id}] {escaped_rule_name}
                    <div class="meta"><span class="tag tag-{f.severity}">{f.severity}</span> L{f.line} <span>{escaped_match}</span></div>
                </div>"""
        files_html += f'<div class="file"><h2>{escaped_fp}</h2>{issues_html}</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Code Review Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:#0a0a1a;color:#e0e0e0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:24px;min-height:100vh;overflow-x:hidden}}
.content{{position:relative;z-index:1}}
h1{{font-size:32px;margin-bottom:8px;font-weight:800;background:linear-gradient(135deg,#f1fa8c,#ff5555,#8be9fd,#ffb86c);background-size:300% 300%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;animation:gradientShift 4s ease infinite}}
@keyframes gradientShift{{0%{{background-position:0% 50%}}50%{{background-position:100% 50%}}100%{{background-position:0% 50%}}}}
.summary{{display:flex;gap:16px;margin:16px 0 24px;flex-wrap:wrap}}
.summary .box{{background:rgba(255,255,255,0.05);backdrop-filter:blur(12px);border:1px solid rgba(255,255,255,0.1);border-radius:16px;padding:20px 28px;text-align:center;flex:1;min-width:120px}}
.summary .box .num{{font-size:32px;font-weight:800;display:block}}
.summary .box .label{{font-size:11px;color:#6272a4;text-transform:uppercase;letter-spacing:1px}}
.critical .num{{color:#ff5555;text-shadow:0 0 20px rgba(255,85,85,0.5)}}
.high .num{{color:#ffb86c;text-shadow:0 0 20px rgba(255,184,108,0.5)}}
.warning .num{{color:#f1fa8c;text-shadow:0 0 20px rgba(241,250,140,0.5)}}
.info .num{{color:#8be9fd;text-shadow:0 0 20px rgba(139,233,253,0.5)}}
.file{{margin-bottom:20px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06);border-radius:12px;padding:16px}}
.file h2{{font-size:14px;color:#f8f8f2;margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid rgba(255,255,255,0.08);word-break:break-all}}
.issue{{background:rgba(255,255,255,0.03);padding:10px 14px;margin-bottom:6px;border-radius:8px;border:1px solid rgba(255,255,255,0.06);font-size:13px;transition:all 0.3s ease}}
.issue:hover{{background:rgba(255,255,255,0.06);border-color:rgba(255,255,255,0.15);transform:translateX(4px)}}
.issue .meta{{font-size:11px;color:#6272a4;display:flex;gap:12px;margin-top:4px;align-items:center}}
.tag{{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px}}
.tag-critical{{background:rgba(255,85,85,0.15);color:#ff5555}}
.tag-high{{background:rgba(255,184,108,0.15);color:#ffb86c}}
.tag-warning{{background:rgba(241,250,140,0.15);color:#f1fa8c}}
.tag-info{{background:rgba(139,233,253,0.15);color:#8be9fd}}
</style>
</head>
<body>
<div class="content">
<h1>Code Review Report</h1>
<div class="summary">
<div class="box critical"><span class="num">{stats.critical}</span><span class="label">Critical</span></div>
<div class="box high"><span class="num">{stats.issues - stats.critical}</span><span class="label">Issues</span></div>
<div class="box info"><span class="num">{stats.files}</span><span class="label">Files</span></div>
<div class="box info"><span class="num">{stats.lines}</span><span class="label">Lines</span></div>
</div>
{files_html}
</div>
</body>
</html>"""


def report_sarif(findings: list[Finding]) -> str:
    """Generate a SARIF (Static Analysis Results Interchange Format) report."""
    sarif: dict = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Offline AI Code Reviewer",
                        "informationUri": "https://github.com/AKUMA-creator-ng/Offline-AI-code-reviewer",
                        "rules": [],
                    }
                },
                "results": [],
            }
        ],
    }

    seen_rules: dict[str, dict] = {}
    for f in findings:
        if f.rule_id not in seen_rules:
            seen_rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_name,
                "shortDescription": {"text": f.rule_name},
                "fullDescription": {"text": f"{f.rule_id}: {f.rule_name}"},
                "defaultConfiguration": {
                    "level": "error" if f.severity in ("critical", "high") else "warning"
                },
                "properties": {"category": f.category, "severity": f.severity},
            }
        result = {
            "ruleId": f.rule_id,
            "message": {"text": f.match},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {
                            "startLine": f.line,
                            "startColumn": f.column + 1,
                        },
                    }
                }
            ],
            "properties": {"severity": f.severity},
        }
        sarif["runs"][0]["results"].append(result)

    sarif["runs"][0]["tool"]["driver"]["rules"] = list(seen_rules.values())
    return json.dumps(sarif, indent=2)
