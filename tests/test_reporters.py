"""Tests for report generators."""

from __future__ import annotations

import json

from offline_code_reviewer.models import Finding, ReviewStats
from offline_code_reviewer.reporters import report_html, report_json, report_sarif, report_txt


def _make_finding(**kwargs) -> Finding:
    defaults = {
        "file": "test.py",
        "line": 1,
        "column": 0,
        "severity": "warning",
        "category": "style",
        "rule_id": "STY001",
        "rule_name": "Test rule",
        "match": "test match",
    }
    defaults.update(kwargs)
    return Finding(**defaults)


def _make_stats(**kwargs) -> ReviewStats:
    defaults = {"files": 1, "lines": 100, "issues": 5, "critical": 1}
    defaults.update(kwargs)
    return ReviewStats(**defaults)


class TestReportJson:
    def test_json_is_valid(self):
        findings = [_make_finding()]
        stats = _make_stats()
        output = report_json(findings, stats)
        data = json.loads(output)
        assert "summary" in data
        assert "findings" in data

    def test_json_empty_findings(self):
        output = report_json([], _make_stats(issues=0, critical=0))
        data = json.loads(output)
        assert data["summary"]["total_issues"] == 0

    def test_json_severity_sorting(self):
        findings = [
            _make_finding(severity="info", rule_id="STY001"),
            _make_finding(severity="critical", rule_id="SEC001"),
            _make_finding(severity="warning", rule_id="PERF001"),
        ]
        output = report_json(findings, _make_stats())
        data = json.loads(output)
        severities = [f["severity"] for f in data["findings"]]
        assert severities == ["critical", "warning", "info"]


class TestReportHtml:
    def test_html_escapes_filenames(self):
        finding = _make_finding(file='<script>alert("xss")</script>')
        output = report_html([finding], _make_stats())
        assert "<script>" not in output
        assert "&lt;script&gt;" in output

    def test_html_escapes_match_text(self):
        finding = _make_finding(match='<img src=x onerror=alert(1)>')
        output = report_html([finding], _make_stats())
        assert "<img" not in output

    def test_html_empty_findings(self):
        output = report_html([], _make_stats(issues=0, critical=0))
        assert "Code Review Report" in output

    def test_html_contains_severity_tags(self):
        finding = _make_finding(severity="critical")
        output = report_html([finding], _make_stats())
        assert "tag-critical" in output


class TestReportTxt:
    def test_txt_empty(self):
        output = report_txt([], _make_stats(issues=0, critical=0))
        assert "No issues found" in output

    def test_txt_contains_findings(self):
        finding = _make_finding()
        output = report_txt([finding], _make_stats())
        assert "STY001" in output
        assert "Test rule" in output


class TestReportSarif:
    def test_sarif_valid_json(self):
        findings = [_make_finding()]
        output = report_sarif(findings)
        data = json.loads(output)
        assert data["version"] == "2.1.0"

    def test_sarif_groups_rules(self):
        findings = [
            _make_finding(rule_id="SEC001", rule_name="Secret"),
            _make_finding(rule_id="SEC001", rule_name="Secret"),
        ]
        output = report_sarif(findings)
        data = json.loads(output)
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 1
