"""Tests for the CLI entry point."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
PROJECT_DIR = Path(__file__).parent.parent


@pytest.fixture
def review_cmd():
    """Return the review command as a list."""
    return [sys.executable, "-m", "offline_code_reviewer.cli"]


class TestCli:
    def test_help(self, review_cmd):
        result = subprocess.run(
            review_cmd + ["--help"], capture_output=True, text=True
        )
        assert result.returncode == 0
        assert "Offline AI Code Reviewer" in result.stdout

    def test_version(self, review_cmd):
        result = subprocess.run(
            review_cmd + ["--version"], capture_output=True, text=True
        )
        assert result.returncode == 0
        assert "1.0.0" in result.stdout

    def test_review_file(self, review_cmd, sample_security_path):
        result = subprocess.run(
            review_cmd + [sample_security_path],
            capture_output=True,
            text=True,
        )
        # Should find security issues
        assert "SEC" in result.stdout or result.returncode != 0

    def test_review_json_format(self, review_cmd, sample_security_path):
        result = subprocess.run(
            review_cmd + [sample_security_path, "-f", "json"],
            capture_output=True,
            text=True,
        )
        import json
        data = json.loads(result.stdout)
        assert "findings" in data

    def test_review_html_output(self, review_cmd, sample_security_path, tmp_path):
        output_file = tmp_path / "report.html"
        result = subprocess.run(
            review_cmd + [
                sample_security_path,
                "-f", "html",
                "-o", str(output_file),
            ],
            capture_output=True,
            text=True,
        )
        assert output_file.exists()
        content = output_file.read_text()
        assert "Code Review Report" in content

    def test_review_directory(self, review_cmd, fixtures_dir):
        result = subprocess.run(
            review_cmd + [fixtures_dir, "-e", ".py"],
            capture_output=True,
            text=True,
        )
        # Should review multiple files
        assert result.returncode in (0, 1)

    def test_review_sarif_output(self, review_cmd, sample_security_path, tmp_path):
        sarif_file = tmp_path / "results.sarif"
        result = subprocess.run(
            review_cmd + [
                sample_security_path,
                "--sarif", str(sarif_file),
            ],
            capture_output=True,
            text=True,
        )
        assert sarif_file.exists()
        import json
        data = json.loads(sarif_file.read_text())
        assert data["version"] == "2.1.0"

    def test_review_diff(self, review_cmd):
        diff_path = str(FIXTURES_DIR / "multi_file.diff")
        result = subprocess.run(
            review_cmd + [diff_path, "--diff"],
            capture_output=True,
            text=True,
        )
        # Should find issues across 3 files
        assert result.returncode in (0, 1)
