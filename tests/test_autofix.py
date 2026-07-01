"""Tests for the autofix engine."""

from __future__ import annotations

from pathlib import Path

from offline_code_reviewer.autofix import autofix
from offline_code_reviewer.models import Finding
from offline_code_reviewer.reviewer import CodeReviewer


class TestAutofix:
    """Test autofix with backup and atomic writes."""

    def test_autofix_creates_backup(self, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text("x = 1;  \ny = 2;  \n")

        reviewer = CodeReviewer()
        findings = reviewer.review_file(str(test_file))

        result = autofix(str(test_file), findings)

        backup = test_file.with_suffix(".py.bak")
        assert backup.exists(), "Backup file should be created"
        assert backup.read_text() == "x = 1;  \ny = 2;  \n"

    def test_autofix_removes_semicolons(self, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text("pass;\n")

        reviewer = CodeReviewer()
        findings = reviewer.review_file(str(test_file))
        semicolon_findings = [f for f in findings if f.rule_id == "STY003"]

        if semicolon_findings:
            result = autofix(str(test_file), semicolon_findings)
            content = test_file.read_text()
            assert "pass;" not in content
            assert result.fixed >= 1

    def test_autofix_trims_trailing_whitespace(self, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text("x = 1   \n")

        reviewer = CodeReviewer()
        findings = reviewer.review_file(str(test_file))
        trailing_ws = [f for f in findings if f.rule_id == "STY006"]

        if trailing_ws:
            result = autofix(str(test_file), trailing_ws)
            content = test_file.read_text()
            assert content == "x = 1\n"

    def test_autofix_no_changes_needed(self, tmp_path):
        test_file = tmp_path / "clean.py"
        test_file.write_text("x = 1\ny = 2\n")

        finding = Finding(
            file=str(test_file),
            line=1,
            column=0,
            severity="info",
            category="style",
            rule_id="STY999",
            rule_name="Non-existent rule",
            match="nothing",
        )

        result = autofix(str(test_file), [finding])
        assert result.fixed == 0

    def test_autofix_atomic_write(self, tmp_path):
        """Verify that temp files are cleaned up after write."""
        test_file = tmp_path / "test.py"
        test_file.write_text("x = 1;  \n")

        reviewer = CodeReviewer()
        findings = reviewer.review_file(str(test_file))

        result = autofix(str(test_file), findings)

        # No .tmp files should remain
        tmp_files = list(tmp_path.glob("*.tmp"))
        assert len(tmp_files) == 0, f"Temp files left behind: {tmp_files}"

    def test_autofix_nonexistent_file(self):
        result = autofix("/nonexistent/file.py", [])
        assert result.fixed == 0
        assert result.skipped == 1
