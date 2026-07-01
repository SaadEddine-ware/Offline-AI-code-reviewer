"""Tests for the core code reviewer."""

from __future__ import annotations

from offline_code_reviewer.reviewer import CodeReviewer


class TestReviewFile:
    """Test single-file review."""

    def test_review_security_file(self, sample_security_path):
        reviewer = CodeReviewer()
        findings = reviewer.review_file(sample_security_path)
        assert len(findings) > 0
        security = [f for f in findings if f.category == "security"]
        assert len(security) >= 3, "Should find hardcoded secrets, eval, shell=True"

    def test_review_human_file(self, sample_human_path):
        reviewer = CodeReviewer()
        findings = reviewer.review_file(sample_human_path)
        # Should find bare excepts, self-assignment, etc.
        bug_findings = [f for f in findings if f.category == "bugs"]
        assert len(bug_findings) >= 2

    def test_review_nonexistent_file(self):
        reviewer = CodeReviewer()
        findings = reviewer.review_file("/nonexistent/file.py")
        assert findings == []

    def test_review_directory(self, fixtures_dir):
        reviewer = CodeReviewer()
        findings = reviewer.review_dir(fixtures_dir, extensions={".py"})
        assert len(findings) > 0
        assert reviewer.stats.files >= 3

    def test_review_with_verbose(self, sample_security_path, caplog):
        import logging
        reviewer = CodeReviewer(verbose=True)
        with caplog.at_level(logging.DEBUG):
            reviewer.review_file(sample_security_path)
        # Should not crash with verbose mode

    def test_stats_tracking(self, sample_security_path):
        reviewer = CodeReviewer()
        reviewer.review_file(sample_security_path)
        assert reviewer.stats.files == 1
        assert reviewer.stats.lines > 0
        assert reviewer.stats.issues > 0

    def test_binary_file_skipped(self, tmp_path):
        binary_file = tmp_path / "binary.bin"
        binary_file.write_bytes(b"\x00\x01\x02\x03" + b"\x00" * 100)
        reviewer = CodeReviewer()
        findings = reviewer.review_file(str(binary_file))
        assert findings == []

    def test_review_file_returns_findings(self, sample_security_path):
        reviewer = CodeReviewer()
        findings = reviewer.review_file(sample_security_path)
        for f in findings:
            assert f.file
            assert f.line > 0
            assert f.severity in ("critical", "high", "warning", "info")
            assert f.rule_id
