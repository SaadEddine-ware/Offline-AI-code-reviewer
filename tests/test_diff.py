"""Tests for diff review — validates the critical multi-file diff fix."""

from __future__ import annotations

from offline_code_reviewer.reviewer import CodeReviewer


class TestDiffReview:
    """Test that multi-file diffs are reviewed completely."""

    def test_multi_file_diff_reviews_all_files(self, multi_file_diff):
        """CRITICAL: Previously only the last file was reviewed."""
        reviewer = CodeReviewer()
        findings = reviewer.review_diff(multi_file_diff)

        files_found = set(f.file for f in findings)
        assert len(files_found) == 3, (
            f"Expected findings from 3 files, got {len(files_found)}: {files_found}"
        )
        assert "app.py" in files_found
        assert "utils.py" in files_found
        assert "config.py" in files_found

    def test_diff_finds_security_issues(self, multi_file_diff):
        reviewer = CodeReviewer()
        findings = reviewer.review_diff(multi_file_diff)

        security = [f for f in findings if f.category == "security"]
        assert len(security) >= 3, "Should find password, eval, and API_KEY"

    def test_diff_finds_eval_in_utils(self, multi_file_diff):
        reviewer = CodeReviewer()
        findings = reviewer.review_diff(multi_file_diff)

        utils_findings = [f for f in findings if "utils.py" in f.file]
        eval_findings = [f for f in utils_findings if f.rule_id == "SEC003"]
        assert len(eval_findings) >= 1, "Should find eval() in utils.py"

    def test_single_file_diff(self):
        diff = """diff --git a/test.py b/test.py
--- a/test.py
+++ b/test.py
@@ -1,3 +1,6 @@
 import os
+
+password = "secret"
+
 def main():
"""
        reviewer = CodeReviewer()
        findings = reviewer.review_diff(diff)
        assert len(findings) > 0
        assert all("test.py" in f.file for f in findings)

    def test_empty_diff(self):
        reviewer = CodeReviewer()
        findings = reviewer.review_diff("")
        assert findings == []

    def test_diff_with_no_additions(self):
        diff = """diff --git a/test.py b/test.py
--- a/test.py
+++ b/test.py
@@ -1,3 +1,3 @@
-import old
+import new
 def main():
"""
        reviewer = CodeReviewer()
        findings = reviewer.review_diff(diff)
        # import new shouldn't trigger security rules
        security = [f for f in findings if f.category == "security"]
        assert len(security) == 0
