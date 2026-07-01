"""Core code review engine."""

from __future__ import annotations

import logging
import os
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Optional

from offline_code_reviewer.ast_analysis import analyze_ast, _get_snippet
from offline_code_reviewer.models import Finding, ReviewStats
from offline_code_reviewer.rules import COMPILED_RULES, _html_escape

logger = logging.getLogger("offline_code_reviewer")

# Severity classification by category
_SEVERITY_MAP = {
    "security": "critical",
    "bugs": "high",
    "performance": "warning",
    "style": "info",
    "llm": "info",
    "async": "warning",
}

# Files to skip during directory review
_SKIP_DIRS = frozenset({
    "__pycache__", "node_modules", "venv", ".git", ".venv",
    "dist", "build", ".tox", ".eggs", ".mypy_cache", ".pytest_cache",
})

_DEFAULT_EXTENSIONS = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".rb", ".php",
    ".go", ".rs", ".java", ".cs", ".swift",
})


class CodeReviewer:
    """Static code review engine with regex + AST analysis."""

    def __init__(self, verbose: bool = False, parallel: bool = False) -> None:
        self.verbose = verbose
        self.parallel = parallel
        self.findings: list[Finding] = []
        self.stats = ReviewStats()

    # ------------------------------------------------------------------ #
    # File review                                                         #
    # ------------------------------------------------------------------ #

    def review_file(self, path: str) -> list[Finding]:
        """Review a single file for code quality issues."""
        p = Path(path)
        if not p.exists():
            self._log(f"  [!] File not found: {p}")
            return []
        if not p.is_file():
            self._log(f"  [!] Not a file: {p}")
            return []

        # Reject binary files
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except (OSError, IOError) as exc:
            self._log(f"  [!] Cannot read {p}: {exc}")
            return []

        if "\x00" in content[:8192]:
            self._log(f"  [!] Skipping binary file: {p}")
            return []

        self.stats.files += 1
        lines = content.split("\n")
        self.stats.lines += len(lines)
        findings: list[Finding] = []

        # Regex-based rules (using pre-compiled patterns)
        for category, rules in COMPILED_RULES.items():
            for rule in rules:
                exclude = rule.get("exclude", "")
                if exclude and re.search(exclude, content, re.MULTILINE):
                    continue
                try:
                    for m in rule["compiled"].finditer(content):
                        line_num = content[: m.start()].count("\n") + 1
                        severity = _SEVERITY_MAP.get(category, "info")
                        findings.append(
                            Finding(
                                file=str(p),
                                line=line_num,
                                column=m.start() - content.rfind("\n", 0, m.start()),
                                severity=severity,
                                category=category,
                                rule_id=rule["id"],
                                rule_name=rule["name"],
                                match=m.group().strip()[:80],
                                snippet=_get_snippet(lines, line_num),
                            )
                        )
                        self.stats.issues += 1
                        if severity == "critical":
                            self.stats.critical += 1
                except re.error as exc:
                    self._log(f"    [!] Regex error in {rule['id']}: {exc}")

        # AST analysis for Python files
        if p.suffix == ".py":
            try:
                ast_findings = analyze_ast(content, str(p), lines)
                for f in ast_findings:
                    self.stats.issues += 1
                    if f.severity == "critical":
                        self.stats.critical += 1
                findings.extend(ast_findings)
            except SyntaxError:
                pass  # Already handled inside analyze_ast

        self.findings.extend(findings)
        return findings

    # ------------------------------------------------------------------ #
    # Directory review                                                    #
    # ------------------------------------------------------------------ #

    def review_dir(
        self, path: str, extensions: Optional[set[str]] = None
    ) -> list[Finding]:
        """Review all matching files in a directory tree."""
        if extensions is None:
            extensions = set(_DEFAULT_EXTENSIONS)

        files = []
        for f in Path(path).rglob("*"):
            if f.suffix in extensions and not any(p.startswith(".") for p in f.parts):
                if not any(p in _SKIP_DIRS for p in f.parts):
                    files.append(f)

        all_findings: list[Finding] = []

        if self.parallel and len(files) > 1:
            with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
                fut_to_f = {pool.submit(self.review_file, str(f)): f for f in files}
                for fut in as_completed(fut_to_f):
                    f = fut_to_f[fut]
                    self._log(f"  Reviewed {f}")
                    try:
                        all_findings.extend(fut.result())
                    except Exception as exc:
                        self._log(f"  [!] Error reviewing {f}: {exc}")
        else:
            for f in files:
                self._log(f"  Reviewing {f}...")
                all_findings.extend(self.review_file(str(f)))

        return all_findings

    # ------------------------------------------------------------------ #
    # Diff review (BUG FIX: previously only last file was reviewed)       #
    # ------------------------------------------------------------------ #

    def review_diff(self, diff_text: str, repo_path: str = ".") -> list[Finding]:
        """Review a unified diff, checking ALL files in the diff."""
        # Parse diff into per-file line lists
        file_lines: dict[str, list[tuple[int, str]]] = {}
        current_file: str | None = None
        current_line = 0
        in_hunk = False

        for line in diff_text.split("\n"):
            if line.startswith("+++ b/"):
                current_file = line[6:]
                in_hunk = False
            elif line.startswith("@@"):
                in_hunk = True
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        old_info = parts[1]
                        current_line = int(old_info.split(",")[0].lstrip("-"))
                    except (ValueError, IndexError):
                        current_line = 0
            elif in_hunk and current_file:
                if line.startswith("+") and not line.startswith("+++"):
                    if current_file not in file_lines:
                        file_lines[current_file] = []
                    file_lines[current_file].append((current_line, line[1:]))
                    current_line += 1
                elif line.startswith(" "):
                    current_line += 1
                # Lines starting with '-' are removed — skip line number increment

        # Scan ALL files' added lines
        findings: list[Finding] = []
        for filename, added_lines in file_lines.items():
            for line_num, content in added_lines:
                if not content.strip():
                    continue
                for category, rules in COMPILED_RULES.items():
                    for rule in rules:
                        try:
                            m = rule["compiled"].search(content)
                            if m:
                                severity = _SEVERITY_MAP.get(category, "info")
                                findings.append(
                                    Finding(
                                        file=filename,
                                        line=line_num,
                                        column=m.start(),
                                        severity=severity,
                                        category=category,
                                        rule_id=rule["id"],
                                        rule_name=rule["name"],
                                        match=m.group().strip()[:80],
                                        snippet=content.strip()[:100],
                                    )
                                )
                                self.stats.issues += 1
                        except re.error:
                            pass
        return findings

    # ------------------------------------------------------------------ #
    # Utilities                                                           #
    # ------------------------------------------------------------------ #

    def _log(self, msg: str) -> None:
        if self.verbose:
            logger.debug(msg)
