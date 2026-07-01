"""AST-based code analysis for Python files."""

from __future__ import annotations

import ast
import logging
from typing import Any

from offline_code_reviewer.models import Finding

logger = logging.getLogger("offline_code_reviewer")


def analyze_ast(content: str, path: str, lines: list[str]) -> list[Finding]:
    """Run AST-based analysis on Python source code.

    Checks for: imports inside functions/classes, deep nesting, long functions.
    """
    findings: list[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        findings.append(
            Finding(
                file=path,
                line=1,
                column=0,
                severity="critical",
                category="bugs",
                rule_id="AST001",
                rule_name="Syntax error",
                match="File contains syntax errors",
                snippet=lines[0] if lines else "",
            )
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.Import, ast.ImportFrom)):
                    findings.append(
                        Finding(
                            file=path,
                            line=child.lineno,
                            column=child.col_offset,
                            severity="warning",
                            category="style",
                            rule_id="AST002",
                            rule_name="Import inside function/class",
                            match=f"import inside {node.name}",
                            snippet=_get_snippet(lines, child.lineno),
                        )
                    )

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_line = node.end_lineno or node.lineno
            func_length = end_line - node.lineno
            if func_length > 50:
                findings.append(
                    Finding(
                        file=path,
                        line=node.lineno,
                        column=node.col_offset,
                        severity="warning",
                        category="style",
                        rule_id="AST004",
                        rule_name="Function too long (>50 lines)",
                        match=f"{node.name} is {func_length} lines",
                        snippet=_get_snippet(lines, node.lineno),
                    )
                )

            depth = _nesting_depth(node)
            if depth > 4:
                findings.append(
                    Finding(
                        file=path,
                        line=node.lineno,
                        column=node.col_offset,
                        severity="warning",
                        category="style",
                        rule_id="AST003",
                        rule_name="Deep nesting (>4 levels)",
                        match=f"nesting depth {depth} in {node.name}",
                        snippet=_get_snippet(lines, node.lineno),
                    )
                )

    return findings


def _nesting_depth(node: ast.AST, depth: int = 0) -> int:
    """Calculate maximum nesting depth of control flow statements."""
    max_depth = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(
            child,
            (ast.For, ast.While, ast.If, ast.Try, ast.With, ast.AsyncFor, ast.AsyncWith),
        ):
            child_depth = _nesting_depth(child, depth + 1)
            max_depth = max(max_depth, child_depth)
    return max_depth


def _get_snippet(lines: list[str], line_num: int, context: int = 2) -> str:
    """Get a code snippet around a given line number."""
    start = max(0, line_num - context - 1)
    end = min(len(lines), line_num + context)
    return "\n".join(lines[start:end])
