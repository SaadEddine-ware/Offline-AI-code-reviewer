"""Data models for code review results."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """A single code review finding."""

    file: str
    line: int
    column: int
    severity: str  # "critical", "high", "warning", "info"
    category: str  # "security", "bugs", "performance", "style", "llm", "async"
    rule_id: str
    rule_name: str
    match: str
    snippet: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "severity": self.severity,
            "category": self.category,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "match": self.match,
            "snippet": self.snippet,
        }


@dataclass
class ReviewStats:
    """Aggregated statistics for a review run."""

    files: int = 0
    lines: int = 0
    issues: int = 0
    critical: int = 0


@dataclass
class FixResult:
    """Result of an autofix operation."""

    fixed: int = 0
    skipped: int = 0
    details: list[str] = field(default_factory=list)
