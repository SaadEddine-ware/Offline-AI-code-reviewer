"""Offline AI Code Reviewer — fully offline static code analysis."""

__version__ = "1.0.0"
__author__ = "AKUMA-creator-ng"

from offline_code_reviewer.models import Finding, ReviewStats, FixResult
from offline_code_reviewer.reviewer import CodeReviewer

__all__ = ["CodeReviewer", "Finding", "ReviewStats", "FixResult"]
