"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_ai_code():
    """AI-like Python code sample."""
    return (FIXTURES_DIR / "sample.py").read_text()


@pytest.fixture
def sample_human_code():
    """Human-like messy Python code sample."""
    return (FIXTURES_DIR / "sample_human.py").read_text()


@pytest.fixture
def sample_security_code():
    """Python code with security issues."""
    return (FIXTURES_DIR / "sample_security.py").read_text()


@pytest.fixture
def multi_file_diff():
    """Multi-file unified diff."""
    return (FIXTURES_DIR / "multi_file.diff").read_text()


@pytest.fixture
def sample_ai_path():
    """Path to AI-like code sample."""
    return str(FIXTURES_DIR / "sample.py")


@pytest.fixture
def sample_human_path():
    """Path to human-like code sample."""
    return str(FIXTURES_DIR / "sample_human.py")


@pytest.fixture
def sample_security_path():
    """Path to security issues sample."""
    return str(FIXTURES_DIR / "sample_security.py")


@pytest.fixture
def fixtures_dir():
    """Path to fixtures directory."""
    return str(FIXTURES_DIR)
