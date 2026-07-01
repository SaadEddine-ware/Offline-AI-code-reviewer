"""Autofix engine with backup and atomic writes."""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
from collections import defaultdict
from pathlib import Path

from offline_code_reviewer.models import Finding, FixResult

logger = logging.getLogger("offline_code_reviewer")


def autofix(path: str, findings: list[Finding]) -> FixResult:
    """Auto-fix trivial issues with backup and atomic writes.

    Creates a .bak backup before modifying. Writes to a temp file then
    uses os.replace() for atomicity. Restores from backup on failure.
    """
    fixes = FixResult()

    try:
        content = Path(path).read_text(encoding="utf-8", errors="ignore")
    except (OSError, IOError) as exc:
        logger.warning("Cannot read %s: %s", path, exc)
        fixes.skipped += 1
        return fixes

    original_content = content
    lines = content.split("\n")
    findings_in_file = [f for f in findings if f.file == path]

    by_line: dict[int, list[Finding]] = defaultdict(list)
    for f in findings_in_file:
        by_line[f.line].append(f)

    for line_num, line_findings in sorted(by_line.items(), reverse=True):
        idx = line_num - 1
        if idx >= len(lines):
            fixes.skipped += len(line_findings)
            continue

        original = lines[idx]
        modified = original.rstrip()
        if modified != original:
            lines[idx] = modified
            fixes.fixed += 1
            fixes.details.append(f"  L{line_num}: trimmed trailing whitespace")

        for f in line_findings:
            if f.rule_id == "STY003":
                lines[idx] = lines[idx].rstrip(";")
                fixes.fixed += 1
                fixes.details.append(f"  L{line_num}: removed semicolon")

    new_content = "\n".join(lines)
    if new_content == original_content:
        return fixes

    # Create backup
    backup_path = Path(path).with_suffix(Path(path).suffix + ".bak")
    try:
        shutil.copy2(path, backup_path)
        fixes.details.append(f"  Backup created: {backup_path}")
    except (OSError, IOError) as exc:
        logger.warning("Cannot create backup %s: %s", backup_path, exc)
        fixes.skipped += 1
        return fixes

    # Atomic write: temp file + os.replace()
    try:
        fd, tmp_path = tempfile.mkstemp(
            dir=str(Path(path).parent), suffix=".tmp"
        )
        try:
            os.write(fd, new_content.encode("utf-8"))
            os.close(fd)
            os.replace(tmp_path, path)
            fixes.details.append(f"  Saved changes to {path}")
        except Exception:
            # Clean up temp file on failure
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            # Restore from backup
            try:
                shutil.copy2(backup_path, path)
                fixes.details.append(f"  Restored from backup: {backup_path}")
            except (OSError, IOError):
                fixes.details.append(f"  WARNING: Could not restore from backup!")
            raise
    except (OSError, IOError) as exc:
        logger.error("Failed to write %s: %s", path, exc)
        fixes.skipped += 1

    return fixes
