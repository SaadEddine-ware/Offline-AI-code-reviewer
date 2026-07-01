"""Command-line interface for offline-code-reviewer."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from offline_code_reviewer import __version__
from offline_code_reviewer.autofix import autofix
from offline_code_reviewer.reporters import report_html, report_json, report_sarif, report_txt
from offline_code_reviewer.reviewer import CodeReviewer


def main(argv: list[str] | None = None) -> int:
    """Main entry point for the `review` CLI command."""
    parser = argparse.ArgumentParser(
        prog="review",
        description="Offline AI Code Reviewer — fully offline static code analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  review main.py                   Review a single file
  review .                         Review entire project
  review --diff patch.diff         Review a git diff
  review . -f html -o report.html  Generate HTML report
  review . --autofix               Auto-fix trivial issues
  review . --sarif results.sarif   Output SARIF for CI integration
""",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File, directory, or diff file to review (default: current directory)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument(
        "-f",
        "--format",
        choices=["json", "html", "txt"],
        help="Output format (default: txt if TTY, html if writing to file)",
    )
    parser.add_argument("-o", "--output", help="Output file (default: stdout)")
    parser.add_argument(
        "-e",
        "--extensions",
        nargs="*",
        help="File extensions to review (e.g. .py .js)",
    )
    parser.add_argument("--diff", action="store_true", help="Input is a git diff")
    parser.add_argument(
        "--parallel", action="store_true", help="Review files in parallel"
    )
    parser.add_argument(
        "--autofix",
        action="store_true",
        help="Auto-fix trivial issues (trailing whitespace, semicolons)",
    )
    parser.add_argument("--sarif", help="Output SARIF report to file")
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=500,
        help="Maximum file size in KB to review (default: 500)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args(argv)

    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format="%(message)s",
        stream=sys.stderr,
    )

    # Determine output format
    if args.format is None:
        args.format = "html" if args.output or not sys.stdout.isatty() else "txt"

    reviewer = CodeReviewer(verbose=args.verbose, parallel=args.parallel)
    findings = []

    if args.diff:
        try:
            diff_content = Path(args.target).read_text(encoding="utf-8", errors="ignore")
        except (OSError, IOError) as exc:
            print(f"[!] Cannot read diff file: {exc}", file=sys.stderr)
            return 1
        findings = reviewer.review_diff(diff_content)
    elif Path(args.target).is_dir():
        exts = set(args.extensions) if args.extensions else None
        findings = reviewer.review_dir(args.target, exts)
    else:
        findings = reviewer.review_file(args.target)

    # Autofix
    if args.autofix and findings:
        fixed_files = set(f.file for f in findings)
        total_fixes = {"fixed": 0, "details": []}
        for fp in sorted(fixed_files):
            fix = autofix(fp, findings)
            total_fixes["fixed"] += fix.fixed
            total_fixes["details"].extend(fix.details)
        if total_fixes["details"]:
            print(f"[✓] Autofix applied {total_fixes['fixed']} fixes:")
            for d in total_fixes["details"]:
                print(d)

    # SARIF output
    if args.sarif:
        sarif_output = report_sarif(findings)
        Path(args.sarif).write_text(sarif_output, encoding="utf-8")
        print(f"[✓] SARIF report saved to {args.sarif}", file=sys.stderr)

    # Main output
    if args.format == "json":
        output = report_json(findings, reviewer.stats)
    elif args.format == "html":
        output = report_html(findings, reviewer.stats)
    else:
        use_color = sys.stdout.isatty() and not args.output
        output = report_txt(findings, reviewer.stats, use_color=use_color)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"[✓] Report saved to {args.output}", file=sys.stderr)
    else:
        print(output)

    return 1 if reviewer.stats.critical > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
