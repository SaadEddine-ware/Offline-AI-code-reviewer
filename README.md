<p align="center">
  <img src="./assets/offline-ai-code-reviewer-banner.svg" alt="Offline AI Code Reviewer: local static analysis with regex rules, Python AST checks, reports, and safe autofix" width="100%">
</p>

<p align="center">
  <strong>Static code review that stays on your machine. No cloud, no API keys, no uploads.</strong>
</p>

<p align="center">
  <a href="https://github.com/SaadEddine-ware/Offline-AI-code-reviewer/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SaadEddine-ware/Offline-AI-code-reviewer/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-v1.0.0-28c840?style=for-the-badge&labelColor=0d1117">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-00ffcc?style=for-the-badge&labelColor=0d1117">
  <img alt="Offline analysis" src="https://img.shields.io/badge/analysis-offline-febc2e?style=for-the-badge&labelColor=0d1117">
  <img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-ff2e88?style=for-the-badge&labelColor=0d1117">
</p>

<p align="center">
  <a href="#overview">Overview</a> •
  <a href="#what-it-does">What it does</a> •
  <a href="#install">Install</a> •
  <a href="#usage">Usage</a> •
  <a href="#rule-groups">Rule groups</a> •
  <a href="#behavior-notes">Behavior notes</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#development">Development</a> •
  <a href="#ci">CI</a>
</p>

---

## Overview

**Offline AI Code Reviewer** is a local static analysis CLI. It scans files or a git diff with precompiled regex rules and, for Python, additional AST checks. Findings are grouped into security, bug, performance, and style categories, then reported as terminal text, JSON, HTML, or SARIF.

The tool does not send code anywhere: there is no cloud service, API key, or remote model call. It is a lightweight experiment for local checks and CI pipelines, not a complete replacement for a full static analysis platform.

<p align="center">
  <img src="./assets/offline-ai-code-reviewer-demo.svg" alt="Terminal review output with findings by severity and a SARIF export" width="900">
</p>

<details>
<summary><strong>Text transcript</strong></summary>

```text
$ review src/
  Scanning 12 files...
  ERROR   SEC001  hardcoded credential          app.py:18
  ERROR   BUG001  mutable default argument       utils.py:7
  WARNING PERF004 range(len()) could use enumerate()  api.py:44
  3 errors  2 warnings  5 info

$ review . --sarif results.sarif
  SARIF report saved to results.sarif
```

</details>

## What it does

- **Local review** - point the CLI at a file or directory; no network requests are made.
- **Regex rules** - 10 security, 11 bug, 8 performance, and 8 style rule IDs.
- **Python AST checks** - syntax errors, imports inside functions or classes, nesting deeper than four levels, and functions longer than 50 lines.
- **Diff review** - analyze a saved unified diff instead of the whole tree.
- **Multiple report formats** - text in the terminal, JSON and HTML files, and SARIF 2.1.0 for GitHub Code Scanning.
- **Optional autofix** - trims trailing whitespace and removes trailing semicolons, with a `.bak` backup and atomic write.
- **CI-friendly exit code** - returns 1 when any critical finding is present, otherwise 0.

## Why offline

- **Privacy** - proprietary code stays on the machine, including in air-gapped environments.
- **No credentials** - no API keys, accounts, or usage credits.
- **No network latency** - analysis is entirely local.
- **CI integration** - JSON, HTML, and SARIF outputs fit into existing pipelines.

## Install

### Requirements

| Requirement | Details |
|---|---|
| Python | 3.9+ (`requires-python` in `pyproject.toml`) |
| Runtime dependencies | None declared; rules use `re`, `ast`, `json`, and the standard library |
| Package index | Not currently published on PyPI; install from source |

### From source

```bash
git clone https://github.com/SaadEddine-ware/Offline-AI-code-reviewer.git
cd Offline-AI-code-reviewer
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
review --version
```

## Usage

```bash
# Review one file or an entire project
review main.py
review .

# Save an HTML report
review . -f html -o report.html

# Review a saved git diff
git diff main..feature > changes.patch
review changes.patch --diff

# Machine-readable output
review . -f json
review . --sarif results.sarif

# Trivial safe fixes
review . --autofix

# Parallel scan and detailed progress
review . --parallel -v
```

| Flag | Default | Description |
|---|---|---|
| `target` | `.` | File, directory, or diff file |
| `-f`, `--format` | `txt` on a TTY, `html` otherwise | `txt`, `json`, or `html` |
| `-o`, `--output` | stdout | Report file path |
| `--diff` | off | Treat the target as a git diff |
| `--parallel` | off | Review files in parallel |
| `--autofix` | off | Fix trailing whitespace and trailing semicolons |
| `--sarif` | none | Write a SARIF 2.1.0 report to this path |
| `-e`, `--extensions` | built-in list | File extensions to include |
| `--max-file-size` | `500` | Maximum file size in KB |
| `-v`, `--verbose` | off | Debug logging to stderr |
| `--version` | - | Print the CLI version |

Default extensions: `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.rb`, `.php`, `.go`, `.rs`, `.java`, `.cs`, `.swift`. Hidden paths are skipped during directory walks.

### Python API

```python
from offline_code_reviewer import CodeReviewer
from offline_code_reviewer.reporters import report_json

reviewer = CodeReviewer(verbose=True, parallel=True)
findings = reviewer.review_file("main.py")
findings = reviewer.review_dir(".", extensions={".py", ".js"})

with open("changes.patch", encoding="utf-8") as fh:
    findings = reviewer.review_diff(fh.read())

print(report_json(findings, reviewer.stats))
```

## Rule groups

| Group | Rule IDs | Examples |
|---|---|---|
| Security | SEC001-SEC010 | Hardcoded credentials, SQL injection, `eval`/`exec`, command injection, unsafe pickle, `assert` validation, permissive file modes, debug endpoints, unsafe `yaml.load`, template injection |
| Bugs | BUG001-BUG011 | Mutable defaults, bare `except: pass`, builtin shadowing, infinite loops, `return` in `finally`, self-assignment, Yoda conditions |
| Performance | PERF001-PERF008 | Repeated `.strip()`, `range(len())`, repeated attribute access, caching hints, side effects in comprehensions |
| Style | STY001-STY008 | Long lines, multiple statements, semicolons, blank lines, trailing whitespace, missing module docstrings, naming |
| Python AST | AST001-AST004 | Syntax errors, imports inside scopes, nesting over four levels, functions over 50 lines |

Severity follows the category: security findings are critical, bugs are high, performance findings are warnings, and style findings are informational.

## Behavior notes

- Without `-f`, output is text on an interactive terminal and HTML when redirected or when `-o` is used.
- `--sarif` writes a separate SARIF file and also prints the main report; the SARIF driver name is "Offline AI Code Reviewer".
- Autofix applies to files that produced findings. It always trims trailing whitespace on those lines and removes trailing semicolons for STY003, then writes a `.bak` copy before replacing the file atomically.
- Exit code is 1 only when `stats.critical > 0`. High, warning, and info findings do not change the exit code.
- In diff mode the target argument is read as a text file; the content is parsed as a patch rather than scanned as source.
- Results are heuristic regex and AST matches. Review the reported line before applying any change.

## Troubleshooting

<details>
<summary><strong><code>review</code> is not recognized</strong></summary>

Install the project in a virtual environment with `python -m pip install -e .`. The console script is `offline_code_reviewer.cli:main` as declared in `pyproject.toml`.

</details>

<details>
<summary><strong>No files are scanned in a directory</strong></summary>

Directory traversal skips hidden paths and includes only the configured extensions. Pass `-e .py .js` explicitly, or review a single file directly.

</details>

<details>
<summary><strong>The output is HTML when I expected text</strong></summary>

The CLI defaults to HTML when stdout is not a TTY or when `-o` is set. Force terminal-style output with `-f txt`.

</details>

<details>
<summary><strong>Autofix changed a file and left a .bak</strong></summary>

That is expected: a backup is created before any write. If the write fails, the tool attempts to restore the original from that backup.

</details>

<details>
<summary><strong>CI still passes with warnings</strong></summary>

Only critical findings return exit code 1. Security rules produce critical findings; for stricter gates, inspect the JSON or SARIF counts in your pipeline.

</details>

## Development

```bash
git clone https://github.com/SaadEddine-ware/Offline-AI-code-reviewer.git
cd Offline-AI-code-reviewer
python -m pip install -e .
python -m pip install pytest ruff mypy
python -m pytest tests -v
ruff check src/ tests/
mypy src/offline_code_reviewer/ --ignore-missing-imports
```

Tests cover rules, AST analysis, reporters, diff handling, autofix, reviewer behavior, and the CLI. Project configuration lives in `pyproject.toml`.

## CI

- `.github/workflows/ci.yml` runs on pushes and pull requests to `main`. It tests Python 3.9, 3.10, 3.11, and 3.12 with ruff, pytest, and a non-blocking mypy step. A follow-up build job builds a wheel on Python 3.12 and checks `review --version` after installation.
- `.github/workflows/review.yml` runs on opened and synchronized pull requests. It generates `review.html` with `python reviewer.py . -f html -o review.html` and posts a short comment through `actions/github-script`.

## License

GPL-3.0-or-later as declared in `pyproject.toml`. No LICENSE file is present in the repository; check the project metadata before reuse.
