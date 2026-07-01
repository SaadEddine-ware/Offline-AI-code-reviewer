# Offline AI Code Reviewer

**100% offline static code review tool — no cloud, no API keys, no data leaves your machine.**

## What It Does

This tool analyzes your source code for security vulnerabilities, bugs, performance issues, and style problems using regex patterns and Python AST analysis. It runs entirely on your machine — nothing is sent anywhere.

Think of it as a lightweight, offline alternative to SonarQube or CodeClimate. You point it at a file or directory, and it tells you what's wrong.

## Why Offline?

Most code review tools send your code to cloud APIs. This tool does everything locally:
- **Security**: Your proprietary code never leaves your machine
- **Speed**: No network latency — analysis is instant
- **Privacy**: Works in air-gapped environments, CI/CD pipelines, corporate networks
- **Zero cost**: No API credits, no subscription fees

## Installation

```bash
pip install offline-code-reviewer
```

Or from source:
```bash
git clone https://github.com/AKUMA-creator-ng/Offline-AI-code-reviewer
cd Offline-AI-code-reviewer
pip install -e .
```

## How to Use

### Review a single file
```bash
review main.py
```

### Review an entire project
```bash
review .
```

### Generate an HTML report
```bash
review . -f html -o report.html
```

### Review a git diff (before merging a PR)
```bash
git diff main..feature > changes.patch
review --diff changes.patch
```

### Auto-fix trivial issues
```bash
review . --autofix
```

This fixes trailing whitespace and unnecessary semicolons automatically. A `.bak` backup is created before any changes.

### Output as JSON (for CI integration)
```bash
review . -f json
```

### SARIF output (for GitHub Code Scanning)
```bash
review . --sarif results.sarif
```

## What It Checks

### Security (10 rules)
| Rule | What It Catches |
|------|----------------|
| SEC001 | Hardcoded passwords, API keys, tokens |
| SEC002 | SQL injection via string formatting |
| SEC003 | Dangerous `eval()`/`exec()` usage |
| SEC004 | Command injection (`os.system`, `shell=True`) |
| SEC005 | Unsafe pickle deserialization |
| SEC006 | Using `assert` for input validation |
| SEC007 | Overly permissive file permissions |
| SEC008 | Debug endpoints in production code |
| SEC009 | Unsafe `yaml.load()` without SafeLoader |
| SEC010 | Template injection (SSTI) |

### Bugs (11 rules)
| Rule | What It Catches |
|------|----------------|
| BUG001 | Mutable default arguments (`def f(x=[])`) |
| BUG002 | Bare `except: pass` |
| BUG003 | Shadowing Python builtins |
| BUG004 | Possible infinite loops |
| BUG005 | Assign-then-immediately-return |
| BUG006 | `except:` without exception type |
| BUG007 | `return` inside `finally` blocks |
| BUG008 | Comparing to `True`/`False` with `==` |
| BUG009 | Self-assignment (`x = x`) |
| BUG010 | Empty `__init__` methods |
| BUG011 | Yoda conditions |

### Performance (8 rules)
| Rule | What It Catches |
|------|----------------|
| PERF001 | Unnecessary list comprehensions in function calls |
| PERF002 | Repeated `.strip().strip()` |
| PERF003 | `in None` instead of `is None` |
| PERF004 | `range(len())` instead of `enumerate()` |
| PERF005 | Repeated attribute access in loops |
| PERF006 | Missing caching on expensive calls |
| PERF007 | Side effects in list comprehensions |
| PERF008 | Threading lock misuse |

### Style (8 rules)
| Rule | What It Catches |
|------|----------------|
| STY001 | Lines over 100 characters |
| STY002 | Multiple statements on one line |
| STY003 | Unnecessary semicolons |
| STY004 | Too many blank lines |
| STY005 | Unnecessary `pass` statements |
| STY006 | Trailing whitespace |
| STY007 | Missing module docstrings |
| STY008 | Non-PEP8 variable names |

### AST Analysis (Python only)
- Imports inside functions/classes
- Functions longer than 50 lines
- Nesting deeper than 4 levels
- Syntax errors

## Configuration

All settings are via CLI flags:

| Flag | Description | Default |
|------|-------------|---------|
| `-f, --format` | Output format: txt, json, html | txt (terminal) / html (file) |
| `-o, --output` | Output file path | stdout |
| `-v, --verbose` | Show detailed progress | off |
| `--parallel` | Review files in parallel | off |
| `--autofix` | Auto-fix trivial issues | off |
| `--sarif` | Save SARIF report | none |
| `-e, --extensions` | File extensions to review | .py .js .ts etc. |

## Python API

```python
from offline_code_reviewer import CodeReviewer
from offline_code_reviewer.reporters import report_json, report_html

reviewer = CodeReviewer(verbose=True, parallel=True)

# Review a file
findings = reviewer.review_file("main.py")

# Review a directory
findings = reviewer.review_dir(".", extensions={".py", ".js"})

# Review a git diff
findings = reviewer.review_diff(diff_text)

# Generate reports
print(report_json(findings, reviewer.stats))
```

## How the Scoring Works

Each finding has a severity:
- **critical** — Security issues (must fix)
- **high** — Bugs (should fix)
- **warning** — Performance issues (consider fixing)
- **info** — Style issues (nice to fix)

The tool exits with code 1 if any critical findings are found — useful for CI/CD pipelines.

## Architecture

```
src/offline_code_reviewer/
  __init__.py          Public API
  models.py            Finding, ReviewStats, FixResult dataclasses
  rules.py             44 rules with pre-compiled regex patterns
  reviewer.py          Core review engine
  ast_analysis.py      Python AST analysis
  reporters.py         JSON, HTML, SARIF, TXT report generators
  autofix.py           Safe autofix with backup + atomic writes
  cli.py               CLI entry point
```

## Running Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

## License

GPLv3
