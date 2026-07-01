# Offline AI Code Reviewer

Fully offline code review with static analysis + optional local LLM integration.

## Features

- **Zero cloud** — all analysis runs locally, no data leaves your machine
- **6 categories**: Security, Bugs, Performance, Style, LLM-specific, AST analysis
- **Git diff support** — review PRs before merging
- **GitHub Actions** — automated PR comments
- **3 output formats**: text, JSON, HTML

## Quick start

```bash
# Single file
python reviewer.py main.py

# Whole project
python reviewer.py .

# Git diff
git diff main..feature > diff.patch
python reviewer.py --diff diff.patch

# HTML report
python reviewer.py . -f html -o report.html
```

## Local LLM integration (optional)

```bash
# Install Ollama first, then:
ollama pull codellama
python reviewer.py . -f html --llm-model codellama
```
