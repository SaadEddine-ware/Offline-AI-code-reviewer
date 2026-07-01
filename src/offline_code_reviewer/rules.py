"""Static analysis rules with pre-compiled regex patterns."""

from __future__ import annotations

import re


def _html_escape(s: object) -> str:
    """Escape HTML special characters."""
    if not isinstance(s, str):
        s = str(s or "")
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


RULES: dict[str, list[dict[str, str]]] = {
    "security": [
        {"id": "SEC001", "name": "Hardcoded secret", "pattern": r'(?i)(password|secret|api_key|api[-_]?key|token|credential)\s*[=:]\s*["\'][^"\']+["\']'},
        {"id": "SEC002", "name": "SQL injection risk", "pattern": r'execute\s*\(\s*f["\']|raw\(|session\.execute\(.*\+|cursor\.execute\(.*\+'},
        {"id": "SEC003", "name": "eval/exec usage", "pattern": r'\beval\s*\(|\bexec\s*\('},
        {"id": "SEC004", "name": "Command injection", "pattern": r'os\.system\s*\(|subprocess\.(call|Popen|run)\s*\(.*\+|\bshell\s*=\s*True'},
        {"id": "SEC005", "name": "Pickle usage (unsafe)", "pattern": r'import pickle|from pickle|pickle\.loads|pickle\.load'},
        {"id": "SEC006", "name": "Assert for validation", "pattern": r'\bassert\s+.*[=!<>]'},
        {"id": "SEC007", "name": "File permission too open", "pattern": r'0o?[0-7]{3}\b'},
        {"id": "SEC008", "name": "Debug endpoint exposed", "pattern": r'@app\.route.*debug|/debug|/admin'},
        {"id": "SEC009", "name": "YAML load unsafe", "pattern": r'yaml\.load\(|yaml\.load_all\('},
        {"id": "SEC010", "name": "Template injection (SSTI)", "pattern": r'render_template_string\(|\.format\(.*request|f["\'].*\{\{.*\{\{'},
    ],
    "performance": [
        {"id": "PERF001", "name": "Unnecessary list comprehension", "pattern": r'sum\(\[.*\]\)|all\(\[.*\]\)|any\(\[.*\]\)'},
        {"id": "PERF002", "name": "Repeated .strip() call", "pattern": r'\.strip\(\)\.strip\(\)'},
        {"id": "PERF003", "name": "In is None check", "pattern": r'in\s+None'},
        {"id": "PERF004", "name": "range(len()) pattern", "pattern": r'range\s*\(\s*len\s*\('},
        {"id": "PERF005", "name": "Repeated attribute access in loop", "pattern": r'for\s+\w+\s+in\s+\w+\s*:\s*\n\s+\w+\s*=\s*\w+\.\w+\.\w+'},
        {"id": "PERF006", "name": "No caching on expensive call", "pattern": r'def\s+\w+\(.*\):[\s\S]{0,300}?\.(?:read|request|fetch|query)\([\s\S]{0,100}?\)[\s\S]{0,100}?(?:\.(?:read|request|fetch|query)\()'},
        {"id": "PERF007", "name": "List comprehension with side effects", "pattern": r'\[\w+\.append|\[\w+\.extend'},
        {"id": "PERF008", "name": "global/interpreter lock misuse", "pattern": r'threading\.Lock\(\)|threading\.RLock\(\)'},
    ],
    "bugs": [
        {"id": "BUG001", "name": "Compare with mutable default", "pattern": r'def\s+\w+\([^)]*\b(\w+)\s*=\s*\[\s*\]'},
        {"id": "BUG002", "name": "except: pass (too broad)", "pattern": r'except\s*:\s*\n\s*pass'},
        {"id": "BUG003", "name": "Shadowing built-in", "pattern": r'\bdef\s+(list|dict|str|int|float|bool|set|tuple|file|input|open|type|id|exit|help)\s*\('},
        {"id": "BUG004", "name": "Possible infinite loop", "pattern": r'while\s+True\s*:[\s\S]{0,500}?(?:\bif\s+\w+\s*:[\s\S]{0,100}?\bbreak)??(?![\s\S]{0,500}?\bbreak)'},
        {"id": "BUG005", "name": "Assign and immediately return", "pattern": r'(\w+)\s*=\s*.+[\s\S]{0,5}?return\s+\1'},
        {"id": "BUG006", "name": "Except without exception type", "pattern": r'except\s*:'},
        {"id": "BUG007", "name": "Return in finally (swallows exception)", "pattern": r'finally[\s\S]{0,200}?return'},
        {"id": "BUG008", "name": "Comparing to True/False with ==", "pattern": r'==\s*(True|False)\b|!=\s*(True|False)\b'},
        {"id": "BUG009", "name": "Self-assignment (no-op)", "pattern": r'(\w+)\s*=\s*\1\s*$'},
        {"id": "BUG010", "name": "Empty __init__", "pattern": r'def __init__\(self\):[\s\n]*pass'},
        {"id": "BUG011", "name": "Misplaced comparison (Yoda)", "pattern": r'if\s+(None|True|False|\d+)\s*[=!]=\s*\w+'},
    ],
    "style": [
        {"id": "STY001", "name": "Line too long (>100 chars)", "pattern": r'^.{101,}$'},
        {"id": "STY002", "name": "Multiple statements on one line", "pattern": r';.*;'},
        {"id": "STY003", "name": "Unnecessary semicolon", "pattern": r';$'},
        {"id": "STY004", "name": "Too many blank lines (3+)", "pattern": r'\n\n\n\n'},
        {"id": "STY005", "name": "Unnecessary pass", "pattern": r'except.*:\s*\n\s*pass|if.*:\s*\n\s*pass'},
        {"id": "STY006", "name": "Trailing whitespace", "pattern": r'[ \t]+$'},
        {"id": "STY007", "name": "Missing module docstring", "pattern": r'^(?!#)import |^(?!#)from '},
        {"id": "STY008", "name": "Capital letter variable", "pattern": r'^[A-Z]\w*\s*=\s*[^"\'(\[]', "exclude": r'class\s|^import|__'},
    ],
    "llm": [
        {"id": "LLM001", "name": "LLM prompt injection risk", "pattern": r'prompt\s*\+=\s*.*input|query\s*=\s*f["\'].*\{.*input'},
        {"id": "LLM002", "name": "Unvalidated model output", "pattern": r'exec\(response|eval\(response|compile\(response'},
    ],
    "async": [
        {"id": "ASYNC001", "name": "Blocking call in async function", "pattern": r'async\s+def[\s\S]{0,500}?(time\.sleep|requests\.|\.read\(\)|\.write\(\))(?!\s*async)'},
        {"id": "ASYNC002", "name": "Fire-and-forget coroutine", "pattern": r'(?<!await)\s+async_function\(|(?<!await)\s+async_method\('},
    ],
}

# Pre-compiled regex patterns for performance
COMPILED_RULES: dict[str, list[dict[str, object]]] = {
    category: [
        {**rule, "compiled": re.compile(rule["pattern"], re.MULTILINE)}
        for rule in rules
    ]
    for category, rules in RULES.items()
}

SUGGESTIONS: dict[str, str] = {
    "SEC001": "Use environment variables or a secrets manager instead of hardcoding secrets.",
    "SEC002": "Use parameterized queries to prevent SQL injection.",
    "SEC003": "Avoid eval/exec. Use safer alternatives like ast.literal_eval.",
    "SEC004": "Avoid shell=True and constructing commands with string concatenation.",
    "SEC005": "Use a safer serialization format like JSON instead of pickle.",
    "SEC006": "Use proper input validation and raise exceptions instead of assert.",
    "SEC007": "Use more restrictive file permissions (e.g., 0o600).",
    "SEC008": "Remove debug endpoints in production.",
    "SEC009": "Use yaml.safe_load() instead of yaml.load().",
    "SEC010": "Use render_template() with predefined templates instead of render_template_string().",
    "PERF001": "Remove the list comprehension inside the function call to avoid creating an unnecessary list.",
    "PERF002": "Repeated .strip() calls are redundant.",
    "PERF003": 'Use "is None" for None checks instead of "in None".',
    "PERF004": "Use enumerate() or iterate directly instead of range(len()).",
    "PERF005": "Cache the repeated attribute lookup in a local variable.",
    "PERF006": "Consider caching the result of the expensive call.",
    "PERF007": "Avoid side effects in list comprehensions; use a regular loop.",
    "PERF008": "Consider using asyncio locks or review whether threading is needed.",
    "BUG001": "Use None as the default and create a new mutable object inside the function.",
    "BUG002": "Catch specific exception types instead of using a bare except.",
    "BUG003": "Rename the function to avoid shadowing the Python built-in.",
    "BUG004": "Ensure there is a proper break condition to prevent infinite loops.",
    "BUG005": "Return the value directly instead of assigning to a temporary variable.",
    "BUG006": "Specify the exception type(s) to catch.",
    "BUG007": "Avoid returning in finally blocks as it can swallow exceptions.",
    "BUG008": 'Use "is True" or "is False" instead of equality comparison with booleans.',
    "BUG009": "Remove the self-assignment statement (it has no effect).",
    "BUG010": "Remove the empty __init__ method if it is not needed.",
    "BUG011": "Swap the comparison order: place the variable on the left.",
    "STY001": "Break the long line into multiple shorter lines.",
    "STY002": "Use separate lines for each statement.",
    "STY003": "Remove the unnecessary semicolon at the end of the line.",
    "STY004": "Remove extra blank lines (maximum 2 consecutive allowed).",
    "STY005": "Remove the unnecessary pass statement.",
    "STY006": "Remove trailing whitespace from the line.",
    "STY007": "Add a module-level docstring at the top of the file.",
    "STY008": "Use lowercase_with_underscores for variable names.",
    "LLM001": "Validate and sanitize user input before including it in prompts.",
    "LLM002": "Validate model output before executing or compiling it.",
    "ASYNC001": "Use async-compatible libraries (e.g., aiohttp) inside async functions.",
    "ASYNC002": "Await the coroutine or schedule it with asyncio.create_task().",
}
