#!/usr/bin/env python3
import os, sys, json, re, ast, argparse, subprocess, tempfile, textwrap
from pathlib import Path
from collections import defaultdict

RULES = {
    'security': [
        {'id': 'SEC001', 'name': 'Hardcoded secret', 'pattern': r'(?i)(password|secret|api_key|api[-_]?key|token|credential)\s*[=:]\s*["\'][^"\']+["\']'},
        {'id': 'SEC002', 'name': 'SQL injection risk', 'pattern': r'execute\s*\(\s*f["\']|raw\(|session\.execute\(.*\+|cursor\.execute\(.*\+'},
        {'id': 'SEC003', 'name': 'eval/exec usage', 'pattern': r'\beval\s*\(|\bexec\s*\('},
        {'id': 'SEC004', 'name': 'Command injection', 'pattern': r'os\.system\s*\(|subprocess\.(call|Popen|run)\s*\(.*\+|\bshell\s*=\s*True'},
        {'id': 'SEC005', 'name': 'Pickle usage (unsafe)', 'pattern': r'import pickle|from pickle|pickle\.loads|pickle\.load'},
        {'id': 'SEC006', 'name': 'Assert for validation', 'pattern': r'\bassert\s+.*[=!<>]'},
        {'id': 'SEC007', 'name': 'File permission too open', 'pattern': r'0o?[0-7]{3}\b'},
        {'id': 'SEC008', 'name': 'Debug endpoint exposed', 'pattern': r'@app\.route.*debug|/debug|/admin'},
    ],
    'performance': [
        {'id': 'PERF001', 'name': 'Unnecessary list comprehension', 'pattern': r'sum\(\[.*\]\)|all\(\[.*\]\)|any\(\[.*\]\)'},
        {'id': 'PERF002', 'name': 'Repeated .strip() call', 'pattern': r'\.strip\(\)\.strip\(\)'},
        {'id': 'PERF003', 'name': 'In is None check', 'pattern': r'in\s+None'},
        {'id': 'PERF004', 'name': 'range(len()) pattern', 'pattern': r'range\s*\(\s*len\s*\('},
        {'id': 'PERF005', 'name': 'Repeated attribute access in loop', 'pattern': r'for\s+\w+\s+in\s+.+:\n\s+.*\.\w+\s*\(.*\).*\n\s+.*\.\w+\s*\(.*\).*\n\s+.*\.\w+\s*\('},
        {'id': 'PERF006', 'name': 'No caching on expensive call', 'pattern': r'def\s+\w+\(.*\):[\s\S]{0,200}?\.(read|request|fetch|query)\('},
    ],
    'bugs': [
        {'id': 'BUG001', 'name': 'Compare with mutable default', 'pattern': r'def\s+\w+\([^)]*\b(\w+)\s*=\s*\[\s*\]'},
        {'id': 'BUG002', 'name': 'except: pass (too broad)', 'pattern': r'except\s*:\s*\n\s*pass'},
        {'id': 'BUG003', 'name': 'Shadowing built-in', 'pattern': r'\bdef\s+(list|dict|str|int|float|bool|set|tuple|file|input|open|type|id|exit|help)\s*\('},
        {'id': 'BUG004', 'name': 'Possible infinite loop', 'pattern': r'while\s+True\s*:[\s\S]{0,500}?(?:\bif\s+\w+\s*:[\s\S]{0,100}?\bbreak)??(?![\s\S]{0,500}?\bbreak)'},
        {'id': 'BUG005', 'name': 'Unused variable', 'pattern': r'(\w+)\s*=\s*.+[\s\S]{0,3}(?!.*\1)'},
        {'id': 'BUG006', 'name': 'Except without exception type', 'pattern': r'except\s*:'},
        {'id': 'BUG007', 'name': 'Return in finally (swallows exception)', 'pattern': r'finally[\s\S]{0,200}?return'},
        {'id': 'BUG008', 'name': 'Comparing to True/False with ==', 'pattern': r'==\s*(True|False)\b|!=\s*(True|False)\b'},
    ],
    'style': [
        {'id': 'STY001', 'name': 'Line too long (>100 chars)', 'pattern': r'^.{101,}$'},
        {'id': 'STY002', 'name': 'Multiple statements on one line', 'pattern': r';.*;'},
        {'id': 'STY003', 'name': 'Unnecessary semicolon', 'pattern': r';$'},
        {'id': 'STY004', 'name': 'Too many blank lines (3+)', 'pattern': r'\n\n\n\n'},
        {'id': 'STY005', 'name': 'Unnecessary pass', 'pattern': r'except.*:\s*\n\s*pass|if.*:\s*\n\s*pass'},
        {'id': 'STY006', 'name': 'Trailing whitespace', 'pattern': r'[ \t]+$'},
    ],
    'llm': [
        {'id': 'LLM001', 'name': 'LLM prompt injection risk', 'pattern': r'prompt\s*\+=\s*.*input|query\s*=\s*f["\'].*\{.*input'},
        {'id': 'LLM002', 'name': 'Unvalidated model output', 'pattern': r'exec\(response|eval\(response|compile\(response'},
    ],
}

class CodeReviewer:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.findings = []
        self.stats = {'files': 0, 'lines': 0, 'issues': 0, 'critical': 0}

    def review_file(self, path: str) -> list:
        path = Path(path)
        if not path.exists():
            self.log(f"  [!] File not found: {path}")
            return []
        try:
            content = path.read_text(encoding='utf-8', errors='ignore')
        except Exception as e:
            self.log(f"  [!] Cannot read {path}: {e}")
            return []
        self.stats['files'] += 1
        lines = content.split('\n')
        self.stats['lines'] += len(lines)
        findings = []
        ext = path.suffix
        for category, rules in RULES.items():
            for rule in rules:
                try:
                    import re
                    for m in re.finditer(rule['pattern'], content, re.MULTILINE):
                        line_num = content[:m.start()].count('\n') + 1
                        severity = self._classify(category, rule)
                        findings.append({
                            'file': str(path),
                            'line': line_num,
                            'column': m.start() - content.rfind('\n', 0, m.start()),
                            'severity': severity,
                            'category': category,
                            'rule_id': rule['id'],
                            'rule_name': rule['name'],
                            'match': m.group().strip()[:80],
                            'snippet': self._get_snippet(lines, line_num),
                        })
                        self.stats['issues'] += 1
                        if severity == 'critical':
                            self.stats['critical'] += 1
                except re.error:
                    self.log(f"    [!] Regex error: {rule['pattern']}")
        try:
            ast_findings = self._ast_analysis(content, str(path), lines)
            findings.extend(ast_findings)
        except SyntaxError:
            self.log(f"    [!] Syntax error in {path}")
            findings.append({
                'file': str(path), 'line': 1, 'column': 0,
                'severity': 'critical', 'category': 'bugs',
                'rule_id': 'AST001', 'rule_name': 'Syntax error',
                'match': 'File contains syntax errors',
                'snippet': lines[0] if lines else ''
            })
            self.stats['issues'] += 1
            self.stats['critical'] += 1
        self.findings.extend(findings)
        return findings

    def _ast_analysis(self, content: str, path: str, lines: list) -> list:
        findings = []
        tree = ast.parse(content)
        # Check for imports not at top (PEP8 violation)
        imports_done = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, (ast.Import, ast.ImportFrom)):
                        findings.append({
                            'file': path,
                            'line': child.lineno,
                            'column': child.col_offset,
                            'severity': 'warning',
                            'category': 'style',
                            'rule_id': 'AST002',
                            'rule_name': 'Import inside function/class',
                            'match': f'import inside {node.name}',
                            'snippet': self._get_snippet(lines, child.lineno)
                        })
                        self.stats['issues'] += 1
        # Deeply nested code
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                depth = self._nesting_depth(node)
                if depth > 4:
                    findings.append({
                        'file': path,
                        'line': node.lineno,
                        'column': node.col_offset,
                        'severity': 'warning',
                        'category': 'style',
                        'rule_id': 'AST003',
                        'rule_name': 'Deep nesting (>4 levels)',
                        'match': f'nesting depth {depth} in {node.name}',
                        'snippet': self._get_snippet(lines, node.lineno)
                    })
                    self.stats['issues'] += 1
        # Function too long
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end_line = node.end_lineno or node.lineno
                if end_line - node.lineno > 50:
                    findings.append({
                        'file': path,
                        'line': node.lineno,
                        'column': node.col_offset,
                        'severity': 'warning',
                        'category': 'style',
                        'rule_id': 'AST004',
                        'rule_name': 'Function too long (>50 lines)',
                        'match': f'{node.name} is {end_line - node.lineno} lines',
                        'snippet': self._get_snippet(lines, node.lineno)
                    })
                    self.stats['issues'] += 1
        return findings

    def _nesting_depth(self, node, depth=0):
        max_depth = depth
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.For, ast.While, ast.If, ast.Try, ast.With, ast.AsyncFor, ast.AsyncWith)):
                child_depth = self._nesting_depth(child, depth + 1)
                max_depth = max(max_depth, child_depth)
        return max_depth

    def _classify(self, category: str, rule: dict) -> str:
        if category == 'security':
            return 'critical'
        if category == 'bugs':
            return 'high'
        if category == 'performance':
            return 'warning'
        return 'info'

    def _get_snippet(self, lines: list, line_num: int, context: int = 2) -> str:
        start = max(0, line_num - context - 1)
        end = min(len(lines), line_num + context)
        return '\n'.join(lines[start:end])

    def review_diff(self, diff_text: str, repo_path: str = '.') -> list:
        findings = []
        current_file = None
        current_lines = []
        in_hunk = False

        for line in diff_text.split('\n'):
            if line.startswith('+++ b/'):
                current_file = line[6:]
                current_lines = []
                in_hunk = False
            elif line.startswith('@@'):
                in_hunk = True
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        old_info = parts[1]
                        current_line = int(old_info.split(',')[0].lstrip('-'))
                    except: current_line = 0
            elif in_hunk and current_file:
                if line.startswith('+') and not line.startswith('+++'):
                    current_lines.append((current_line, line[1:]))
                    current_line += 1
                elif line.startswith(' '):
                    current_line += 1
                elif line.startswith('-'):
                    pass

        findings = []
        for line_num, content in current_lines:
            if not content.strip():
                continue
            for category, rules in RULES.items():
                for rule in rules:
                    try:
                        m = re.search(rule['pattern'], content)
                        if m:
                            severity = self._classify(category, rule)
                            findings.append({
                                'file': current_file,
                                'line': line_num,
                                'column': m.start(),
                                'severity': severity,
                                'category': category,
                                'rule_id': rule['id'],
                                'rule_name': rule['name'],
                                'match': m.group().strip()[:80],
                                'snippet': content.strip()[:100],
                            })
                            self.stats['issues'] += 1
                    except: pass
        return findings

    def review_dir(self, path: str, extensions: set = None) -> list:
        if extensions is None:
            extensions = {'.py', '.js', '.ts', '.jsx', '.tsx', '.rb', '.php', '.go', '.rs', '.java', '.cs', '.swift'}
        all_findings = []
        for f in Path(path).rglob('*'):
            if f.suffix in extensions and not any(p.startswith('.') for p in f.parts):
                if '__pycache__' not in f.parts and 'node_modules' not in f.parts and 'venv' not in f.parts:
                    self.log(f"  Reviewing {f}...")
                    all_findings.extend(self.review_file(str(f)))
        return all_findings

    def report_json(self, findings: list) -> str:
        return json.dumps({
            'summary': self.stats,
            'findings': sorted(findings, key=lambda x: (x['severity'], x['file'], x['line']))
        }, indent=2)

    def report_text(self, findings: list) -> str:
        if not findings:
            return f"\n  ✓ {self.stats['files']} files reviewed. No issues found.\n"
        lines = []
        lines.append(f"\n  {'='*60}")
        lines.append(f"  REVIEW SUMMARY")
        lines.append(f"  {'='*60}")
        lines.append(f"  Files: {self.stats['files']}  Lines: {self.stats['lines']}  Issues: {self.stats['issues']}  Critical: {self.stats['critical']}")
        lines.append(f"  {'='*60}\n")
        by_file = defaultdict(list)
        for f in findings:
            by_file[f['file']].append(f)
        for filepath, file_findings in sorted(by_file.items()):
            lines.append(f"  📁 {filepath}")
            for f in file_findings:
                icon = {'critical': '🔴', 'high': '🟠', 'warning': '🟡', 'info': '🔵'}.get(f['severity'], '⚪')
                tag = f"{f['rule_id']}"
                lines.append(f"    {icon} [{tag}] L{f['line']} {f['rule_name']}")
                lines.append(f"       {f['match'][:70]}")
            lines.append("")
        return '\n'.join(lines)

    def report_html(self, findings: list) -> str:
        html = '''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Code Review Report</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{background:#0a0a1a;color:#e0e0e0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;padding:24px;min-height:100vh;overflow-x:hidden;}
#particles{position:fixed;top:0;left:0;width:100%;height:100%;z-index:0;pointer-events:none;}
.content{position:relative;z-index:1;}
h1{font-size:32px;margin-bottom:8px;font-weight:800;background:linear-gradient(135deg,#f1fa8c,#ff5555,#8be9fd,#ffb86c);background-size:300% 300%;-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;animation:gradientShift 4s ease infinite;}
@keyframes gradientShift{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%}}
.summary{display:flex;gap:16px;margin:16px 0 24px;}
.summary .box{background:rgba(255,255,255,0.05);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border:1px solid rgba(255,255,255,0.1);border-radius:16px;padding:20px 28px;text-align:center;flex:1;box-shadow:0 8px 32px rgba(0,0,0,0.3);transition:transform 0.3s ease;}
.summary .box:hover{transform:translateY(-4px);}
.summary .box .num{font-size:32px;font-weight:800;display:block;}
.summary .box .label{font-size:11px;color:#6272a4;text-transform:uppercase;letter-spacing:1px;}
.critical .num{color:#ff5555;text-shadow:0 0 20px rgba(255,85,85,0.5);}
.high .num{color:#ffb86c;text-shadow:0 0 20px rgba(255,184,108,0.5);}
.warning .num{color:#f1fa8c;text-shadow:0 0 20px rgba(241,250,140,0.5);}
.info .num{color:#8be9fd;text-shadow:0 0 20px rgba(139,233,253,0.5);}
.file{margin-bottom:20px;background:rgba(255,255,255,0.03);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);border:1px solid rgba(255,255,255,0.06);border-radius:12px;padding:16px;box-shadow:0 4px 24px rgba(0,0,0,0.2);}
.file h2{font-size:14px;color:#f8f8f2;margin-bottom:10px;padding-bottom:6px;border-bottom:1px solid rgba(255,255,255,0.08);word-break:break-all;}
.issue{background:rgba(255,255,255,0.03);padding:10px 14px;margin-bottom:6px;border-radius:8px;border:1px solid rgba(255,255,255,0.06);font-size:13px;transition:all 0.3s ease;}
.issue:hover{background:rgba(255,255,255,0.06);border-color:rgba(255,255,255,0.15);transform:translateX(4px);}
.issue .meta{font-size:11px;color:#6272a4;display:flex;gap:12px;margin-top:4px;align-items:center;}
.tag{padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;}
.tag-critical{background:rgba(255,85,85,0.15);color:#ff5555;box-shadow:0 0 12px rgba(255,85,85,0.3);}
.tag-high{background:rgba(255,184,108,0.15);color:#ffb86c;box-shadow:0 0 12px rgba(255,184,108,0.3);}
.tag-warning{background:rgba(241,250,140,0.15);color:#f1fa8c;box-shadow:0 0 12px rgba(241,250,140,0.3);}
.tag-info{background:rgba(139,233,253,0.15);color:#8be9fd;box-shadow:0 0 12px rgba(139,233,253,0.3);}
</style></head><body>
<div id="particles"></div>
<div class="content">
<h1>Code Review Report</h1>
<div class="summary">
<div class="box critical"><span class="num">''' + str(self.stats['critical']) + '''</span><span class="label">Critical</span></div>
<div class="box high"><span class="num">''' + str(self.stats['issues'] - self.stats['critical']) + '''</span><span class="label">Issues</span></div>
<div class="box info"><span class="num">''' + str(self.stats['files']) + '''</span><span class="label">Files</span></div>
<div class="box info"><span class="num">''' + str(self.stats['lines']) + '''</span><span class="label">Lines</span></div>
</div>'''
        by_file = defaultdict(list)
        for f in findings:
            by_file[f['file']].append(f)
        for fp, ffs in sorted(by_file.items()):
            html += f'<div class="file"><h2>{fp}</h2>'
            for f in ffs:
                html += f'''<div class="issue">
                    [{f['rule_id']}] {f['rule_name']}
                    <div class="meta"><span class="tag tag-{f['severity']}">{f['severity']}</span> L{f['line']} <span>{f['match'][:50]}</span></div>
                </div>'''
            html += '</div>'
        html += '''</div>
<script>
(function(){var s=new THREE.Scene(),c=new THREE.PerspectiveCamera(75,window.innerWidth/window.innerHeight,0.1,1000),r=new THREE.WebGLRenderer({alpha:true,antialias:true});r.setSize(window.innerWidth,window.innerHeight);r.setPixelRatio(Math.min(window.devicePixelRatio,2));document.getElementById('particles').appendChild(r.domElement);var g=new THREE.BufferGeometry(),n=600,p=new Float32Array(n*3);for(var i=0;i<n*3;i++)p[i]=(Math.random()-0.5)*40;g.setAttribute('position',new THREE.BufferAttribute(p,3));var m=new THREE.PointsMaterial({color:0x8be9fd,size:0.06,transparent:true,opacity:0.3,blending:THREE.AdditiveBlending}),pt=new THREE.Points(g,m);s.add(pt);c.position.z=15;var t=0;!function a(){requestAnimationFrame(a);t+=0.0005;pt.rotation.y=t;pt.rotation.x=Math.sin(t*0.3)*0.1;r.render(s,c)}();window.addEventListener('resize',function(){c.aspect=window.innerWidth/window.innerHeight;c.updateProjectionMatrix();r.setSize(window.innerWidth,window.innerHeight)})})();
gsap.from('.summary .box',{opacity:0,y:40,stagger:0.12,duration:0.8,ease:'power3.out'});
gsap.from('.file',{opacity:0,y:30,stagger:0.1,duration:0.6,ease:'power2.out',delay:0.5});
gsap.from('.issue',{opacity:0,x:-20,stagger:0.04,duration:0.4,ease:'power2.out',delay:0.8});
</script>
</body></html>'''
        return html

    def log(self, msg):
        if self.verbose:
            print(msg, file=sys.stderr)

def main():
    parser = argparse.ArgumentParser(description='Offline AI Code Reviewer — No cloud needed')
    parser.add_argument('target', nargs='?', default='.', help='File, directory, or diff file to review')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-f', '--format', choices=['text', 'json', 'html'], default='text', help='Output format')
    parser.add_argument('-o', '--output', help='Output file (default: stdout)')
    parser.add_argument('-e', '--extensions', nargs='*', help='File extensions to review (e.g. .py .js)')
    parser.add_argument('--diff', action='store_true', help='Input is a git diff')
    args = parser.parse_args()

    reviewer = CodeReviewer(verbose=args.verbose)
    findings = []

    if args.diff:
        diff_content = Path(args.target).read_text() if Path(args.target).exists() else args.target
        findings = reviewer.review_diff(diff_content)
    elif Path(args.target).is_dir():
        exts = set(args.extensions) if args.extensions else None
        findings = reviewer.review_dir(args.target, exts)
    else:
        findings = reviewer.review_file(args.target)

    if args.format == 'json':
        output = reviewer.report_json(findings)
    elif args.format == 'html':
        output = reviewer.report_html(findings)
    else:
        output = reviewer.report_text(findings)

    if args.output:
        Path(args.output).write_text(output)
        print(f"[✓] Report saved to {args.output}")
    else:
        print(output)

if __name__ == '__main__':
    main()
