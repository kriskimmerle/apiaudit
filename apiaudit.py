#!/usr/bin/env python3
"""
apiaudit - API endpoint security linter for Flask, FastAPI, and Django
A pure Python static analysis tool with zero dependencies.
"""

import ast
import argparse
import json
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, asdict
from enum import Enum


class Severity(Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: Severity


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    description: str
    file: str
    line: int
    code: str
    framework: str


RULES = [
    Rule("AA001", "Missing authentication", 
         "Endpoint has no authentication decorator or dependency", Severity.ERROR),
    Rule("AA002", "Wildcard CORS", 
         "CORS configured to allow all origins (*)", Severity.ERROR),
    Rule("AA003", "Debug mode enabled", 
         "Debug mode is enabled in production code", Severity.ERROR),
    Rule("AA004", "Missing rate limiting", 
         "No rate limiting middleware or decorator detected", Severity.WARNING),
    Rule("AA005", "Raw SQL queries", 
         "SQL query uses string formatting instead of parameterized queries", Severity.ERROR),
    Rule("AA006", "Missing input validation", 
         "Endpoint accepts request data without validation", Severity.WARNING),
    Rule("AA007", "Sensitive data in response", 
         "Response contains sensitive field names", Severity.ERROR),
    Rule("AA008", "Missing HTTPS enforcement", 
         "HTTPS enforcement is not configured", Severity.WARNING),
    Rule("AA009", "Verbose error responses", 
         "Exception handler returns detailed error information", Severity.WARNING),
    Rule("AA010", "Missing CSRF protection", 
         "State-changing endpoint missing CSRF protection", Severity.WARNING),
]


class SecurityAnalyzer(ast.NodeVisitor):
    def __init__(self, filepath: str, framework: Optional[str] = None):
        self.filepath = filepath
        self.framework = framework
        self.findings: List[Finding] = []
        self.imports: Set[str] = set()
        self.auth_decorators: Set[str] = {'login_required', 'jwt_required', 
                                          'permission_required', 'requires_auth',
                                          'authenticated', 'auth_required'}
        self.rate_limit_decorators: Set[str] = {'limiter', 'rate_limit', 'throttle'}
        self.has_rate_limiting = False
        self.has_csrf_protection = False
        self.endpoints: List[Dict[str, Any]] = []
        
    def analyze(self, source: str) -> List[Finding]:
        try:
            tree = ast.parse(source)
            self.visit(tree)
            
            # Auto-detect framework if not specified
            if not self.framework:
                self.framework = self._detect_framework()
            
            # Check for missing rate limiting (AA004)
            if not self.has_rate_limiting and self.endpoints:
                self.findings.append(Finding(
                    rule_id="AA004",
                    severity="warning",
                    title="Missing rate limiting",
                    description="No rate limiting middleware or decorator detected in the application",
                    file=self.filepath,
                    line=1,
                    code="",
                    framework=self.framework or "unknown"
                ))
            
            return self.findings
        except SyntaxError as e:
            return []
    
    def _detect_framework(self) -> str:
        if any('flask' in imp for imp in self.imports):
            return 'flask'
        elif any('fastapi' in imp for imp in self.imports):
            return 'fastapi'
        elif any('django' in imp for imp in self.imports):
            return 'django'
        return 'unknown'
    
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.imports.add(alias.name)
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module:
            self.imports.add(node.module)
            for alias in node.names:
                self.imports.add(f"{node.module}.{alias.name}")
        self.generic_visit(node)
    
    def visit_FunctionDef(self, node: ast.FunctionDef):
        # Check if this is an endpoint
        is_endpoint = False
        has_auth = False
        has_rate_limit = False
        endpoint_methods = []
        
        for decorator in node.decorator_list:
            dec_name = self._get_decorator_name(decorator)
            
            # Check for route decorators
            if any(x in dec_name for x in ['route', '.get', '.post', '.put', '.delete', '.patch']):
                is_endpoint = True
                if '.get' in dec_name:
                    endpoint_methods.append('GET')
                elif '.post' in dec_name or '.put' in dec_name or '.patch' in dec_name or '.delete' in dec_name:
                    endpoint_methods.append('POST')
            
            # Check for auth decorators
            if any(auth in dec_name for auth in self.auth_decorators):
                has_auth = True
            
            # Check for rate limiting
            if any(rl in dec_name for rl in self.rate_limit_decorators):
                has_rate_limit = True
                self.has_rate_limiting = True
        
        if is_endpoint:
            self.endpoints.append({
                'name': node.name,
                'line': node.lineno,
                'has_auth': has_auth,
                'methods': endpoint_methods
            })
            
            # AA001: Missing authentication
            if not has_auth and not self._has_depends_auth(node):
                self.findings.append(Finding(
                    rule_id="AA001",
                    severity="error",
                    title="Missing authentication",
                    description=f"Endpoint '{node.name}' has no authentication decorator or dependency",
                    file=self.filepath,
                    line=node.lineno,
                    code=ast.get_source_segment(source, node) or f"def {node.name}(...)",
                    framework=self.framework or self._detect_framework()
                ))
            
            # AA006: Check for missing input validation
            if self._uses_request_data_without_validation(node):
                self.findings.append(Finding(
                    rule_id="AA006",
                    severity="warning",
                    title="Missing input validation",
                    description=f"Endpoint '{node.name}' uses request data without validation",
                    file=self.filepath,
                    line=node.lineno,
                    code=ast.get_source_segment(source, node) or f"def {node.name}(...)",
                    framework=self.framework or self._detect_framework()
                ))
            
            # AA007: Sensitive data in response
            sensitive_fields = self._find_sensitive_response_fields(node)
            if sensitive_fields:
                self.findings.append(Finding(
                    rule_id="AA007",
                    severity="error",
                    title="Sensitive data in response",
                    description=f"Endpoint '{node.name}' returns sensitive fields: {', '.join(sensitive_fields)}",
                    file=self.filepath,
                    line=node.lineno,
                    code=ast.get_source_segment(source, node) or f"def {node.name}(...)",
                    framework=self.framework or self._detect_framework()
                ))
        
        # Check for SQL injection (AA005)
        self._check_sql_injection(node)
        
        # Check for verbose error responses (AA009)
        self._check_verbose_errors(node)
        
        self.generic_visit(node)
    
    def visit_ClassDef(self, node: ast.ClassDef):
        # Django class-based views
        base_names = [base.id if isinstance(base, ast.Name) else '' for base in node.bases]
        is_view = any('View' in name for name in base_names)
        has_login_mixin = 'LoginRequiredMixin' in base_names
        
        if is_view and not has_login_mixin:
            # Check for Django views without LoginRequiredMixin
            self.endpoints.append({
                'name': node.name,
                'line': node.lineno,
                'has_auth': False,
                'methods': []
            })
        
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        # AA002: Check for wildcard CORS
        if isinstance(node.func, ast.Name):
            if node.func.id == 'CORS':
                for keyword in node.keywords:
                    if keyword.arg in ['origins', 'allow_origins']:
                        if self._is_wildcard_value(keyword.value):
                            self.findings.append(Finding(
                                rule_id="AA002",
                                severity="error",
                                title="Wildcard CORS",
                                description="CORS configured to allow all origins (*)",
                                file=self.filepath,
                                line=node.lineno,
                                code=ast.get_source_segment(source, node) or "CORS(...)",
                                framework=self.framework or self._detect_framework()
                            ))
        
        # AA003: Check for debug mode
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == 'run':
                for keyword in node.keywords:
                    if keyword.arg == 'debug':
                        if isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                            self.findings.append(Finding(
                                rule_id="AA003",
                                severity="error",
                                title="Debug mode enabled",
                                description="Debug mode is enabled (app.run(debug=True))",
                                file=self.filepath,
                                line=node.lineno,
                                code=ast.get_source_segment(source, node) or "app.run(debug=True)",
                                framework=self.framework or self._detect_framework()
                            ))
        
        self.generic_visit(node)
    
    def visit_Assign(self, node: ast.Assign):
        # Check Django settings
        for target in node.targets:
            if isinstance(target, ast.Name):
                # AA002: CORS_ORIGIN_ALLOW_ALL
                if target.id == 'CORS_ORIGIN_ALLOW_ALL':
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        self.findings.append(Finding(
                            rule_id="AA002",
                            severity="error",
                            title="Wildcard CORS",
                            description="CORS_ORIGIN_ALLOW_ALL is set to True",
                            file=self.filepath,
                            line=node.lineno,
                            code="CORS_ORIGIN_ALLOW_ALL = True",
                            framework="django"
                        ))
                
                # AA003: DEBUG mode
                if target.id == 'DEBUG':
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        self.findings.append(Finding(
                            rule_id="AA003",
                            severity="error",
                            title="Debug mode enabled",
                            description="DEBUG is set to True in settings",
                            file=self.filepath,
                            line=node.lineno,
                            code="DEBUG = True",
                            framework="django"
                        ))
                
                # AA008: SESSION_COOKIE_SECURE
                if target.id == 'SESSION_COOKIE_SECURE':
                    if isinstance(node.value, ast.Constant) and node.value.value is False:
                        self.findings.append(Finding(
                            rule_id="AA008",
                            severity="warning",
                            title="Missing HTTPS enforcement",
                            description="SESSION_COOKIE_SECURE is set to False",
                            file=self.filepath,
                            line=node.lineno,
                            code="SESSION_COOKIE_SECURE = False",
                            framework="django"
                        ))
        
        self.generic_visit(node)
    
    def _get_decorator_name(self, decorator) -> str:
        if isinstance(decorator, ast.Name):
            return decorator.id
        elif isinstance(decorator, ast.Attribute):
            parts = []
            node = decorator
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
            return '.'.join(reversed(parts))
        elif isinstance(decorator, ast.Call):
            return self._get_decorator_name(decorator.func)
        return ''
    
    def _has_depends_auth(self, node: ast.FunctionDef) -> bool:
        # Check FastAPI Depends() in function parameters
        if not node.args.args:
            return False
        
        for arg in node.args.args:
            # Check if arg has annotation with Depends
            if arg.annotation:
                if isinstance(arg.annotation, ast.Call):
                    if isinstance(arg.annotation.func, ast.Name):
                        if arg.annotation.func.id == 'Depends':
                            return True
        return False
    
    def _uses_request_data_without_validation(self, node: ast.FunctionDef) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Attribute):
                # Flask: request.json, request.form, request.args
                if isinstance(child.value, ast.Name):
                    if child.value.id == 'request' and child.attr in ['json', 'form', 'args', 'data']:
                        # Check if it's being validated (e.g., passed to a schema)
                        # Simple heuristic: if used directly in assignment without schema
                        return True
        return False
    
    def _find_sensitive_response_fields(self, node: ast.FunctionDef) -> List[str]:
        sensitive_keywords = {'password', 'secret', 'token', 'ssn', 'credit_card', 
                            'api_key', 'private_key', 'access_token'}
        found = []
        
        for child in ast.walk(node):
            if isinstance(child, ast.Dict):
                for key in child.keys:
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        if any(sens in key.value.lower() for sens in sensitive_keywords):
                            found.append(key.value)
        
        return found
    
    def _check_sql_injection(self, node: ast.FunctionDef):
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                if isinstance(child.func, ast.Attribute):
                    if child.func.attr == 'execute':
                        # Check if first argument uses f-string or % formatting
                        if child.args:
                            arg = child.args[0]
                            if isinstance(arg, ast.JoinedStr):  # f-string
                                self.findings.append(Finding(
                                    rule_id="AA005",
                                    severity="error",
                                    title="Raw SQL queries",
                                    description="SQL query uses f-string formatting (SQL injection risk)",
                                    file=self.filepath,
                                    line=child.lineno,
                                    code=ast.get_source_segment(source, child) or "cursor.execute(f'...')",
                                    framework=self.framework or self._detect_framework()
                                ))
                            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                                self.findings.append(Finding(
                                    rule_id="AA005",
                                    severity="error",
                                    title="Raw SQL queries",
                                    description="SQL query uses % formatting (SQL injection risk)",
                                    file=self.filepath,
                                    line=child.lineno,
                                    code=ast.get_source_segment(source, child) or "cursor.execute('...' % ...)",
                                    framework=self.framework or self._detect_framework()
                                ))
    
    def _check_verbose_errors(self, node: ast.FunctionDef):
        for child in ast.walk(node):
            if isinstance(child, ast.ExceptHandler):
                # Look for return statements that include exception details
                for stmt in ast.walk(child):
                    if isinstance(stmt, ast.Return):
                        # Check if returning str(e) or exception message
                        if stmt.value and self._contains_exception_message(stmt.value):
                            self.findings.append(Finding(
                                rule_id="AA009",
                                severity="warning",
                                title="Verbose error responses",
                                description="Exception handler returns detailed error information",
                                file=self.filepath,
                                line=stmt.lineno,
                                code=ast.get_source_segment(source, stmt) or "return str(e)",
                                framework=self.framework or self._detect_framework()
                            ))
    
    def _contains_exception_message(self, node) -> bool:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == 'str':
                return True
        if isinstance(node, ast.Dict):
            for value in node.values:
                if self._contains_exception_message(value):
                    return True
        return False
    
    def _is_wildcard_value(self, node) -> bool:
        if isinstance(node, ast.Constant) and node.value == "*":
            return True
        if isinstance(node, ast.List):
            for elt in node.elts:
                if isinstance(elt, ast.Constant) and elt.value == "*":
                    return True
        return False


def scan_file(filepath: Path, framework: Optional[str] = None) -> List[Finding]:
    """Scan a single Python file for security issues."""
    try:
        global source
        source = filepath.read_text()
        analyzer = SecurityAnalyzer(str(filepath), framework)
        return analyzer.analyze(source)
    except Exception as e:
        return []


def scan_path(path: Path, recursive: bool = False, framework: Optional[str] = None) -> List[Finding]:
    """Scan a file or directory for security issues."""
    findings = []
    
    if path.is_file():
        if path.suffix == '.py':
            findings.extend(scan_file(path, framework))
    elif path.is_dir():
        if recursive:
            for py_file in path.rglob('*.py'):
                findings.extend(scan_file(py_file, framework))
        else:
            for py_file in path.glob('*.py'):
                findings.extend(scan_file(py_file, framework))
    
    return findings


def filter_findings(findings: List[Finding], min_severity: Severity, 
                   ignored_rules: Set[str]) -> List[Finding]:
    """Filter findings by severity and ignored rules."""
    severity_order = {Severity.INFO: 0, Severity.WARNING: 1, Severity.ERROR: 2}
    min_level = severity_order[min_severity]
    
    filtered = []
    for finding in findings:
        if finding.rule_id in ignored_rules:
            continue
        
        finding_severity = Severity(finding.severity)
        if severity_order[finding_severity] >= min_level:
            filtered.append(finding)
    
    return filtered


def format_text(findings: List[Finding]) -> str:
    """Format findings as human-readable text."""
    if not findings:
        return "✓ No security issues found"
    
    output = []
    output.append(f"Found {len(findings)} security issue(s):\n")
    
    for finding in findings:
        output.append(f"{finding.file}:{finding.line}")
        output.append(f"  [{finding.rule_id}] {finding.title} ({finding.severity.upper()})")
        output.append(f"  {finding.description}")
        output.append(f"  Framework: {finding.framework}")
        if finding.code:
            output.append(f"  Code: {finding.code[:80]}...")
        output.append("")
    
    return "\n".join(output)


def format_json(findings: List[Finding]) -> str:
    """Format findings as JSON."""
    return json.dumps([asdict(f) for f in findings], indent=2)


def list_rules():
    """Print all available rules."""
    print("Available security rules:\n")
    for rule in RULES:
        print(f"{rule.id}: {rule.title}")
        print(f"  Severity: {rule.severity.value.upper()}")
        print(f"  {rule.description}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="apiaudit - API endpoint security linter for Flask, FastAPI, and Django",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('paths', nargs='*', help='Files or directories to scan')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                       help='Output format (default: text)')
    parser.add_argument('--severity', choices=['info', 'warning', 'error'], 
                       default='info', help='Minimum severity to show')
    parser.add_argument('--ignore', action='append', dest='ignore_rules',
                       help='Ignore specific rule IDs (repeatable)')
    parser.add_argument('--check', action='store_true',
                       help='Exit with code 1 if any issues found (CI mode)')
    parser.add_argument('--list-rules', action='store_true',
                       help='Show all available rules and exit')
    parser.add_argument('--framework', choices=['flask', 'fastapi', 'django'],
                       help='Force framework detection (default: auto-detect)')
    parser.add_argument('-q', '--quiet', action='store_true',
                       help='Only show errors')
    parser.add_argument('-r', '--recursive', action='store_true',
                       help='Scan directories recursively')
    
    args = parser.parse_args()
    
    if args.list_rules:
        list_rules()
        return 0
    
    if not args.paths:
        parser.print_help()
        return 1
    
    # Scan all paths
    all_findings = []
    for path_str in args.paths:
        path = Path(path_str)
        if not path.exists():
            print(f"Error: Path not found: {path_str}", file=sys.stderr)
            return 1
        
        findings = scan_path(path, args.recursive, args.framework)
        all_findings.extend(findings)
    
    # Filter findings
    min_severity = Severity.ERROR if args.quiet else Severity(args.severity)
    ignored_rules = set(args.ignore_rules or [])
    filtered_findings = filter_findings(all_findings, min_severity, ignored_rules)
    
    # Output results
    if args.format == 'json':
        print(format_json(filtered_findings))
    else:
        print(format_text(filtered_findings))
    
    # Exit code
    if args.check and filtered_findings:
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
