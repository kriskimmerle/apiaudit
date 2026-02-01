# apiaudit

**API endpoint security linter for Flask, FastAPI, and Django**

A pure Python static analysis tool that finds security issues in your API endpoints. Zero dependencies, uses only Python's standard library.

## Features

- 🔍 **Static analysis** - No runtime overhead, scans source code directly
- 🎯 **Framework-aware** - Understands Flask, FastAPI, and Django routing patterns
- 🚫 **Zero dependencies** - Uses only Python stdlib (ast module)
- 🔧 **CI/CD ready** - Exit codes and JSON output for automation
- 📝 **10 security rules** - Covers authentication, CORS, SQL injection, and more

## Installation

```bash
# Clone the repo
git clone https://github.com/kriskimmerle/apiaudit.git
cd apiaudit

# Make executable
chmod +x apiaudit.py

# Optional: symlink to PATH
ln -s $(pwd)/apiaudit.py /usr/local/bin/apiaudit
```

Or install via pip (if published):

```bash
pip install apiaudit
```

## Quick Start

```bash
# Scan a single file
apiaudit app.py

# Scan a directory recursively
apiaudit -r src/

# CI mode (exit 1 if issues found)
apiaudit --check app.py

# JSON output for tooling
apiaudit --format json app.py

# Only show errors
apiaudit -q app.py

# Ignore specific rules
apiaudit --ignore AA004 --ignore AA006 app.py
```

## Security Rules

### AA001: Missing authentication (ERROR)
Endpoint has no authentication decorator or dependency.

**Flask**: Missing `@login_required`, `@jwt_required`  
**FastAPI**: No `Depends()` with security scheme  
**Django**: No `@login_required`, `LoginRequiredMixin`

**Example (bad)**:
```python
@app.route('/api/users')
def get_users():
    return jsonify(users)
```

**Example (good)**:
```python
@app.route('/api/users')
@login_required
def get_users():
    return jsonify(users)
```

---

### AA002: Wildcard CORS (ERROR)
CORS configured to allow all origins (`*`).

**Example (bad)**:
```python
CORS(app, origins="*")
# or
CORS_ORIGIN_ALLOW_ALL = True  # Django
```

**Example (good)**:
```python
CORS(app, origins=["https://example.com"])
```

---

### AA003: Debug mode enabled (ERROR)
Debug mode is enabled in production code.

**Example (bad)**:
```python
app.run(debug=True)
# or
DEBUG = True  # Django settings
```

**Example (good)**:
```python
app.run(debug=False)
```

---

### AA004: Missing rate limiting (WARNING)
No rate limiting middleware or decorator detected.

**Example (good)**:
```python
from flask_limiter import Limiter
limiter = Limiter(app=app)
```

---

### AA005: Raw SQL queries (ERROR)
SQL query uses string formatting instead of parameterized queries. SQL injection risk.

**Example (bad)**:
```python
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
```

**Example (good)**:
```python
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

---

### AA006: Missing input validation (WARNING)
Endpoint accepts request data without validation.

**Example (bad)**:
```python
@app.post('/api/data')
def create_data():
    data = request.json  # Used directly without schema
    return jsonify(data)
```

**Example (good)**:
```python
@app.post('/api/data')
def create_data():
    schema.validate(request.json)  # Validated
    return jsonify({'status': 'ok'})
```

---

### AA007: Sensitive data in response (ERROR)
Response contains sensitive field names like `password`, `secret`, `token`, `ssn`, `credit_card`.

**Example (bad)**:
```python
return jsonify({
    'username': 'admin',
    'password': 'secret123',
    'api_token': 'xyz'
})
```

**Example (good)**:
```python
return jsonify({
    'username': 'admin',
    'email': 'admin@example.com'
})
```

---

### AA008: Missing HTTPS enforcement (WARNING)
No HTTPS redirect middleware, `SESSION_COOKIE_SECURE=False`, no `Strict-Transport-Security`.

**Example (bad)**:
```python
SESSION_COOKIE_SECURE = False  # Django
```

**Example (good)**:
```python
SESSION_COOKIE_SECURE = True
```

---

### AA009: Verbose error responses (WARNING)
Exception handler returns full tracebacks or exception messages to clients.

**Example (bad)**:
```python
@app.errorhandler(Exception)
def handle_error(e):
    return jsonify({'error': str(e)}), 500
```

**Example (good)**:
```python
@app.errorhandler(Exception)
def handle_error(e):
    return jsonify({'error': 'Internal server error'}), 500
```

---

### AA010: Missing CSRF protection (WARNING)
Forms/state-changing endpoints without CSRF tokens (Django/Flask-WTF).

**Note**: This is primarily detected at the settings/middleware level.

---

## CLI Reference

```
usage: apiaudit [OPTIONS] PATH [PATH...]

options:
  --format {text,json}          Output format (default: text)
  --severity {info,warning,error}  Minimum severity to show
  --ignore RULE_ID              Ignore specific rules (repeatable)
  --check                       Exit 1 if any issues found (CI mode)
  --list-rules                  Show all rules and exit
  --framework {flask,fastapi,django}  Force framework (default: auto-detect)
  -q, --quiet                   Only show errors
  -r, --recursive               Scan directories recursively
```

## Examples

See the `examples/` directory for:
- `flask_bad.py` - Flask app with vulnerabilities
- `flask_good.py` - Flask app with security best practices
- `fastapi_bad.py` - FastAPI app with vulnerabilities
- `fastapi_good.py` - FastAPI app with security best practices
- `django_bad_views.py` - Django views with issues
- `django_bad_settings.py` - Django settings with issues

## How It Works

apiaudit uses Python's `ast` module to parse source code and analyze:
- Function decorators to detect routing and auth patterns
- Database queries for SQL injection patterns
- Response dictionaries for sensitive field names
- Settings/config for security misconfigurations

No code is executed - everything is static analysis.

## Limitations

- Static analysis only - cannot detect runtime behavior
- May produce false positives (review all findings)
- Framework detection based on imports (may need --framework flag)
- Does not check external dependencies or libraries

## Contributing

Contributions welcome! To add a new rule:
1. Add the rule to `RULES` list
2. Implement detection logic in `SecurityAnalyzer`
3. Add test cases to `examples/`

## License

MIT License - see LICENSE file

## Author

Built by [@kriskimmerle](https://github.com/kriskimmerle)

---

**Happy auditing! 🔒**
