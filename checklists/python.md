# Python source code review checklist

Applies to Flask, Django (including Django REST framework), and FastAPI services. Use it together with the rules in `rules/python/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Entry points: `app.py`, `wsgi.py`, `asgi.py`, `manage.py`, `main.py`, Celery task modules, and management commands.
- Routing: Flask `@app.route` and blueprints, Django `urls.py` (every `path(`, `re_path(`, and `include(`), FastAPI `@app.get` decorators and `include_router`. Write down every route and who may call it.
- Authentication wiring: Flask `before_request` hooks and login decorators, Django `MIDDLEWARE` and `LoginRequiredMixin`, DRF `DEFAULT_PERMISSION_CLASSES` and per-view `permission_classes`, FastAPI `Depends(...)` security dependencies at route and router level.
- Settings: Django `settings.py` (`DEBUG`, `ALLOWED_HOSTS`, `SECRET_KEY`, cookie flags, CORS, `CSRF_TRUSTED_ORIGINS`), Flask `app.config`, pydantic settings classes, `.env` loading.
- Dependency manifests: `requirements.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile`. Look for unpinned versions, git or URL dependencies, and private index configuration.
- Build and CI files: `Dockerfile` (user, copied secrets), `docker-compose.yml`, and `.github/workflows/`.
- Serialization boundaries: pickled cache or session backends, Celery serializer settings, YAML configuration loaders.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| Flask `request.args`, `request.form`, `request.values`, `request.cookies`, `request.headers` | Every value is chosen by the client | Injection into SQL, shell, paths, URLs |
| `request.json`, `request.get_json()`, `request.data`, `request.files` | Whole bodies and uploads | Mass assignment, deserialization, upload filename abuse |
| Django `request.GET`, `request.POST`, `request.COOKIES`, `request.META`, `request.body`, DRF `request.data`, `request.query_params` | Same trust level as the Flask equivalents | Raw SQL, template injection, open redirect |
| FastAPI route parameters, `Query`, `Path`, `Header`, `Body`, pydantic models | Typed, but a `str` is still attacker text | SSRF, path traversal, injection |
| Path converters (`<path:name>`), `file.filename`, archive member names | Names chosen by the sender | Path traversal, zip and tar slip |
| Celery message bodies, webhooks, third-party API responses, database rows written by users | Often trusted by mistake | Deserialization, second-order injection, stored XSS |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `subprocess` with `shell=True`, `os.system`, `os.popen` | A shell parses the whole string | Command injection |
| `cursor.execute`, `Model.objects.raw`, `.extra()`, `RawSQL`, SQLAlchemy `text()` | Statement text is sent to the database | SQL injection |
| `open`, `send_file`, `FileResponse`, `shutil.*`, `os.remove` | Touches the file system | Path traversal, arbitrary file read or write |
| `requests`, `httpx`, `urllib.request.urlopen` | The server makes the request | SSRF |
| `pickle`, `marshal`, `dill`, `jsonpickle`, `yaml.load` | Rebuilds objects from bytes | Remote code execution |
| `render_template_string`, `jinja2.Template`, `mark_safe`, `Markup` | Evaluates or trusts markup | Template injection, XSS |
| `tarfile.extractall`, `zipfile` extraction | Writes files named by the archive | Files written outside the target folder |
| `ssl` contexts, `verify=False` | Controls peer verification | Man-in-the-middle |
| `jwt.decode` | Decides who the caller is | Authentication bypass |
| `random` module | Predictable output | Guessable tokens and reset codes |
| `logging.*` with requests or headers | Writes data to log storage | Secrets in logs |

## 3. Dangerous patterns

### 3.1 Shell command built from request data

Vulnerable:

```python
subprocess.run(f"ping -c 1 {request.args['host']}", shell=True)
```

Fixed:

```python
host = request.args["host"]
if not HOST_RE.fullmatch(host):
    abort(400)
subprocess.run(["ping", "-c", "1", "--", host], check=False)
```

How to spot it: `shell=True`, `os.system`, or `os.popen` with an f-string, `%` formatting, `+`, or `.format`.

### 3.2 SQL text built from request data

Vulnerable:

```python
cur.execute("SELECT id FROM users WHERE name = '%s'" % name)
```

Fixed:

```python
cur.execute("SELECT id FROM users WHERE name = %s", (name,))
```

How to spot it: formatting or concatenation feeding `execute`, `raw`, `extra`, `RawSQL`, or `text`. Normal ORM filters are parameterized; those methods are not. The placeholder style depends on the driver (`?` for sqlite3, `%s` for most others).

### 3.3 File path built from request data

Vulnerable:

```python
with open(os.path.join(BASE_DIR, request.args["file"]), "rb") as handle:
    return handle.read()
```

Fixed:

```python
return send_from_directory(BASE_DIR, request.args["file"])
```

How to spot it: `os.path.join` or `+` with a request value ending in `open`, `send_file`, or `FileResponse`. `os.path.join` discards the base when the second part is absolute and does not stop `..`.

### 3.4 Archive extraction without member checks

Vulnerable:

```python
with tarfile.open(path) as tar:
    tar.extractall(dest)
```

Fixed:

```python
with tarfile.open(path) as tar:
    tar.extractall(dest, filter="data")
```

How to spot it: `extractall` or `extract` on archives that users supplied. The `filter` argument exists in Python 3.12 and in recent security releases of earlier versions, so check the version in use; otherwise validate every member name against the destination yourself.

### 3.5 Server-side request forgery

Vulnerable:

```python
return requests.get(request.args["url"], timeout=5).text
```

Fixed:

```python
parts = urlparse(request.args["url"])
if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
    abort(400)
return requests.get(parts.geturl(), timeout=5, allow_redirects=False).text
```

How to spot it: any HTTP client call whose URL is not a constant. Also check redirect following and DNS rebinding: resolve and validate the address at connection time.

### 3.6 Unpickling attacker data

Vulnerable:

```python
prefs = pickle.loads(base64.b64decode(request.cookies["prefs"]))
```

Fixed:

```python
prefs = json.loads(serializer.loads(request.cookies["prefs"]))  # signed value, data-only format
```

How to spot it: `pickle`, `dill`, `marshal`, or `jsonpickle` applied to anything that came from a cookie, body, queue, or shared cache.

### 3.7 Unsafe YAML loading

Vulnerable:

```python
config = yaml.load(raw, Loader=yaml.Loader)
```

Fixed:

```python
config = yaml.safe_load(raw)
```

How to spot it: `yaml.load` without `SafeLoader`, `yaml.unsafe_load`, and `CLoader` or `UnsafeLoader` arguments.

### 3.8 Template source built from request data

Vulnerable:

```python
return render_template_string("<h1>Hello " + name + "</h1>")
```

Fixed:

```python
return render_template_string("<h1>Hello {{ name }}</h1>", name=name)
```

How to spot it: `render_template_string`, `jinja2.Template`, or `Environment.from_string` with anything but a constant first argument.

### 3.9 HTML marked safe without escaping

Vulnerable:

```python
return HttpResponse(mark_safe("<p>" + bio + "</p>"))
```

Fixed:

```python
return HttpResponse(format_html("<p>{}</p>", bio))
```

How to spot it: `mark_safe`, `Markup`, and the `|safe` template filter applied to values that came from users. `format_html` escapes its arguments.

### 3.10 TLS verification disabled

Vulnerable:

```python
requests.get(url, timeout=5, verify=False)
```

Fixed:

```python
requests.get(url, timeout=5, verify="/etc/ssl/certs/internal-ca.pem")
```

How to spot it: `verify=False`, `ssl._create_unverified_context`, `check_hostname = False`, and `CERT_NONE`. Session-level `session.verify = False` is easy to miss.

### 3.11 JWT decoded without verification

Vulnerable:

```python
claims = jwt.decode(token, options={"verify_signature": False})
```

Fixed:

```python
claims = jwt.decode(token, key, algorithms=["RS256"], options={"require": ["exp", "sub"]})
```

How to spot it: `verify_signature` false, `verify=False`, `none` in `algorithms`, and `get_unverified_claims`. Also check that expiry and audience are required.

### 3.12 Debug mode and hardcoded secret keys

Vulnerable:

```python
DEBUG = True
SECRET_KEY = "dj4ng0-s3cr3t-k3y-8f2a91"
```

Fixed:

```python
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
```

How to spot it: `app.run(debug=True)`, `DEBUG = True`, `use_debugger=True`, and literal values for `SECRET_KEY`, passwords, and tokens. A known secret key lets an attacker forge sessions and signed cookies.

### 3.13 Predictable tokens

Vulnerable:

```python
token = "".join(random.choice(ALPHABET) for _ in range(32))
```

Fixed:

```python
token = secrets.token_urlsafe(32)
```

How to spot it: `random.*` feeding names such as `token`, `reset_code`, `otp`, `api_key`, or `session_id`.

### 3.14 Mass assignment through model forms and serializers

Vulnerable:

```python
class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = "__all__"
```

Fixed:

```python
class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ["id", "email", "display_name"]
        read_only_fields = ["id"]
```

How to spot it: `fields = "__all__"` or `exclude = [...]`, and views that pass `request.data` straight to `Model(**data)` or `update()`.

### 3.15 Manual-only checks

No rule covers these, so read for them:

- Missing authentication or authorization on a route: a Flask view with no login decorator, DRF views that fall back to the default `AllowAny`, FastAPI routes without a security dependency.
- Object-level authorization (IDOR): `Model.objects.get(pk=pk)` without checking that the object belongs to the caller.
- Open redirects: `redirect(request.args["next"])` and Django `HttpResponseRedirect(request.GET["next"])`. This repository has no Python rule for them.
- CSRF protection removed with `@csrf_exempt`, and cookies without `Secure`, `HttpOnly`, or `SameSite`.
- Secrets in logs: `logging.debug(request.headers)` and logging of whole request bodies.
- Races and check-then-act sequences (balance checks, coupon redemption, file existence tests) without `select_for_update` or an atomic update.
- Unbounded uploads or bodies, and user-supplied regular expressions (ReDoS).
- Jinja2 environments created with autoescape off.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n --type py 'subprocess\.(run|call|check_output|check_call|Popen)\(.*shell\s*=\s*True'
rg -n --type py 'os\.(system|popen)\('
rg -n --type py '\.(execute|executemany|raw)\(.*(%|\+|\.format\()'
rg -n --type py '(text|RawSQL|extra)\(\s*f'
rg -n --type py 'verify\s*=\s*False|_create_unverified_context|check_hostname\s*=\s*False'
rg -n --type py 'pickle\.loads?\(|yaml\.(load|unsafe_load)\(|jsonpickle\.decode\('
rg -n --type py 'render_template_string|mark_safe|Markup\(|from_string\('
rg -n --type py 'extractall\(|\.extract\('
rg -n --type py 'debug\s*=\s*True|DEBUG\s*=\s*True|use_debugger'
rg -n --type py '(SECRET_KEY|PASSWORD|API_KEY|TOKEN)\s*=\s*["\x27]'
rg -n --type py '\brandom\.(random|randint|choice|choices|randrange)\('
rg -n --type py 'fields\s*=\s*"__all__"|\bexclude\s*='
rg -n --type py 'jwt\.decode|get_unverified'
rg -n --type py '(requests|httpx)\.(get|post|put|request)\('
rg -n --type py 'csrf_exempt|AllowAny'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'shell\s*=\s*True'
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'os\.(system|popen)\('
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'verify\s*=\s*False'
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'pickle\.loads?\(|yaml\.(load|unsafe_load)\('
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'render_template_string|mark_safe'
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'extractall\('
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'DEBUG\s*=\s*True|debug\s*=\s*True'
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'csrf_exempt|AllowAny'
```

## 5. Framework gotchas

- Flask: `app.run(debug=True)` enables the Werkzeug debugger, which lets anyone who can reach the page run code; the session cookie is only as strong as `SECRET_KEY`; `send_file` with a joined path is the common traversal bug; `request.get_data()` has no size limit unless `MAX_CONTENT_LENGTH` is set.
- Django: `DEBUG = True` leaks settings and tracebacks; an empty or wildcard `ALLOWED_HOSTS` allows host header attacks; `@csrf_exempt` and `CSRF_TRUSTED_ORIGINS` deserve a look; `mark_safe`, `|safe`, and `{% autoescape off %}` switch escaping off; `extra`, `raw`, and `RawSQL` bypass the ORM's parameterization.
- Django REST framework: when `DEFAULT_PERMISSION_CLASSES` is not set, views allow everyone; `ModelSerializer` with `fields = "__all__"` exposes and accepts every column; object permissions are not checked unless `check_object_permissions` runs.
- FastAPI: nothing is authenticated by default, so check every route and router for a security dependency; interactive docs (`/docs`, `/openapi.json`) expose the API surface; response models that return ORM objects can leak fields; `CORSMiddleware` with wildcard origins and credentials needs scrutiny.
- Sample or starter code shipped to production: `if __name__ == "__main__": app.run(debug=True)`, seed users with default passwords, `.env.example` files with real-looking values, management commands that create superusers.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the function wired to a route, a task consumer, or a command line argument that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from a constant, a settings value, or a parsed number (`int()`, `uuid.UUID()`)?
3. Sanitization: is there an allow-list, `secure_filename`, `os.path.basename`, `safe_join`, `shlex.quote`, or a bound parameter on every path between source and sink?
4. Authentication: does the route require a verified session, and does that session already let the caller do the equivalent action?
5. Deployment context: is this a test helper, a one-off migration, or a development-only entry point?
6. Impact: what can the attacker actually reach (which rows, which files, which network)?

## 7. Final review checklist

- [ ] Every route listed and mapped to its authentication and authorization checks
- [ ] Object ownership verified wherever an id comes from the request
- [ ] No shell invocation built from request data
- [ ] All SQL parameterized; identifiers come from allow-lists
- [ ] File paths from requests reduced to base names or confined to a root
- [ ] Archive extraction uses a member filter or validates names
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] No pickle, marshal, or unsafe YAML on untrusted data
- [ ] Template source is constant; user data only passed as context
- [ ] Output marked safe only after escaping or sanitizing
- [ ] TLS verification on everywhere
- [ ] JWT decoding verifies signature, algorithm, expiry, and audience
- [ ] Debug off in production; `SECRET_KEY` and credentials loaded from the environment
- [ ] Tokens and codes generated with `secrets`
- [ ] Serializers and forms list writable fields explicitly
- [ ] Logs free of tokens, cookies, and request dumps
- [ ] Redirect targets validated (manual check)

## 8. Related rules

| Rule | What it finds |
|---|---|
| [python-command-injection-subprocess-shell](../rules/python/python-command-injection-subprocess-shell.yaml) | Request data reaching `shell=True`, `os.system`, `os.popen` |
| [python-sql-injection-raw-query-format](../rules/python/python-sql-injection-raw-query-format.yaml) | Request data formatted into SQL text |
| [python-path-traversal-user-path-open](../rules/python/python-path-traversal-user-path-open.yaml) | Request data reaching file APIs |
| [python-path-traversal-tar-zip-extractall](../rules/python/python-path-traversal-tar-zip-extractall.yaml) | Archive extraction without member checks |
| [python-ssrf-requests-user-url](../rules/python/python-ssrf-requests-user-url.yaml) | Request-controlled outgoing URLs |
| [python-deserialization-pickle-untrusted-data](../rules/python/python-deserialization-pickle-untrusted-data.yaml) | Request data reaching pickle-style loaders |
| [python-deserialization-yaml-unsafe-load](../rules/python/python-deserialization-yaml-unsafe-load.yaml) | `yaml.load` with unsafe loaders |
| [python-ssti-template-string-user-input](../rules/python/python-ssti-template-string-user-input.yaml) | Request data used as template source |
| [python-xss-mark-safe-user-input](../rules/python/python-xss-mark-safe-user-input.yaml) | Request data wrapped in `mark_safe` or `Markup` |
| [python-tls-verification-disabled](../rules/python/python-tls-verification-disabled.yaml) | `verify=False` and unverified contexts |
| [python-jwt-signature-verification-disabled](../rules/python/python-jwt-signature-verification-disabled.yaml) | JWTs decoded without a signature check |
| [python-config-debug-mode-enabled](../rules/python/python-config-debug-mode-enabled.yaml) | Debug flags and diagnostic debuggers enabled |
| [python-secrets-hardcoded-credential-literal](../rules/python/python-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code and settings |
| [python-crypto-insecure-random-token](../rules/python/python-crypto-insecure-random-token.yaml) | `random` used for tokens and codes |
| [python-mass-assignment-modelform-all-fields](../rules/python/python-mass-assignment-modelform-all-fields.yaml) | `fields = "__all__"` and `exclude` lists |
