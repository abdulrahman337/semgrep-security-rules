# PHP source code review checklist

Applies to Laravel applications and plain PHP code. Use it together with the rules in `rules/php/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Entry points: `public/index.php`, `index.php`, front controllers, `artisan` commands, queue workers, and scheduled tasks.
- Routing: Laravel `routes/web.php`, `routes/api.php`, and route groups with their middleware; in plain PHP, every file reachable under the web root, because each one is an endpoint.
- Middleware and authentication: `app/Http/Kernel.php` or `bootstrap/app.php`, `auth` and `can` middleware on routes, `authorize()` in form requests, and policies.
- Configuration: `.env` and `.env.example` files, `config/*.php`, `APP_DEBUG`, `APP_KEY`, session and cookie settings, trusted proxies, and CORS configuration.
- Dependencies: `composer.json` and `composer.lock` (old framework versions, abandoned packages, packages installed from git), plus `vendor/` committed by mistake.
- Web server files: `.htaccess`, `nginx.conf`, upload directories that execute PHP, and exposed files such as `.env`, `.git`, backups, and `phpinfo.php`.
- `php.ini` settings in the repository or Dockerfile: `display_errors`, `allow_url_include`, `open_basedir`, and `disable_functions`.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE` | Every value is chosen by the client | Injection into SQL, shell, paths, URLs |
| `$_FILES['f']['name']`, `$_FILES['f']['type']` | Name and type are client supplied | Path traversal, malicious upload |
| `$_SERVER['HTTP_*']`, `QUERY_STRING`, `REQUEST_URI`, `PHP_SELF` | Headers and raw URLs | Host header attacks, reflected XSS |
| Laravel `$request->input()`, `$request->all()`, `$request->query()`, `request()->header()` | Same trust level as superglobals | Mass assignment, injection |
| `php://input`, `file_get_contents('php://input')` | Raw request body | Deserialization, XXE |
| Queue payloads, webhook bodies, third-party API responses, database rows written by users | Often trusted by mistake | Second-order injection, stored XSS |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, backticks | Runs a shell command | Command injection |
| `eval`, `include`, `require`, `call_user_func`, `assert` | Runs or loads code | Code execution, file inclusion |
| `mysqli_query`, `PDO::query`, `DB::select`, `whereRaw`, `orderByRaw` | Statement text goes to the database | SQL injection |
| `unserialize`, `igbinary_unserialize` | Instantiates attacker-named classes | Object injection |
| `simplexml_load_*`, `DOMDocument::loadXML` with flags | Resolves entities | XXE |
| `curl_*`, `file_get_contents(url)`, Guzzle, `Http::get` | The server makes the request | SSRF |
| `fopen`, `readfile`, `file_put_contents`, `unlink`, `Storage::*`, `move_uploaded_file` | Touches the file system | Path traversal, arbitrary file write |
| `echo`, `print`, `{!! !!}` in Blade | Writes markup into pages | XSS |
| `header('Location: ...')`, `redirect()` | Sends the browser elsewhere | Open redirect |
| `md5`, `sha1`, `rand`, `mt_rand`, `uniqid` | Weak hashes and predictable values | Password and token weaknesses |
| `$guarded = []`, `Model::unguard()` | Turns off mass-assignment protection | Mass assignment |

## 3. Dangerous patterns

### 3.1 Shell command built from request data

Vulnerable:

```php
system("ping -c 1 " . $_GET['host']);
```

Fixed:

```php
system("ping -c 1 " . escapeshellarg($_GET['host']));
```

How to spot it: any shell function or backtick with `.` concatenation or an interpolated variable. `escapeshellarg` quotes a single argument; validation against an allow-list is stronger.

### 3.2 Code or file inclusion from request data

Vulnerable:

```php
include "pages/" . $_GET['page'] . ".php";
```

Fixed:

```php
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include 'pages/' . ($pages[$_GET['page']] ?? 'home.php');
```

How to spot it: `include`, `require`, `eval`, `assert`, or `call_user_func` with a variable that traces back to a request value.

### 3.3 SQL text built from request data

Vulnerable:

```php
$rows = $pdo->query("SELECT id FROM users WHERE name = '" . $_GET['name'] . "'");
```

Fixed:

```php
$stmt = $pdo->prepare("SELECT id FROM users WHERE name = ?");
$stmt->execute([$_GET['name']]);
```

How to spot it: `.` or `sprintf` feeding `query`, `mysqli_query`, `DB::select`, `whereRaw`, `orderByRaw`, or `selectRaw`. Query builder calls such as `where('name', $name)` are parameterized.

### 3.4 Unserializing request data

Vulnerable:

```php
$prefs = unserialize($_COOKIE['prefs']);
```

Fixed:

```php
$prefs = json_decode($_COOKIE['prefs'], true);
```

How to spot it: `unserialize` on cookies, form fields, cache entries, or queue payloads. If it cannot be removed, pass `['allowed_classes' => false]` and sign the value. Also check `phar://` paths reaching file functions on old PHP versions.

### 3.5 XML parsed with entity substitution

Vulnerable:

```php
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
```

Fixed:

```php
$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);
```

How to spot it: `LIBXML_NOENT`, `LIBXML_DTDLOAD`, and `libxml_disable_entity_loader(false)`.

### 3.6 Server-side request forgery

Vulnerable:

```php
$body = file_get_contents($_POST['feed']);
```

Fixed:

```php
$parts = parse_url($_POST['feed']);
if (($parts['scheme'] ?? '') !== 'https' || !in_array($parts['host'] ?? '', ALLOWED_HOSTS, true)) {
    abort(400);
}
$body = file_get_contents($_POST['feed']);
```

How to spot it: `curl_init`, `CURLOPT_URL`, `file_get_contents`, `get_headers`, `SoapClient`, Guzzle, and `Http::` calls whose URL is not a constant. `file_get_contents` also reads local files and `php://` wrappers.

### 3.7 File path built from request data

Vulnerable:

```php
readfile('/srv/files/' . $_GET['file']);
```

Fixed:

```php
readfile('/srv/files/' . basename($_GET['file']));
```

How to spot it: `.` concatenation with request values or `$_FILES[...]['name']` ending in `fopen`, `readfile`, `unlink`, `move_uploaded_file`, or `Storage::*`.

### 3.8 Output that is not escaped

Vulnerable:

```php
echo "<h1>Hello " . $_GET['name'] . "</h1>";
```

Fixed:

```php
echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</h1>";
```

How to spot it: `echo`, `print`, `printf`, or `die` with request values, and Blade `{!! $value !!}`. `{{ $value }}` in Blade escapes by default.

### 3.9 Open redirect

Vulnerable:

```php
header("Location: " . $_GET['next']);
```

Fixed:

```php
$next = $_GET['next'] ?? '/';
$safe = str_starts_with($next, '/') && !str_starts_with($next, '//') && !str_starts_with($next, '/\\');
header('Location: ' . ($safe ? $next : '/'));
```

How to spot it: `header('Location: ...')`, `redirect($request->input('next'))`, `redirect()->away(...)`, and `wp_redirect`. Laravel's `redirect()->route(...)` is safe.

### 3.10 TLS verification disabled

Vulnerable:

```php
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
```

Fixed:

```php
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_CAINFO, '/etc/ssl/certs/internal-ca.pem');
```

How to spot it: `CURLOPT_SSL_VERIFYPEER` or `VERIFYHOST` set to `false` or `0`, Guzzle `'verify' => false`, `Http::withoutVerifying()`, and stream contexts with `verify_peer` false.

### 3.11 Weak password hashing and predictable tokens

Vulnerable:

```php
$hash = md5($password);
$resetToken = md5(uniqid(rand(), true));
```

Fixed:

```php
$hash = password_hash($password, PASSWORD_ARGON2ID);
$resetToken = bin2hex(random_bytes(32));
```

How to spot it: `md5` or `sha1` on passwords, and `rand`, `mt_rand`, `uniqid`, or `str_shuffle` feeding names such as `token`, `reset_code`, `otp`, or `api_key`.

### 3.12 Mass assignment in Eloquent

Vulnerable:

```php
protected $guarded = [];
// ...
Account::create($request->all());
```

Fixed:

```php
protected $fillable = ['name', 'email'];
// ...
Account::create($request->validated());
```

How to spot it: `$guarded = []`, `Model::unguard()`, and `create`, `fill`, `update`, or `forceFill` fed with `$request->all()`.

### 3.13 Debug output and hardcoded credentials

Vulnerable:

```php
ini_set('display_errors', '1');
$dbPassword = 'Pg-Pa55w0rd-2024';
```

Fixed:

```php
ini_set('display_errors', '0');
$dbPassword = getenv('DB_PASSWORD');
```

How to spot it: `phpinfo()`, `display_errors` on, `APP_DEBUG=true` in deployed configuration, dumps of `$_SERVER` or `$_ENV`, and credential-named variables, constants, or `env('NAME', 'fallback')` defaults with real values.

### 3.14 Manual-only checks

No rule covers these, so read for them:

- Missing authentication or authorization on a route, controller method, or standalone PHP file; Laravel routes outside the `auth` middleware group; policies that exist but are never called.
- Object-level authorization (IDOR): `Model::find($request->id)` without checking ownership.
- File uploads: extension and MIME checks done on client-supplied values, uploads stored under the web root, and uploaded files that can execute as PHP.
- Type juggling: loose comparisons (`==`) on tokens, hashes, and passwords; `strcmp` returning `null` for arrays; `in_array` without strict mode.
- Session handling: session fixation, missing `session_regenerate_id` after login, and cookie flags.
- CSRF protection removed from routes (`VerifyCsrfToken::$except`), and `X-Forwarded-*` headers trusted without a proxy.
- Race conditions in balance, stock, and coupon code that use read-then-write without `DB::transaction` and `lockForUpdate`.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n -g '*.php' '\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\('
rg -n -g '*.php' '\b(eval|assert|call_user_func|create_function)\s*\(|\b(include|require)(_once)?\s*[\(\$"\x27]'
rg -n -g '*.php' '(mysqli_query|->query|DB::select|DB::statement|whereRaw|orderByRaw|selectRaw)\s*\(.*(\.|sprintf)'
rg -n -g '*.php' '\bunserialize\s*\(|igbinary_unserialize'
rg -n -g '*.php' 'LIBXML_NOENT|LIBXML_DTDLOAD|libxml_disable_entity_loader'
rg -n -g '*.php' 'curl_init|CURLOPT_URL|file_get_contents\s*\(\s*\$|get_headers|SoapClient|Http::(get|post)'
rg -n -g '*.php' '\b(fopen|readfile|file_put_contents|unlink|move_uploaded_file)\s*\(|Storage::(get|download|delete)'
rg -n -g '*.php' 'echo\s+.*\$_(GET|POST|REQUEST|COOKIE)|\{!!'
rg -n -g '*.php' 'header\s*\(\s*["\x27]Location|->away\(|wp_redirect'
rg -n -g '*.php' 'CURLOPT_SSL_VERIFY|verify.\s*=>\s*false|withoutVerifying|verify_peer'
rg -n -g '*.php' '\b(md5|sha1)\s*\(|\b(rand|mt_rand|uniqid|str_shuffle)\s*\('
rg -n -g '*.php' '\$guarded\s*=\s*\[\s*\]|::unguard\(|->all\(\)\)'
rg -n -g '*.php' 'phpinfo|display_errors|APP_DEBUG|var_dump\(\$_(SERVER|ENV)'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern '\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\('
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern '\b(eval|assert|call_user_func)\s*\('
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern '\bunserialize\s*\('
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern 'LIBXML_NOENT|LIBXML_DTDLOAD'
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern 'CURLOPT_SSL_VERIFY|withoutVerifying'
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern '\$guarded\s*=\s*\[\s*\]|::unguard\('
Get-ChildItem -Recurse -Filter *.php | Select-String -Pattern 'phpinfo|display_errors|APP_DEBUG'
```

## 5. Framework gotchas

- Laravel: `APP_DEBUG=true` shows stack traces and environment values (Ignition) to visitors; a leaked `APP_KEY` allows forging encrypted cookies and, on old versions, remote code execution through deserialization; `$request->all()` includes every field the client sends; `DB::raw` and the `*Raw` query builder methods bypass parameterization; route model binding does not check ownership.
- Blade: `{{ }}` escapes, `{!! !!}` does not; JavaScript and attribute contexts need extra care even when `{{ }}` is used.
- Laravel authorization: middleware groups decide which routes need `auth`; controllers that call `$this->authorize()` only in some methods leave the others open; API routes need their own throttling.
- Plain PHP: every `.php` file under the web root is an endpoint, including leftover test, backup, and installer files; `register_globals`-style code (`extract($_POST)`, `$$name`) lets clients overwrite variables.
- Loose typing: `==` between a string and a number or `0e...` hash strings can make unequal values compare equal; use `===` and `hash_equals`.
- Uploads: `.htaccess` or `.user.ini` uploads and double extensions (`shell.php.jpg`) bypass naive filters when the upload directory is served by the PHP handler.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the code reachable from a route, a public PHP file, a queue worker, or a command that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from a constant, configuration, or a number (`intval`, `(int)`)?
3. Sanitization: is there an allow-list, `basename`, `escapeshellarg`, `htmlspecialchars`, a bound parameter, or a fixed first path segment on every path between source and sink?
4. Authentication: does the route require a verified session, and does that session already let the caller do the equivalent action?
5. Deployment context: is this a test, a seeder, a migration, or an installer that is removed or blocked in production?
6. Impact: what can the attacker actually reach (which rows, which files, which network)?

## 7. Final review checklist

- [ ] Every route and public PHP file listed and mapped to its authentication and authorization checks
- [ ] Object ownership verified wherever an id comes from the request
- [ ] No shell, `eval`, or `include` built from request data
- [ ] All SQL uses bound parameters; identifiers come from allow-lists
- [ ] No `unserialize` on untrusted data; XML parsed without entity substitution
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] File paths reduced to base names or generated on the server; uploads stored outside the web root
- [ ] Output escaped (`htmlspecialchars`, `{{ }}`); `{!! !!}` reviewed
- [ ] Redirect targets validated
- [ ] TLS verification on in every client
- [ ] Passwords hashed with `password_hash`; tokens from `random_bytes`
- [ ] Models list `$fillable` or use validated data
- [ ] `APP_DEBUG` off, `display_errors` off, no `phpinfo()` endpoint, no credentials in source
- [ ] Strict comparisons for secrets and tokens (`hash_equals`)
- [ ] CSRF protection, session settings, and cookie flags reviewed

## 8. Related rules

| Rule | What it finds |
|---|---|
| [php-command-injection-shell-exec](../rules/php/php-command-injection-shell-exec.yaml) | Request data reaching shell functions |
| [php-code-injection-eval-include](../rules/php/php-code-injection-eval-include.yaml) | Request data in `eval`, `include`, and callables |
| [php-sql-injection-query-concat](../rules/php/php-sql-injection-query-concat.yaml) | Request data built into SQL text |
| [php-deserialization-unserialize-untrusted](../rules/php/php-deserialization-unserialize-untrusted.yaml) | Request data reaching `unserialize` |
| [php-xxe-simplexml-libxml-noent](../rules/php/php-xxe-simplexml-libxml-noent.yaml) | Entity-substituting XML flags |
| [php-ssrf-curl-file-get-contents-user-url](../rules/php/php-ssrf-curl-file-get-contents-user-url.yaml) | Request-controlled outgoing URLs |
| [php-path-traversal-user-path-file](../rules/php/php-path-traversal-user-path-file.yaml) | Request data and upload names in file paths |
| [php-xss-echo-unescaped-user-input](../rules/php/php-xss-echo-unescaped-user-input.yaml) | Request data echoed without escaping |
| [php-open-redirect-header-location-user-url](../rules/php/php-open-redirect-header-location-user-url.yaml) | Request-controlled redirect targets |
| [php-tls-verification-disabled](../rules/php/php-tls-verification-disabled.yaml) | TLS verification switched off |
| [php-crypto-weak-hash-password-md5-sha1](../rules/php/php-crypto-weak-hash-password-md5-sha1.yaml) | MD5 and SHA-1 on credentials |
| [php-crypto-insecure-random-token](../rules/php/php-crypto-insecure-random-token.yaml) | Predictable generators for tokens |
| [php-mass-assignment-laravel-guarded-empty](../rules/php/php-mass-assignment-laravel-guarded-empty.yaml) | Unguarded models and `$request->all()` writes |
| [php-config-debug-and-info-exposure](../rules/php/php-config-debug-and-info-exposure.yaml) | `phpinfo`, error display, and debug flags |
| [php-secrets-hardcoded-credential-literal](../rules/php/php-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code and config |
