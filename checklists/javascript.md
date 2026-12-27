# JavaScript and TypeScript source code review checklist

Applies to Node.js services built on Express, plus Next.js API routes and route handlers. Use it together with the rules in `rules/javascript/` (the rules parse both JavaScript and TypeScript): the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Entry points: `server.js`, `app.js`, `index.js`, `src/main.ts`, `bin/www`, serverless handlers.
- Routing: every `app.get/post/put/delete`, `router.use`, and `app.use("/prefix", router)` in Express; in Next.js, every file under `pages/api/` and `app/**/route.ts`, plus server actions marked `"use server"`.
- Middleware order: authentication, body parsing, CORS, rate limiting, and error handling are wired with `app.use` in order. A route registered before the auth middleware is public.
- Configuration: `.env*` files, `config/`, `process.env` reads and their fallbacks, and Next.js `next.config.js` (rewrites, headers, image domains).
- `package.json` and the lock file: `postinstall` scripts, git or tarball dependencies, very old versions of `express`, `jsonwebtoken`, `lodash`, and `mongoose`.
- Build and CI: `Dockerfile`, `.github/workflows/`, and scripts that print environment variables.
- Test and sample code that is bundled: fixtures, mock servers, and seed scripts.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies` | Every value is chosen by the client | Injection into SQL, shell, paths, URLs |
| `req.url`, `req.originalUrl`, `req.path` | Raw and unnormalized paths | Path traversal, reflected XSS |
| Next.js `request.json()`, `request.nextUrl.searchParams`, `req.query` in `pages/api` | Same trust level as Express | SSRF, redirect, injection |
| Parsed query strings such as `?user[$ne]=x` | Older Express versions build nested objects from query strings | NoSQL operator injection |
| Uploaded files: `file.originalname`, `file.name` | Names chosen by the uploader | Path traversal |
| WebSocket messages, queue payloads, webhook bodies, third-party responses | Often trusted by mistake | Injection, deserialization |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `child_process.exec`, `execSync`, `spawn` with `shell: true` | A shell parses the whole string | Command injection |
| `eval`, `new Function`, `vm.runIn*`, `setTimeout(string)` | Evaluates text as code | Code injection |
| `db.query`, `knex.raw`, `sequelize.query` | Statement text goes to the database | SQL injection |
| `Model.find`, `findOne`, `updateOne` with request objects | Operators in objects change the query | NoSQL injection |
| `axios`, `got`, `fetch`, `http.get` | The server makes the request | SSRF |
| `fs.*`, `res.sendFile`, `res.download` | Touches the file system | Path traversal |
| `res.redirect` | Sends the browser elsewhere | Open redirect |
| `res.send` with HTML, `innerHTML`, `dangerouslySetInnerHTML` | Writes markup into pages | XSS |
| `_.merge`, `_.set`, `_.defaultsDeep` | Walks into `__proto__` | Prototype pollution |
| `Model.create(req.body)` | Whole object comes from the client | Mass assignment |
| `jwt.verify`, `jwt.sign` | Decides who the caller is | Authentication bypass |
| `https.Agent`, `tls.connect`, `NODE_TLS_REJECT_UNAUTHORIZED` | Controls peer verification | Man-in-the-middle |
| `Math.random` | Predictable output | Guessable tokens |

## 3. Dangerous patterns

### 3.1 Shell command built from request data

Vulnerable:

```js
exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
```

Fixed:

```js
execFile("ping", ["-c", "1", "--", req.query.host], (err, out) => res.send(out));
```

How to spot it: `exec`, `execSync`, or `spawn(..., { shell: true })` with `+` or a template literal. An argument array without a shell keeps each value as one argument.

### 3.2 Code evaluated from request data

Vulnerable:

```js
res.send(String(eval(req.query.expr)));
```

Fixed:

```js
const op = OPERATIONS[req.query.op];
res.send(String(op ? op(1, 2) : 0));
```

How to spot it: `eval`, `new Function`, `vm.runInNewContext`, and `setTimeout` or `setInterval` with a string argument.

### 3.3 SQL text built from request data

Vulnerable:

```js
db.query("SELECT id FROM users WHERE name = '" + req.query.name + "'");
```

Fixed:

```js
db.query("SELECT id FROM users WHERE name = ?", [req.query.name]);
```

How to spot it: `+` or template literals feeding `query`, `execute`, `raw`, or `sequelize.query`. Placeholders are `?` for mysql and `$1` for pg.

### 3.4 MongoDB operator injection

Vulnerable:

```js
const user = await User.findOne({ username: req.body.username, password: req.body.password });
```

Fixed:

```js
const user = await User.findOne({ username: String(req.body.username) });
```

How to spot it: request objects or their fields used inside `find`, `findOne`, or `updateOne` filters with no cast to a string or number. A JSON body can carry `{"$ne": null}`.

### 3.5 Server-side request forgery

Vulnerable:

```js
const r = await axios.get(req.query.url);
```

Fixed:

```js
const u = new URL(req.query.url);
if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname)) {
  return res.sendStatus(400);
}
const r = await axios.get(u.toString(), { maxRedirects: 0 });
```

How to spot it: any HTTP client call whose URL is not a constant. Check redirect following and DNS rebinding as well.

### 3.6 File path built from request data

Vulnerable:

```js
fs.readFile(path.join(BASE_DIR, req.query.file), cb);
```

Fixed:

```js
fs.readFile(path.join(BASE_DIR, path.basename(req.query.file)), cb);
```

How to spot it: `path.join` or `+` with a request value ending in an `fs` call, `res.sendFile`, or `res.download`. `res.sendFile(name, { root: BASE_DIR })` confines the lookup.

### 3.7 Open redirect

Vulnerable:

```js
res.redirect(req.query.next);
```

Fixed:

```js
const next = String(req.query.next || "");
const safe = next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\");
res.redirect(safe ? next : "/");
```

How to spot it: `res.redirect` or `NextResponse.redirect` with values named `next`, `return`, `redirect_uri`, or `url`.

### 3.8 Reflected XSS through res.send

Vulnerable:

```js
res.send("<h1>Hello " + req.query.name + "</h1>");
```

Fixed:

```js
res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
```

How to spot it: HTML strings built with request values and passed to `res.send`, `res.write`, or `res.end`. Also review `innerHTML`, `dangerouslySetInnerHTML`, and `v-html` in front-end code.

### 3.9 Prototype pollution through deep merge

Vulnerable:

```js
_.merge(settings, req.body);
```

Fixed:

```js
_.merge(settings, _.pick(req.body, ["theme", "lang"]));
```

How to spot it: `merge`, `defaultsDeep`, `set`, or `zipObjectDeep` where the source object or the path comes from the request.

### 3.10 Mass assignment

Vulnerable:

```js
const user = await User.create(req.body);
```

Fixed:

```js
const user = await User.create({ name: req.body.name, email: req.body.email });
```

How to spot it: `req.body` passed whole to `create`, `new Model`, `findByIdAndUpdate`, or spread into the object that is.

### 3.11 JWT verified with weak options

Vulnerable:

```js
jwt.verify(token, secret, { ignoreExpiration: true });
```

Fixed:

```js
jwt.verify(token, secret, { algorithms: ["HS256"] });
```

How to spot it: `ignoreExpiration`, `ignoreNotBefore`, `none` in `algorithms`, `jwt.decode` used for trust decisions, and verify calls with no `algorithms` list.

### 3.12 TLS verification disabled

Vulnerable:

```js
const agent = new https.Agent({ rejectUnauthorized: false });
```

Fixed:

```js
const agent = new https.Agent({ ca: fs.readFileSync("internal-ca.pem") });
```

How to spot it: `rejectUnauthorized: false`, `strictSSL: false`, and assignments of `NODE_TLS_REJECT_UNAUTHORIZED` in code or deployment files.

### 3.13 Predictable tokens

Vulnerable:

```js
const resetToken = Math.random().toString(36).slice(2);
```

Fixed:

```js
const resetToken = crypto.randomBytes(32).toString("hex");
```

How to spot it: `Math.random()` assigned to names like `token`, `otp`, `nonce`, `apiKey`, or `sessionId`.

### 3.14 Reflected CORS origin with credentials

Vulnerable:

```js
app.use(cors({ origin: true, credentials: true }));
```

Fixed:

```js
app.use(cors({ origin: ["https://app.example.test"], credentials: true }));
```

How to spot it: `origin: true`, a callback that returns true for every origin, or headers copied from `req.headers.origin`, combined with credentials.

### 3.15 Hardcoded credentials

Vulnerable:

```js
const JWT_SECRET = "s3cr3t-value-9d8f7a";
```

Fixed:

```js
const JWT_SECRET = process.env.JWT_SECRET;
```

How to spot it: credential-named constants, object properties, and pool or SMTP configuration with literal passwords. Check git history too.

### 3.16 Manual-only checks

No rule covers these, so read for them:

- Routes missing authentication or authorization, especially Next.js route handlers and server actions, which are public endpoints.
- Object-level authorization (IDOR): `findById(req.params.id)` without checking ownership.
- CSRF protection for cookie-authenticated routes, and session cookies without `Secure`, `HttpOnly`, or `SameSite`.
- Regular expressions built from user input or with catastrophic backtracking (ReDoS), and request bodies without size limits.
- Secrets in logs: `console.log(req.headers)` and logging whole request objects.
- Races in check-then-act code (stock, balance, coupon) that are not atomic.
- Front-end code that writes `location.hash` or `document.referrer` into the DOM.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '\b(exec|execSync)\(|spawn(Sync)?\(.*shell'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '\beval\(|new Function\(|vm\.run'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '\.(query|execute|raw)\(.*(\+|`)'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '\.(find|findOne|updateOne|deleteOne)\(.*req\.(body|query)'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '(axios|got|fetch|http\.get|https\.get)\('
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' 'res\.(sendFile|download|redirect)\('
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '_\.(merge|set|defaultsDeep)\('
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '\.create\(req\.body|new [A-Z]\w*\(req\.body'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' 'ignoreExpiration|rejectUnauthorized|NODE_TLS_REJECT_UNAUTHORIZED'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' 'Math\.random\(\)'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' 'origin:\s*true|dangerouslySetInnerHTML|innerHTML'
rg -n -g '*.{js,ts,mjs,cjs,jsx,tsx}' -g '!node_modules' '(secret|password|apiKey|token)\s*[:=]\s*["\x27]'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Include *.js,*.ts | Where-Object { $_.FullName -notmatch 'node_modules' } | Select-String -Pattern '\b(exec|execSync)\('
Get-ChildItem -Recurse -Include *.js,*.ts | Where-Object { $_.FullName -notmatch 'node_modules' } | Select-String -Pattern '\beval\(|new Function\('
Get-ChildItem -Recurse -Include *.js,*.ts | Where-Object { $_.FullName -notmatch 'node_modules' } | Select-String -Pattern 'rejectUnauthorized|ignoreExpiration'
Get-ChildItem -Recurse -Include *.js,*.ts | Where-Object { $_.FullName -notmatch 'node_modules' } | Select-String -Pattern 'res\.(sendFile|download|redirect)\('
Get-ChildItem -Recurse -Include *.js,*.ts | Where-Object { $_.FullName -notmatch 'node_modules' } | Select-String -Pattern 'Math\.random\(\)'
```

## 5. Framework gotchas

- Express: older versions parse `a[b]=c` query strings into nested objects, which makes operator injection possible through the URL; `express.json()` accepts large bodies unless `limit` is set; `app.set("trust proxy", true)` lets clients spoof their IP through forwarding headers; the default error handler prints stack traces when `NODE_ENV` is not `production`.
- Express session and cookie packages: default or short secrets, missing cookie flags, and `saveUninitialized` settings that create sessions for anonymous visitors.
- `cors()` with no options allows every origin; `origin: true` reflects the request origin.
- Next.js: API routes and route handlers have no authentication by default; variables prefixed `NEXT_PUBLIC_` are shipped to the browser; props returned from `getServerSideProps` are serialized into the page, so secrets can leak there; authorization implemented only in middleware depends on its `matcher` covering every route; `next.config.js` rewrites to internal hosts and permissive image domains widen SSRF reach.
- MongoDB drivers and Mongoose accept operator objects unless the schema casts types; `strictQuery` settings change that behavior between versions.
- Test and sample code shipped to production: mock auth middleware, seed admin users, and debug routes.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the function wired to a route, a queue consumer, or a script argument that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from a constant, an environment variable, or a number (`Number(...)`, `parseInt`)?
3. Sanitization: is there an allow-list, `path.basename`, `encodeURIComponent`, an escaping helper, a cast to string, or a bound parameter on every path between source and sink?
4. Authentication: does the route require a verified session, and does that session already let the caller do the equivalent action?
5. Deployment context: is this a build script, a test helper, or a development-only server?
6. Impact: what can the attacker actually reach (which rows, which files, which network)?

## 7. Final review checklist

- [ ] Every route and handler listed and mapped to its authentication and authorization checks
- [ ] Object ownership verified wherever an id comes from the request
- [ ] No shell invocation or code evaluation built from request data
- [ ] All SQL parameterized; MongoDB filters cast to primitives or sanitized
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] File paths from requests reduced to base names or confined with a root
- [ ] Redirect targets validated
- [ ] Output escaped or returned as JSON; no raw HTML from request data
- [ ] Deep merges and bulk model writes use picked fields only
- [ ] JWT verification pins algorithms and requires expiry
- [ ] TLS verification on; no process-wide override
- [ ] Tokens generated with `crypto`, never `Math.random`
- [ ] CORS origins come from an allow-list when credentials are enabled
- [ ] No credentials in source, history, or sample configuration
- [ ] Body size limits, cookie flags, and CSRF protection checked
- [ ] Logs free of tokens, cookies, and request dumps

## 8. Related rules

| Rule | What it finds |
|---|---|
| [js-command-injection-child-process-exec](../rules/javascript/js-command-injection-child-process-exec.yaml) | Request data reaching `exec` and shell-enabled `spawn` |
| [js-code-injection-eval-new-function](../rules/javascript/js-code-injection-eval-new-function.yaml) | Request data evaluated as code |
| [js-sql-injection-query-string-build](../rules/javascript/js-sql-injection-query-string-build.yaml) | Request data built into SQL text |
| [js-nosql-injection-mongo-operator-object](../rules/javascript/js-nosql-injection-mongo-operator-object.yaml) | Request objects used as MongoDB filters |
| [js-ssrf-http-client-user-url](../rules/javascript/js-ssrf-http-client-user-url.yaml) | Request-controlled outgoing URLs |
| [js-path-traversal-user-path-fs](../rules/javascript/js-path-traversal-user-path-fs.yaml) | Request data reaching file APIs |
| [js-open-redirect-res-redirect-user-url](../rules/javascript/js-open-redirect-res-redirect-user-url.yaml) | Request-controlled redirect targets |
| [js-xss-express-res-send-reflected](../rules/javascript/js-xss-express-res-send-reflected.yaml) | Request data written into HTML responses |
| [js-prototype-pollution-merge-user-object](../rules/javascript/js-prototype-pollution-merge-user-object.yaml) | Request objects deep-merged into other objects |
| [js-mass-assignment-orm-req-body](../rules/javascript/js-mass-assignment-orm-req-body.yaml) | Whole request bodies passed to model writes |
| [js-jwt-verify-insecure-options](../rules/javascript/js-jwt-verify-insecure-options.yaml) | JWT checks weakened by options |
| [js-tls-verification-disabled](../rules/javascript/js-tls-verification-disabled.yaml) | `rejectUnauthorized: false` and similar overrides |
| [js-crypto-math-random-token](../rules/javascript/js-crypto-math-random-token.yaml) | `Math.random` used for tokens and codes |
| [js-cors-reflected-origin-credentials](../rules/javascript/js-cors-reflected-origin-credentials.yaml) | Reflected origins combined with credentials |
| [js-secrets-hardcoded-credential-literal](../rules/javascript/js-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code |
