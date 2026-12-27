# Go source code review checklist

Applies to Go services built on net/http, chi, gorilla/mux, gin, echo, gorm, and sqlx. Use it together with the rules in `rules/go/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- `main.go` and `cmd/*/main.go`: server construction, timeouts, TLS configuration, and which routers are mounted.
- Route registration: `http.HandleFunc`, `mux.HandleFunc`, `r.GET(`, `e.GET(`, chi `r.Get(`. List every route and note which ones sit behind authentication.
- Middleware wiring: the order of `Use(` calls decides which routes are authenticated, rate limited, and logged. Look for routes registered before the auth middleware.
- Configuration loading (environment variables, viper, config files) and default values.
- `go.mod` and `go.sum`: `replace` directives, forked modules, and very old versions of web or crypto libraries.
- `Dockerfile`, CI files under `.github/workflows/`, and Makefiles: build flags, debug endpoints, and secrets passed as build arguments.
- `init()` functions and blank imports such as `_ "net/http/pprof"`, which register handlers without any visible call.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| `r.URL.Query().Get`, `r.FormValue`, `r.PostFormValue` | Fully attacker controlled strings | Injection into SQL, shell, paths, URLs |
| `r.Header.Get`, `r.Cookie` | Clients choose every header and cookie | Trusting identity or role headers |
| `r.URL.Path`, `mux.Vars`, `chi.URLParam`, gin `c.Param`, echo `c.Param` | Path parameters and raw paths | Path traversal, IDOR |
| `json.NewDecoder(r.Body).Decode`, gin `ShouldBindJSON`, echo `Bind` | Whole object comes from the client | Mass assignment, type confusion, unbounded body |
| `multipart.FileHeader.Filename`, archive entry names (`zip.File.Name`, `tar.Header.Name`) | Names are chosen by the uploader | Path traversal, zip slip |
| Message queue payloads, webhook bodies, third-party API responses | Often trusted by mistake | SSRF, deserialization, injection |
| Database content written by users | Second-order input | Stored injection, stored XSS |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `exec.Command`, `exec.CommandContext` | Runs programs; a shell parses the whole string | Command injection |
| `db.Query/Exec/Prepare`, gorm `Raw/Where/Order`, sqlx `Get/Select` | Statement text is sent to the database | SQL injection |
| `os.Open/ReadFile/Create/WriteFile/Remove`, `http.ServeFile` | Touches the file system | Path traversal, arbitrary file read or write |
| `http.Get`, `http.NewRequest`, `client.Do` | Server makes the request | SSRF |
| `http.Redirect` | Sends the browser elsewhere | Open redirect |
| `template.HTML/JS/URL`, `text/template` | Disables escaping | XSS, template injection |
| `tls.Config`, `ssh.InsecureIgnoreHostKey` | Controls peer verification | Man-in-the-middle |
| `jwt.Parse`, `ParseUnverified` | Decides who the caller is | Authentication bypass |
| `cipher.NewCBCEncrypter`, `AEAD.Seal` | IV and nonce handling | Broken confidentiality |
| `log.Printf`, `httputil.DumpRequest` | Writes data to log storage | Secrets in logs |
| `gob.Decode`, `yaml.Unmarshal` into interfaces | Parses structured data | Resource exhaustion, type confusion |

## 3. Dangerous patterns

### 3.1 Shell command built from request data

Vulnerable:

```go
out, _ := exec.Command("sh", "-c", "tar czf out.tgz "+r.URL.Query().Get("dir")).Output()
```

Fixed:

```go
dir := r.URL.Query().Get("dir")
if !allowedDirs[dir] {
	http.Error(w, "bad dir", http.StatusBadRequest)
	return
}
out, _ := exec.Command("tar", "czf", "out.tgz", "--", dir).Output()
```

How to spot it: a shell name followed by `-c` (or `/c`) and a concatenated or formatted string.

### 3.2 SQL text built from request data

Vulnerable:

```go
rows, _ := db.Query("SELECT id FROM users WHERE name = '" + name + "'")
```

Fixed:

```go
rows, _ := db.Query("SELECT id FROM users WHERE name = ?", name)
```

How to spot it: `+`, `fmt.Sprintf`, or `strings.Builder` feeding the first argument of `Query`, `Exec`, `Prepare`, gorm `Raw`, `Where`, or `Order`. The placeholder style depends on the driver (`?` or `$1`).

### 3.3 File path built from request data

Vulnerable:

```go
data, _ := os.ReadFile(filepath.Join(baseDir, r.URL.Query().Get("file")))
```

Fixed:

```go
data, _ := os.ReadFile(filepath.Join(baseDir, filepath.Base(r.URL.Query().Get("file"))))
```

How to spot it: `filepath.Join` or `+` with a request value, ending in an `os.*` call or `http.ServeFile`. `filepath.Join` does not stop `..` from escaping the base.

### 3.4 Archive extraction without a containment check

Vulnerable:

```go
target := filepath.Join(dest, f.Name)
out, _ := os.Create(target)
```

Fixed:

```go
target := filepath.Join(dest, f.Name)
if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
	return errors.New("illegal path")
}
```

How to spot it: loops over `zip.Reader.File` or `tar.Reader.Next()` that join the entry name to a directory with no `HasPrefix`, `IsLocal`, or `..` check.

### 3.5 Server-side request forgery

Vulnerable:

```go
resp, _ := http.Get(r.URL.Query().Get("url"))
```

Fixed:

```go
u, err := url.Parse(r.URL.Query().Get("url"))
if err != nil || u.Scheme != "https" || !allowedHosts[u.Hostname()] {
	http.Error(w, "forbidden destination", http.StatusBadRequest)
	return
}
resp, _ := http.Get(u.String())
```

How to spot it: any HTTP client call whose URL is not a constant. Also check redirects (`CheckRedirect`) and DNS rebinding: resolve and validate the address at dial time.

### 3.6 Open redirect

Vulnerable:

```go
http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
```

Fixed:

```go
next := r.URL.Query().Get("next")
if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
	next = "/"
}
http.Redirect(w, r, next, http.StatusFound)
```

How to spot it: `http.Redirect` or `c.Redirect` with a value read from the request, often named `next`, `return`, or `redirect_uri`.

### 3.7 TLS verification disabled

Vulnerable:

```go
client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
```

Fixed:

```go
client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
```

How to spot it: `InsecureSkipVerify` anywhere outside test code, including assignments after construction and values read from flags.

### 3.8 JWT accepted without proper verification

Vulnerable:

```go
tok, _, _ := jwt.NewParser().ParseUnverified(raw, claims)
```

Fixed:

```go
tok, err := jwt.Parse(raw, keyFunc, jwt.WithValidMethods([]string{"RS256"}))
```

How to spot it: `ParseUnverified`, `UnsafeAllowNoneSignatureType`, `SigningMethodNone`, and key functions that never look at the signing method. Also check that expiry and audience are required.

### 3.9 Static IV or nonce

Vulnerable:

```go
iv := []byte("0123456789abcdef")
cipher.NewCBCEncrypter(block, iv).CryptBlocks(dst, src)
```

Fixed:

```go
iv := make([]byte, aes.BlockSize)
if _, err := io.ReadFull(rand.Reader, iv); err != nil {
	return err
}
```

How to spot it: byte-slice literals, key prefixes, or package-level variables passed as the IV of CBC, CFB, CTR, OFB, or as the nonce of GCM `Seal`.

### 3.10 Reflected CORS origin with credentials

Vulnerable:

```go
w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
w.Header().Set("Access-Control-Allow-Credentials", "true")
```

Fixed:

```go
if origin := r.Header.Get("Origin"); allowedOrigins[origin] {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}
```

How to spot it: the `Origin` header copied into a response header, or CORS libraries configured with allow-all plus credentials.

### 3.11 Identity taken from a client header

Vulnerable:

```go
userID := r.Header.Get("X-User-Id")
```

Fixed:

```go
userID, ok := auth.UserIDFromContext(r.Context()) // set by verified auth middleware
if !ok {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return
}
```

How to spot it: headers named like `X-User-*`, `X-Role`, `X-Admin`, `X-Forwarded-User` used for authorization. They are safe only when a gateway strips and re-sets them.

### 3.12 Sensitive data written to logs

Vulnerable:

```go
dump, _ := httputil.DumpRequest(r, true)
log.Printf("request: %s", dump)
```

Fixed:

```go
log.Printf("method=%s path=%s request_id=%s", r.Method, r.URL.Path, requestID(r))
```

How to spot it: `DumpRequest`, `log.Printf("%v", r.Header)`, and logging of whole structs that contain tokens or passwords.

### 3.13 Hardcoded credentials

Vulnerable:

```go
const apiKey = "k9x7Q2mP4vL8zR1t"
```

Fixed:

```go
apiKey := os.Getenv("SERVICE_API_KEY")
```

How to spot it: credential-named constants, struct fields, and `gin.BasicAuth` accounts with literal passwords. Check git history too.

### 3.14 Manual-only checks

No rule covers these, so read for them:

- Tokens or codes built with `math/rand` instead of `crypto/rand`.
- `io.ReadAll(r.Body)` without `http.MaxBytesReader`, and servers built with `http.ListenAndServe` and no timeouts.
- Check-then-act sequences on files or balances (`os.Stat` then `os.Create`, read then write) that need a lock or an atomic operation.
- Authorization checks that verify login but not ownership of the object (IDOR).

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n --type go 'exec\.Command(Context)?\('
rg -n --type go '"(sh|bash|zsh|cmd|powershell)"\s*,\s*"(-c|/c|/C)"'
rg -n --type go '\.(Query|QueryRow|Exec|Prepare)(Context)?\(.*(\+|Sprintf)'
rg -n --type go '\.(Raw|Where|Order|Joins)\(.*(\+|Sprintf)'
rg -n --type go 'InsecureSkipVerify'
rg -n --type go 'http\.(Get|Post|Head|NewRequest)(WithContext)?\('
rg -n --type go 'filepath\.Join\(.*(Query|FormValue|Param|Vars)'
rg -n --type go 'range .*\.File\b|\.Next\(\)'
rg -n --type go 'template\.(HTML|JS|URL|CSS)\('
rg -n --type go 'ParseUnverified|UnsafeAllowNone|SigningMethodNone'
rg -n --type go 'DumpRequest|Header\)'
rg -n --type go '"math/rand"'
rg -n --type go 'r\.Header\.Get\("X-'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'exec\.Command(Context)?\('
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'InsecureSkipVerify'
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'http\.(Get|Post|Head|NewRequest)(WithContext)?\('
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'ParseUnverified|UnsafeAllowNone|SigningMethodNone'
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'DumpRequest'
Get-ChildItem -Recurse -Filter *.go | Select-String -Pattern 'r\.Header\.Get\("X-'
```

## 5. Framework gotchas

- `http.ListenAndServe` creates a server with no timeouts; look for slow-client exhaustion. `http.DefaultClient` has no timeout either.
- `_ "net/http/pprof"` and `expvar` register debug handlers on the default mux; if that mux is exposed, so are heap dumps and command lines.
- `http.FileServer` and `http.ServeFile` can list directories and serve files outside the intended tree when the root is wrong.
- gin: debug mode (`GIN_MODE` unset) prints routes and enables verbose errors; `c.ClientIP()` trusts forwarding headers unless trusted proxies are configured; `gin.BasicAuth` accounts in sample code often ship to production.
- echo and gin CORS middleware: wildcard origins combined with credentials; custom middleware that reflects the `Origin` header.
- `html/template` escapes by context, `text/template` does not; converting values to `template.HTML` switches escaping off.
- Recovery middleware that returns stack traces to the client, and cookies without `Secure`, `HttpOnly`, or `SameSite`.
- Sample or test authenticators and seed users bound in non-test builds; build tags and `init()` blocks can hide them.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the function wired to a route, a queue consumer, or a CLI argument that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from a constant, a server-side config, or a parsed number (`strconv.Atoi`, `uuid.Parse`)?
3. Sanitization: is there an allow-list, `filepath.Base`, a rooted `Clean`, or a placeholder between the source and the sink on every path?
4. Authentication: does the route require a verified session, and does that session already let the caller do the equivalent action?
5. Deployment context: is this a build tool, a test helper, or an admin command line that is not network facing?
6. Impact: what can the attacker actually reach (which user, which files, which network)?

## 7. Final review checklist

- [ ] Every route listed and mapped to its authentication and authorization checks
- [ ] Object ownership verified wherever an id comes from the request
- [ ] No shell invocation built from request data
- [ ] All SQL uses placeholders; identifiers come from allow-lists
- [ ] File paths from requests reduced to base names or confined to a root
- [ ] Archive extraction checks that targets stay inside the destination
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] Redirect targets validated
- [ ] TLS verification on; minimum version set
- [ ] JWT parsing verifies signature, algorithm, expiry, and audience
- [ ] IVs and nonces random and unique; no `math/rand` for secrets
- [ ] CORS origins come from an allow-list when credentials are enabled
- [ ] Identity never taken from client-supplied headers without a trusted gateway
- [ ] Logs free of tokens, cookies, and full request dumps
- [ ] No credentials in source, history, or sample configuration
- [ ] Server and client timeouts set; request bodies size limited
- [ ] Debug handlers (`pprof`, debug mode) not reachable in production

## 8. Related rules

| Rule | What it finds |
|---|---|
| [go-command-injection-exec-shell](../rules/go/go-command-injection-exec-shell.yaml) | Request data in the script of `sh -c` and similar |
| [go-sql-injection-database-sql-concat](../rules/go/go-sql-injection-database-sql-concat.yaml) | Request data in `database/sql` query text |
| [go-sql-injection-gorm-sqlx-raw](../rules/go/go-sql-injection-gorm-sqlx-raw.yaml) | Request data in gorm or sqlx raw fragments |
| [go-path-traversal-user-path-file-api](../rules/go/go-path-traversal-user-path-file-api.yaml) | Request data reaching file-system APIs |
| [go-path-traversal-zip-slip-archive-entry](../rules/go/go-path-traversal-zip-slip-archive-entry.yaml) | Archive entry names joined without a check |
| [go-ssrf-http-client-user-url](../rules/go/go-ssrf-http-client-user-url.yaml) | Request-controlled outgoing URLs |
| [go-open-redirect-http-redirect-user-url](../rules/go/go-open-redirect-http-redirect-user-url.yaml) | Request-controlled redirect targets |
| [go-tls-verification-disabled](../rules/go/go-tls-verification-disabled.yaml) | `InsecureSkipVerify` set to true |
| [go-jwt-none-algorithm-accepted](../rules/go/go-jwt-none-algorithm-accepted.yaml) | The `none` algorithm accepted or issued |
| [go-jwt-parse-unverified-claims](../rules/go/go-jwt-parse-unverified-claims.yaml) | Claims read without signature verification |
| [go-crypto-static-iv-nonce](../rules/go/go-crypto-static-iv-nonce.yaml) | Constant IVs and nonces |
| [go-cors-reflected-origin-credentials](../rules/go/go-cors-reflected-origin-credentials.yaml) | Reflected `Origin` with credentials |
| [go-authz-trust-client-identity-header](../rules/go/go-authz-trust-client-identity-header.yaml) | Identity read from client headers |
| [go-secrets-logging-request-dump](../rules/go/go-secrets-logging-request-dump.yaml) | Request dumps and header maps in logs |
| [go-secrets-hardcoded-credential-literal](../rules/go/go-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code |
