# C# (ASP.NET Core) source code review checklist

Applies to ASP.NET Core MVC, Web API, and minimal APIs, with Entity Framework Core and Dapper for data access. Use it together with the rules in `rules/csharp/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Entry points: `Program.cs` and `Startup.cs`. Read the middleware pipeline in order (`UseAuthentication`, `UseAuthorization`, `UseCors`, `UseHttpsRedirection`, exception handling) and the service registrations.
- Routing: every controller (`[ApiController]`, `[Route]`, `[HttpGet]`, `[HttpPost]`), Razor Pages, minimal API `MapGet`/`MapPost`, and SignalR hubs. List the routes and their intended callers.
- Authentication and authorization: `AddAuthentication`, `AddJwtBearer`, `TokenValidationParameters`, `[Authorize]` and `[AllowAnonymous]` attributes, fallback policies, and policy definitions.
- Configuration: `appsettings*.json`, user secrets, environment variable use, connection strings, and `launchSettings.json`.
- Project files and packages: `*.csproj`, `packages.lock.json`, old framework targets, and packages pulled from unofficial feeds.
- Build and deployment files: `Dockerfile`, publish profiles (`*.pubxml`, which can hold credentials), and `.github/workflows/`.
- Legacy code: `web.config`, `Global.asax`, ASP.NET Web API 2 code with `System.Web.Http`, and WCF services.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| `Request.Query`, `Request.Form`, `Request.Headers`, `Request.Cookies`, `Request.RouteValues`, `Request.Path` | Every value is chosen by the client | Injection into SQL, commands, paths, URLs |
| `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromHeader]`, `[FromForm]` parameters | Same data, bound by the framework; numeric types limit the bugs | Same bugs for `string` parameters |
| `Request.Body`, model-bound objects | Whole payloads | Mass assignment, deserialization, XXE |
| `IFormFile.FileName`, archive entry names | Names chosen by the uploader | Path traversal, zip slip |
| Message payloads, webhook bodies, third-party API responses, database rows written by users | Often trusted by mistake | Second-order injection, stored XSS |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `Process.Start`, `ProcessStartInfo` | Runs programs | Command injection |
| `SqlCommand`, `CommandText`, EF `FromSqlRaw`, `ExecuteSqlRaw`, Dapper `Query` with built strings | Statement text goes to the database | SQL injection |
| `BinaryFormatter`, `NetDataContractSerializer`, Json.NET `TypeNameHandling` | Instantiates attacker-named types | Remote code execution |
| `XmlReaderSettings`, `XmlDocument`, `XmlResolver` | Resolves DTDs and entities | XXE |
| `HttpClient`, `WebRequest`, `WebClient`, `new Uri(...)` | The server makes the request | SSRF |
| `File.*`, `FileStream`, `Directory.*`, `PhysicalFile` | Touches the file system | Path traversal |
| `Redirect`, `Response.Redirect` | Sends the browser elsewhere | Open redirect |
| `Html.Raw`, `HtmlString`, `Content(..., "text/html")` | Disables output encoding | XSS |
| `TryUpdateModelAsync`, `UpdateModel`, binding entities | Over-posting | Mass assignment |
| `ServerCertificateCustomValidationCallback`, `ServicePointManager` | Controls peer verification | Man-in-the-middle |
| `TokenValidationParameters` | Controls token checks | Authentication bypass |
| `MD5`, `SHA1`, `DES`, `System.Random` | Weak or predictable primitives | Broken confidentiality, guessable tokens |
| CORS policy builders | Controls cross-origin access | Data theft from other origins |

## 3. Dangerous patterns

### 3.1 Process started with request data

Vulnerable:

```csharp
Process.Start("cmd.exe", "/c ping " + Request.Query["host"]);
```

Fixed:

```csharp
var psi = new ProcessStartInfo("ping");
psi.ArgumentList.Add("-n");
psi.ArgumentList.Add("1");
psi.ArgumentList.Add(host); // validated against an allow-list
Process.Start(psi);
```

How to spot it: `Process.Start` or `ProcessStartInfo.Arguments` built with `+` or interpolation, and shells (`cmd.exe`, `bash`, `powershell`) as the program.

### 3.2 SQL text built from request data

Vulnerable:

```csharp
var cmd = new SqlCommand("SELECT Id FROM Users WHERE Name = '" + name + "'", connection);
```

Fixed:

```csharp
var cmd = new SqlCommand("SELECT Id FROM Users WHERE Name = @name", connection);
cmd.Parameters.AddWithValue("@name", name);
```

How to spot it: `+` or `$"..."` feeding `SqlCommand`, `CommandText`, `FromSqlRaw`, `ExecuteSqlRaw`, or Dapper calls. `FromSqlInterpolated` and `ExecuteSqlInterpolated` turn interpolation holes into parameters; the `Raw` variants do not.

### 3.3 Dangerous serializers

Vulnerable:

```csharp
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };
```

Fixed:

```csharp
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
```

How to spot it: `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, and Json.NET type handling other than `None`. Bind to fixed types with `System.Text.Json` instead.

### 3.4 XML parsers that process DTDs

Vulnerable:

```csharp
var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() };
```

Fixed:

```csharp
var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
```

How to spot it: `DtdProcessing.Parse`, `ProhibitDtd = false`, and `XmlResolver` set to a resolver. Current .NET defaults are safer, but older frameworks and explicit settings change that.

### 3.5 Server-side request forgery

Vulnerable:

```csharp
var html = await client.GetStringAsync(Request.Query["url"].ToString());
```

Fixed:

```csharp
if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !AllowedHosts.Contains(uri.Host))
{
    return BadRequest();
}
var html = await client.GetStringAsync(uri);
```

How to spot it: `HttpClient`, `WebRequest`, `WebClient`, and `HttpRequestMessage` with a URL that is not a constant. Check redirect handling and DNS rebinding as well.

### 3.6 File path built from request data

Vulnerable:

```csharp
return File.ReadAllText(Path.Combine(Root, name));
```

Fixed:

```csharp
return File.ReadAllText(Path.Combine(Root, Path.GetFileName(name)));
```

How to spot it: `Path.Combine` or `+` with a request value or `IFormFile.FileName`. `Path.Combine` discards earlier parts when a later part is rooted and does not stop `..`.

### 3.7 Open redirect

Vulnerable:

```csharp
return Redirect(next);
```

Fixed:

```csharp
return LocalRedirect(next);
```

How to spot it: `Redirect`, `RedirectPermanent`, `Response.Redirect`, and `Results.Redirect` with values from the request. `Url.IsLocalUrl` is the manual check.

### 3.8 Output encoding switched off

Vulnerable:

```csharp
return Content("<h1>Hello " + name + "</h1>", "text/html");
```

Fixed:

```csharp
return Content("<h1>Hello " + HtmlEncoder.Default.Encode(name) + "</h1>", "text/html");
```

How to spot it: `Html.Raw`, `new HtmlString`, `Content(..., "text/html")`, and `Response.WriteAsync` with request data. Razor `@value` encodes by default.

### 3.9 Over-posting

Vulnerable:

```csharp
await TryUpdateModelAsync(user);
```

Fixed:

```csharp
await TryUpdateModelAsync(user, "", u => u.DisplayName, u => u.Bio);
```

How to spot it: `TryUpdateModelAsync` or `UpdateModel` without property selectors, and actions that bind an EF entity directly as the parameter. Use a dedicated input model with only the editable fields.

### 3.10 TLS validation disabled

Vulnerable:

```csharp
handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true;
```

Fixed:

```csharp
handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => errors == SslPolicyErrors.None;
```

How to spot it: callbacks that return `true`, `DangerousAcceptAnyServerCertificateValidator`, and global `ServicePointManager` callbacks. Install a private CA in the trust store instead.

### 3.11 JWT validation weakened

Vulnerable:

```csharp
new TokenValidationParameters { ValidateIssuer = false, ValidateAudience = false, ValidateLifetime = false };
```

Fixed:

```csharp
new TokenValidationParameters { ValidateIssuer = true, ValidIssuer = issuer, ValidateAudience = true, ValidAudience = audience, ValidateLifetime = true, ValidateIssuerSigningKey = true };
```

How to spot it: any `Validate*` or `Require*` option set to `false`, and a custom `SignatureValidator` that only parses the token.

### 3.12 CORS that reflects every origin with credentials

Vulnerable:

```csharp
policy.SetIsOriginAllowed(_ => true).AllowCredentials();
```

Fixed:

```csharp
policy.WithOrigins("https://app.example.test").AllowCredentials();
```

How to spot it: `SetIsOriginAllowed` with a callback that returns true, `AllowAnyOrigin`, and Web API `EnableCors("*")` with `SupportsCredentials`.

### 3.13 Weak algorithms and predictable tokens

Vulnerable:

```csharp
var hash = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(password));
var token = new Random().Next(100000, 999999).ToString();
```

Fixed:

```csharp
var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32);
var token = RandomNumberGenerator.GetInt32(100000, 999999).ToString();
```

How to spot it: `MD5`, `SHA1`, `DES`, `TripleDES`, `CipherMode.ECB`, and `System.Random` feeding names such as `token`, `otp`, `resetCode`, or `sessionId`. Use `PasswordHasher<T>` or a slow hash for passwords.

### 3.14 Hardcoded credentials

Vulnerable:

```csharp
private const string DbPassword = "Pg-Pa55w0rd-2024";
```

Fixed:

```csharp
var dbPassword = configuration["Database:Password"]; // user secrets, environment, or a vault
```

How to spot it: credential-named constants and properties, secrets in `appsettings.json` and publish profiles, and connection strings with passwords. Check git history too.

### 3.15 Manual-only checks

No rule covers these, so read for them:

- Missing `[Authorize]` on controllers or endpoints, a missing fallback policy, and `[AllowAnonymous]` placed too broadly; minimal API endpoints need `RequireAuthorization()`.
- Object-level authorization (IDOR): `context.Orders.FindAsync(id)` without an ownership or tenant check.
- Anti-forgery: missing `[ValidateAntiForgeryToken]` on cookie-authenticated form posts, and `IgnoreAntiforgeryToken` used widely.
- Exception pages: `UseDeveloperExceptionPage` outside development, and `ProblemDetails` that leak stack traces or connection strings.
- Cookie and session settings (`Secure`, `HttpOnly`, `SameSite`), data protection key storage, and signing keys shared across environments.
- Race conditions in read-then-write EF code without concurrency tokens, and static fields used as caches.
- Logging of request bodies, tokens, and connection strings.
- Unbounded request sizes (`RequestSizeLimit`, `MaxRequestBodySize`) and uploads.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n -g '*.cs' 'Process\.Start|ProcessStartInfo'
rg -n -g '*.cs' 'new SqlCommand|CommandText\s*=|FromSqlRaw|ExecuteSqlRaw|\.Query(Async)?\('
rg -n -g '*.cs' 'BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|TypeNameHandling'
rg -n -g '*.cs' 'DtdProcessing|ProhibitDtd|XmlUrlResolver|XmlResolver'
rg -n -g '*.cs' 'HttpClient|WebRequest|WebClient|GetStringAsync|new Uri\('
rg -n -g '*.cs' 'File\.(Read|Write|Delete|Open|Copy|Move)|FileStream|Path\.Combine|PhysicalFile'
rg -n -g '*.cs' 'Redirect\(|RedirectPermanent|Response\.Redirect'
rg -n -g '*.cs' 'Html\.Raw|HtmlString|text/html|WriteAsync'
rg -n -g '*.cs' 'TryUpdateModel|UpdateModel\('
rg -n -g '*.cs' 'ServerCertificate(Custom)?Validation|ServicePointManager|DangerousAcceptAnyServerCertificateValidator'
rg -n -g '*.cs' 'Validate(Issuer|Audience|Lifetime|IssuerSigningKey)\s*=\s*false|RequireSignedTokens'
rg -n -g '*.cs' 'AllowAnyOrigin|SetIsOriginAllowed|AllowCredentials|EnableCors'
rg -n -g '*.cs' 'MD5|SHA1|DESCryptoServiceProvider|CipherMode\.ECB|new Random\('
rg -n -g '*.cs' -g '*.json' -g '*.config' '(password|secret|apikey|token)\s*["\x27]?\s*[:=]'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'Process\.Start|ProcessStartInfo'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'FromSqlRaw|ExecuteSqlRaw|new SqlCommand'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'BinaryFormatter|TypeNameHandling'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'Html\.Raw|HtmlString'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'ServerCertificate(Custom)?Validation|DangerousAcceptAny'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'Validate(Issuer|Audience|Lifetime)\s*=\s*false'
Get-ChildItem -Recurse -Filter *.cs | Select-String -Pattern 'AllowAnyOrigin|SetIsOriginAllowed'
Get-ChildItem -Recurse -Include *.json,*.config | Select-String -Pattern '(password|secret|apikey)'
```

## 5. Framework gotchas

- Authorization is opt-in unless a fallback policy requires authenticated users; `[Authorize]` on a base controller can be undone by `[AllowAnonymous]` on an action, and minimal API endpoints do not inherit controller attributes.
- Middleware order matters: `UseAuthentication` before `UseAuthorization`, `UseCors` before authorization, and exception handling at the top. Static files served before authentication are public.
- Model binding: `[ApiController]` binds complex types from the body, and `[BindNever]` and `[Bind(...)]` are the allow and deny tools; EF entities bound directly invite over-posting.
- `FromSqlRaw` and `ExecuteSqlRaw` do not parameterize interpolated strings; `FromSqlInterpolated` and `ExecuteSqlInterpolated` do. String concatenation defeats both.
- `AllowAnyOrigin` cannot be combined with `AllowCredentials` at runtime, which is why `SetIsOriginAllowed(_ => true)` appears; it reflects every origin and has the same effect as the combination.
- Data Protection keys and `appsettings.Development.json` files with real secrets sometimes ship in images.
- Sample or scaffolded code in production: in-memory users, `IdentityModelEventSource.ShowPII = true`, Swagger exposed with authentication disabled, and `UseDeveloperExceptionPage` unconditionally.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the method reachable from a controller action, an endpoint, a hub, or a background service that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from configuration, a constant, or a parsed number or GUID?
3. Sanitization: is there an allow-list, `Path.GetFileName`, a bound parameter, an encoder call, or `LocalRedirect` on every path between source and sink?
4. Authentication: do the middleware order, fallback policy, and attributes actually require a verified identity for this route?
5. Deployment context: is this a test project, a migration, a console tool, or a development-only configuration?
6. Impact: what can the attacker actually reach (which tables, files, hosts)?

## 7. Final review checklist

- [ ] Every endpoint listed and mapped to its authentication and authorization requirements
- [ ] Object ownership or tenant checked wherever an id comes from the request
- [ ] No process started with request data
- [ ] All SQL uses parameters or interpolated variants; identifiers come from allow-lists
- [ ] No dangerous serializers on untrusted data; Json.NET type handling is `None`
- [ ] XML parsers prohibit DTDs and use a null resolver
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] File paths reduced to file names or confined to a root
- [ ] Redirects use `LocalRedirect` or an allow-list
- [ ] Output encoded; `Html.Raw` and `HtmlString` reviewed
- [ ] Entities are not bound directly; update calls list properties
- [ ] TLS validation left at defaults
- [ ] JWT validation: issuer, audience, lifetime, signing key, and signed tokens all required
- [ ] CORS origins listed explicitly when credentials are used
- [ ] Passwords hashed with a slow hash; tokens from `RandomNumberGenerator`
- [ ] No credentials in source, history, `appsettings.json`, or publish profiles
- [ ] Anti-forgery, cookie flags, and exception pages reviewed

## 8. Related rules

| Rule | What it finds |
|---|---|
| [csharp-command-injection-process-start](../rules/csharp/csharp-command-injection-process-start.yaml) | Request data reaching `Process.Start` |
| [csharp-sql-injection-ado-ef-raw](../rules/csharp/csharp-sql-injection-ado-ef-raw.yaml) | Request data built into SQL text |
| [csharp-deserialization-binaryformatter-typenamehandling](../rules/csharp/csharp-deserialization-binaryformatter-typenamehandling.yaml) | Native formatters and Json.NET type names |
| [csharp-xxe-xml-parser-dtd-processing](../rules/csharp/csharp-xxe-xml-parser-dtd-processing.yaml) | XML parsers that process DTDs |
| [csharp-ssrf-httpclient-user-url](../rules/csharp/csharp-ssrf-httpclient-user-url.yaml) | Request-controlled outgoing URLs |
| [csharp-path-traversal-user-path-file](../rules/csharp/csharp-path-traversal-user-path-file.yaml) | Request data in file paths |
| [csharp-open-redirect-redirect-user-url](../rules/csharp/csharp-open-redirect-redirect-user-url.yaml) | Request-controlled redirect targets |
| [csharp-xss-html-raw-user-input](../rules/csharp/csharp-xss-html-raw-user-input.yaml) | Request data written as raw HTML |
| [csharp-mass-assignment-tryupdatemodel-no-include](../rules/csharp/csharp-mass-assignment-tryupdatemodel-no-include.yaml) | Model updates without property lists |
| [csharp-tls-verification-disabled](../rules/csharp/csharp-tls-verification-disabled.yaml) | Validation callbacks that accept everything |
| [csharp-jwt-validation-disabled](../rules/csharp/csharp-jwt-validation-disabled.yaml) | Weakened token validation settings |
| [csharp-cors-allow-any-origin-credentials](../rules/csharp/csharp-cors-allow-any-origin-credentials.yaml) | Any origin combined with credentials |
| [csharp-crypto-weak-algorithm-md5-sha1-des](../rules/csharp/csharp-crypto-weak-algorithm-md5-sha1-des.yaml) | Weak ciphers, ECB, and fast hashes |
| [csharp-crypto-insecure-random-token](../rules/csharp/csharp-crypto-insecure-random-token.yaml) | `System.Random` used for tokens |
| [csharp-secrets-hardcoded-credential-literal](../rules/csharp/csharp-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code |
