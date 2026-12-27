# Java (Spring Boot) and Kotlin source code review checklist

Applies to Spring Boot services (Spring MVC, Spring Security, JDBC, JPA) and plain servlet code, with a short Kotlin section at the end. Use it together with the rules in `rules/java/` and `rules/kotlin/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Entry points: the `@SpringBootApplication` class, `web.xml` and servlet or filter registrations, scheduled jobs, and message listeners (`@KafkaListener`, `@JmsListener`, `@RabbitListener`).
- Controllers: every `@RestController` and `@Controller`, and each `@RequestMapping`, `@GetMapping`, and `@PostMapping` method. List the routes and their intended callers.
- Security configuration: classes annotated with `@EnableWebSecurity`, `SecurityFilterChain` beans, `WebSecurityCustomizer`, and method security (`@PreAuthorize`, `@Secured`). Read the order of matchers: the first match wins.
- Configuration: `application.properties`, `application.yml`, profile files, and Actuator exposure (`management.endpoints.web.exposure.include`).
- Build files: `pom.xml` and `build.gradle` for dependency versions, plugins, and repositories; `Dockerfile` and `.github/workflows/`.
- Serialization settings: Jackson default typing, `ObjectInputStream` use, XStream configuration, and message converters.
- Sample and test code that ships: `data.sql` seed users, in-memory authentication, and H2 console settings.

## 2. Sources and sinks

### Sources (untrusted input)

| API | Why it matters | Typical bug |
|---|---|---|
| `HttpServletRequest.getParameter`, `getHeader`, `getQueryString`, `getRequestURI`, `getCookies` | Every value is chosen by the client | Injection into SQL, shell, paths, URLs |
| `@RequestParam`, `@PathVariable`, `@RequestHeader`, `@CookieValue` | Same data, bound by Spring | Same bugs; numeric types limit them |
| `@RequestBody` objects and `getInputStream()` | Whole payloads | Mass assignment, deserialization, XXE |
| `MultipartFile.getOriginalFilename()`, archive entry names | Names chosen by the uploader | Path traversal, zip slip |
| Message payloads, webhook bodies, third-party API responses, database rows written by users | Often trusted by mistake | Second-order injection, deserialization |

### Sinks (dangerous APIs)

| API | Why it matters | Typical bug |
|---|---|---|
| `Runtime.exec`, `ProcessBuilder` | Runs programs; a shell parses its script | Command injection |
| `Statement.executeQuery`, `prepareStatement` with concatenation, `JdbcTemplate`, `createNativeQuery` | Statement text goes to the database | SQL injection |
| `ObjectInputStream`, `XMLDecoder`, `XStream.fromXML` | Instantiates attacker-named classes | Remote code execution |
| `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory` | Resolve entities and DTDs by default | XXE |
| `URL.openConnection`, `RestTemplate`, `WebClient`, `HttpClient` | The server makes the request | SSRF |
| `new File`, `Paths.get`, `Files.*` | Touches the file system | Path traversal |
| `sendRedirect`, `RedirectView`, `redirect:` views | Sends the browser elsewhere | Open redirect |
| `X509TrustManager`, `HostnameVerifier` | Controls peer verification | Man-in-the-middle |
| `Cipher.getInstance`, `MessageDigest.getInstance` | Selects algorithm and mode | Broken confidentiality or integrity |
| `Jwts.parser...`, `JWT.decode` | Decides who the caller is | Authentication bypass |
| Spring Security `authorizeHttpRequests` | Decides who may call what | Missing authentication |

## 3. Dangerous patterns

### 3.1 Command line built from request data

Vulnerable:

```java
Runtime.getRuntime().exec("ping -c 1 " + request.getParameter("host"));
```

Fixed:

```java
new ProcessBuilder("ping", "-c", "1", "--", host).start();
```

How to spot it: `Runtime.exec` with a single concatenated string, or `ProcessBuilder("sh", "-c", ...)` and `("cmd.exe", "/c", ...)`.

### 3.2 SQL text built from request data

Vulnerable:

```java
st.executeQuery("SELECT id FROM users WHERE name = '" + name + "'");
```

Fixed:

```java
PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE name = ?");
ps.setString(1, name);
```

How to spot it: `+` or `String.format` feeding `executeQuery`, `prepareStatement`, `JdbcTemplate.query*`, or `createNativeQuery`. A `PreparedStatement` built from a concatenated string is still injectable.

### 3.3 Native deserialization of request data

Vulnerable:

```java
ObjectInputStream in = new ObjectInputStream(request.getInputStream());
Object state = in.readObject();
```

Fixed:

```java
State state = objectMapper.readValue(request.getInputStream(), State.class);
```

How to spot it: `ObjectInputStream`, `XMLDecoder`, and `XStream` on request, queue, or cache data. If it cannot be removed, add an allow-list filter and authenticate the bytes.

### 3.4 XML parsers with default features

Vulnerable:

```java
DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
```

Fixed:

```java
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
DocumentBuilder builder = factory.newDocumentBuilder();
```

How to spot it: any `newInstance()` of an XML factory with no `setFeature` or `setProperty` call before the parser is created. Check transformers, schema factories, and XPath as well.

### 3.5 Server-side request forgery

Vulnerable:

```java
String body = restTemplate.getForObject(url, String.class);
```

Fixed:

```java
URI uri = URI.create(url);
if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
    throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
}
String body = restTemplate.getForObject(uri, String.class);
```

How to spot it: HTTP client calls whose URL is not a constant. Check redirect following and DNS rebinding as well.

### 3.6 File path built from request data

Vulnerable:

```java
File target = new File(UPLOAD_DIR, upload.getOriginalFilename());
```

Fixed:

```java
File target = new File(UPLOAD_DIR, FilenameUtils.getName(upload.getOriginalFilename()));
```

How to spot it: `new File`, `Paths.get`, or `Path.resolve` with a request value or an uploaded file name. Better still, generate the stored name and keep the original only as metadata.

### 3.7 Open redirect

Vulnerable:

```java
return "redirect:" + next;
```

Fixed:

```java
return next.startsWith("/") && !next.startsWith("//") ? "redirect:" + next : "redirect:/";
```

How to spot it: `sendRedirect`, `new RedirectView(...)`, `redirect:` view names, or `Location` headers built from request values.

### 3.8 Trust-all certificates and host name checks

Vulnerable:

```java
HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
```

Fixed:

```java
// keep the default verifier; trust a private CA through a KeyStore passed to the SSLContext
```

How to spot it: `X509TrustManager` classes with an empty `checkServerTrusted`, `NoopHostnameVerifier`, `ALLOW_ALL_HOSTNAME_VERIFIER`, and lambdas that return true.

### 3.9 Weak ciphers, ECB, and fast hashes

Vulnerable:

```java
Cipher cipher = Cipher.getInstance("AES");
```

Fixed:

```java
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); // fresh random 12-byte nonce per message
```

How to spot it: `getInstance("AES")` (defaults to ECB), `DES`, `RC4`, `/ECB/`, and `MessageDigest.getInstance("MD5")` or `"SHA-1"` near password or token code. Passwords need a slow hash such as bcrypt or Argon2.

### 3.10 Hardcoded credentials

Vulnerable:

```java
private static final String DB_PASSWORD = "Pg-Pa55w0rd-2024";
```

Fixed:

```java
String dbPassword = System.getenv("DB_PASSWORD");
```

How to spot it: credential-named fields, setters such as `setPassword("...")`, and secrets in `application.properties`. Check git history too.

### 3.11 Security configuration that permits everything

Vulnerable:

```java
http.authorizeHttpRequests(a -> a.anyRequest().permitAll());
```

Fixed:

```java
http.authorizeHttpRequests(a -> a.requestMatchers("/public/**", "/login").permitAll().anyRequest().authenticated());
```

How to spot it: `permitAll()` on `anyRequest()` or `"/**"`, and `web.ignoring()` over broad paths. Matchers are evaluated in order, so a broad rule placed first wins.

### 3.12 JWT accepted without a signature

Vulnerable:

```java
Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJwt(token);
```

Fixed:

```java
Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
```

How to spot it: `parseClaimsJwt`, `parsePlaintextJwt`, `parseUnsecuredClaims`, and `JWT.decode` used for trust decisions. Also check that the algorithm is pinned and expiry is required.

### 3.13 Manual-only checks

No rule covers these, so read for them:

- Spring Actuator endpoints exposed without authentication (`env`, `heapdump`, `mappings`, `httptrace`), and the H2 console enabled outside development.
- Expression language injection: `SpelExpressionParser.parseExpression` and `@Value` or `@PreAuthorize` expressions built from request data.
- Jackson default typing (`enableDefaultTyping`, `@JsonTypeInfo` with broad classes) and `@RequestBody` entities bound straight to JPA entities (mass assignment).
- Lookups that resolve names remotely (JNDI `lookup`, logging patterns that interpolate user data) in code and dependencies.
- Object-level authorization (IDOR) in repositories: `findById(id)` without an ownership check, and method security that is declared but not enabled.
- CSRF disabled (`csrf().disable()`) on cookie-authenticated applications, and cookie flags.
- Thread-safety and check-then-act races on shared state, and transactions that do not cover the whole check and update.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n -g '*.{java,kt}' 'Runtime\.getRuntime\(\)\.exec|new ProcessBuilder\('
rg -n -g '*.{java,kt}' '(executeQuery|executeUpdate|prepareStatement|createNativeQuery|createQuery)\(.*(\+|format\()'
rg -n -g '*.{java,kt}' 'ObjectInputStream|XMLDecoder|XStream|readObject\('
rg -n -g '*.{java,kt}' 'DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLInputFactory\.newInstance'
rg -n -g '*.{java,kt}' '(RestTemplate|WebClient|HttpClient|openConnection|openStream)'
rg -n -g '*.{java,kt}' 'new File\(|Paths\.get\(|Path\.of\(|getOriginalFilename'
rg -n -g '*.{java,kt}' 'sendRedirect|RedirectView|"redirect:'
rg -n -g '*.{java,kt}' 'checkServerTrusted|HostnameVerifier|NoopHostnameVerifier|TrustManager'
rg -n -g '*.{java,kt}' 'Cipher\.getInstance|MessageDigest\.getInstance'
rg -n -g '*.{java,kt}' 'permitAll\(\)|web\.ignoring|csrf\(\)\.disable|csrf\s*\{?\s*disable'
rg -n -g '*.{java,kt}' 'parseClaimsJwt|parseUnsecured|JWT\.decode'
rg -n -g '*.{java,kt}' '(password|secret|apiKey|token)\s*=\s*"'
rg -n -g '*.{properties,yml,yaml}' 'exposure\.include|h2\.console|password'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'Runtime\.getRuntime\(\)\.exec|new ProcessBuilder\('
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'ObjectInputStream|XMLDecoder|XStream'
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance'
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'checkServerTrusted|NoopHostnameVerifier'
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'permitAll\(\)|web\.ignoring'
Get-ChildItem -Recurse -Include *.java,*.kt | Select-String -Pattern 'Cipher\.getInstance|MessageDigest\.getInstance'
Get-ChildItem -Recurse -Include *.properties,*.yml,*.yaml | Select-String -Pattern 'exposure\.include|h2\.console'
```

## 5. Framework gotchas

- Spring Security: the first matching rule wins, so a `permitAll()` placed above a stricter rule opens the path; `requestMatchers` patterns that do not match trailing slashes or path variants can leave routes unprotected; disabling CSRF protection is only safe for token-based, stateless APIs.
- Spring MVC: `@ModelAttribute` and `@RequestBody` binding of JPA entities exposes every property; use dedicated request objects. Check `@InitBinder` allow and deny lists.
- Actuator and developer tools: `management.endpoints.web.exposure.include=*`, an exposed H2 console, and `spring-boot-devtools` in production images.
- Jackson and XStream: polymorphic typing and permissive security permissions turn JSON or XML input into object instantiation.
- Default XML parsers resolve DTDs and external entities unless configured otherwise; the same applies to SAX, StAX, transformers, and schema validators.
- Test and sample code shipped to production: in-memory users in `UserDetailsService` beans, `data.sql` seed accounts, and `@Profile("dev")` beans that are active because the profile is set by default.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reachability: is the method wired to a controller, a listener, or a scheduled input that an attacker can influence?
2. Attacker control: does the value come from a source in section 2, or from a constant, application properties, or a numeric parameter (`int`, `long`, `UUID`)?
3. Sanitization: is there an allow-list, a bound parameter, `FilenameUtils.getName`, or a validated redirect target on every path between source and sink?
4. Authentication: do the Spring Security rules actually apply to this route, and can the caller already do the equivalent action?
5. Deployment context: is this a test, a batch tool, or a development profile that is not enabled in production?
6. Impact: what can the attacker actually reach (which tables, files, hosts)?

## 7. Final review checklist

- [ ] Every controller route listed and mapped to its Spring Security rule and method security
- [ ] Object ownership verified wherever an id comes from the request
- [ ] No shell command lines built from request data
- [ ] All SQL and JPQL use bound parameters; identifiers come from allow-lists
- [ ] No native deserialization of untrusted bytes; XML factories hardened
- [ ] Outgoing requests use fixed hosts or validated allow-lists
- [ ] File paths from requests reduced to base names or confined to a root
- [ ] Redirect targets validated
- [ ] TLS verification and host name checks left at defaults
- [ ] Ciphers are AES-GCM or ChaCha20-Poly1305; passwords hashed with a slow hash
- [ ] JWT parsing verifies signature, algorithm, expiry, and audience
- [ ] No credentials in source, history, or `application.properties`
- [ ] Actuator, H2 console, and devtools unreachable in production
- [ ] Request bodies bound to dedicated objects, not entities
- [ ] CSRF, cookie flags, and CORS configuration reviewed
- [ ] Logs free of tokens, passwords, and full request dumps

## 8. Related rules

### Java

| Rule | What it finds |
|---|---|
| [java-command-injection-runtime-exec](../rules/java/java-command-injection-runtime-exec.yaml) | Request data in command lines and shell scripts |
| [java-sql-injection-jdbc-string-concat](../rules/java/java-sql-injection-jdbc-string-concat.yaml) | Request data built into SQL or JPQL text |
| [java-deserialization-objectinputstream-untrusted](../rules/java/java-deserialization-objectinputstream-untrusted.yaml) | Request data deserialized natively |
| [java-xxe-xml-parser-default-features](../rules/java/java-xxe-xml-parser-default-features.yaml) | XML parsers created without hardening |
| [java-ssrf-url-open-connection-user-url](../rules/java/java-ssrf-url-open-connection-user-url.yaml) | Request-controlled outgoing URLs |
| [java-path-traversal-user-path-file](../rules/java/java-path-traversal-user-path-file.yaml) | Request data and upload names in file paths |
| [java-open-redirect-spring-redirect-user-url](../rules/java/java-open-redirect-spring-redirect-user-url.yaml) | Request-controlled redirect targets |
| [java-tls-verification-disabled](../rules/java/java-tls-verification-disabled.yaml) | Trust-all managers and verifiers |
| [java-crypto-weak-cipher-or-hash](../rules/java/java-crypto-weak-cipher-or-hash.yaml) | Weak ciphers, ECB, and fast hashes |
| [java-secrets-hardcoded-credential-literal](../rules/java/java-secrets-hardcoded-credential-literal.yaml) | Literal credentials in code |
| [java-spring-security-permit-all-any-request](../rules/java/java-spring-security-permit-all-any-request.yaml) | Security configuration that permits everything |
| [java-jwt-parse-unsigned-claims](../rules/java/java-jwt-parse-unsigned-claims.yaml) | JWT parsing that skips the signature |

### Kotlin (experimental)

| Rule | What it finds |
|---|---|
| [kotlin-tls-verification-disabled](../rules/kotlin/kotlin-tls-verification-disabled.yaml) | Trust-all managers and verifiers |
| [kotlin-secrets-hardcoded-credential-literal](../rules/kotlin/kotlin-secrets-hardcoded-credential-literal.yaml) | Literal credentials in properties and arguments |
| [kotlin-crypto-weak-cipher-or-hash](../rules/kotlin/kotlin-crypto-weak-cipher-or-hash.yaml) | Weak ciphers, ECB, and fast hashes |
| [kotlin-auth-fake-authenticator-accepts-any-credentials](../rules/kotlin/kotlin-auth-fake-authenticator-accepts-any-credentials.yaml) | Sample authenticators that accept any login |

## 9. Kotlin notes

- Semgrep's Kotlin support is more limited than its Java support, so the four Kotlin rules match code text and are marked experimental. Treat a missing finding as no information, and read Kotlin code with the same checklist as Java.
- The Java checks apply unchanged to Kotlin on the JVM: `ProcessBuilder`, `PreparedStatement`, `ObjectInputStream`, XML factories, and Spring annotations behave the same.
- String templates (`"... $name ..."` and `"${expr}"`) are string concatenation in disguise. In SQL, shell commands, and URLs they carry the same injection risk as `+`.
- Ktor: read the `install(Authentication)` block and every `authenticate { ... }` route group. A route outside `authenticate` is public, and a `validate` block that builds a principal without checking credentials accepts everyone.
- Coroutines and shared mutable state: check-then-act sequences across `suspend` calls can interleave. Look for balance checks, quota counters, and cache updates that are not atomic.
- Spring with Kotlin data classes: binding request bodies to data classes that also serve as entities has the same mass assignment problem as in Java.
