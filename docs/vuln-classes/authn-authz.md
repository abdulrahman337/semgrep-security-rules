# Authentication, authorization, and access control

Authentication answers "who is this?", and authorization answers "may they do this to that object?". Most serious access control bugs come from a missing question rather than a wrong answer: a route that was never put behind the login, a token whose signature nobody checks, an object fetched by identifier without asking whether it belongs to the caller. This document also covers closely related controls: token validation, cross-origin policy, redirects, mass assignment, and privilege settings in infrastructure and CI.

## What it is

- Missing or weak authentication: routes or functions reachable without login, sample authenticators that accept any credentials, or security configuration that permits everything.
- Broken token handling: JWTs accepted without a signature, with the `none` algorithm, without expiry or audience checks, or with claims read before verification.
- Broken authorization: no check for the caller's role (function-level) or for ownership of the object (object-level, often called IDOR), and identity taken from client-controlled headers or fields.
- Mass assignment: the client sets fields it should not control (role, owner, price) because a whole request object is bound to a model.
- Permissive cross-origin policy: the server reflects any origin and allows credentials, so other websites can act as the user.
- Open redirects: a trusted domain redirects to an attacker-chosen address, which supports phishing and token theft.
- Excess privilege in infrastructure and automation: administrator policies, public storage, world-open network rules, and CI jobs that run untrusted code with write access and secrets.

## Root causes

- Authorization added per feature by hand, so one place is forgotten.
- Allow-by-default frameworks and templates: nothing is protected until someone adds the protection.
- Trusting the client: hidden fields, headers, cookies, and token claims read without verification.
- Treating authentication as authorization: logged in is enough to see any record.
- Confusing identifiers with permissions: a hard-to-guess id is not an access check.
- Copy-pasted sample or starter configuration that was never tightened.
- Complex role models with gaps between layers (gateway, controller, service, database).
- Convenience settings that grow into policy: wildcard origins, wildcard IAM statements, `write-all` tokens.

## How to find it by reading code

### Language-agnostic approach

1. Build the map of entry points: every route, handler, job, and message consumer, with its intended caller (anonymous, user, admin, internal service).
2. For each, find where authentication is enforced (middleware, filters, decorators, framework configuration) and confirm the entry point is actually covered. Read the order of rules; the first match often wins.
3. Read token validation. Signature, algorithm allow-list, expiry, issuer, and audience must all be checked, with the key from a trusted source.
4. For every operation that takes an identifier, find the check that the caller may access that object (an owner or tenant condition in the query, a policy call, or a shared helper). Missing checks are the most common serious finding.
5. For functions that need a role, confirm the role comes from verified data on the server, not from a header, cookie, or request field.
6. Check what the caller can write: look for whole-object binding into models and updates that accept fields like role, owner, or status.
7. Read the cross-origin configuration: which origins are allowed, whether credentials are allowed, and whether the origin is reflected.
8. Look at redirects built from request values.
9. Review infrastructure and CI permissions: IAM policies, public access settings, security groups, and workflow token scopes and triggers.

### Per-language pointers

- Go: middleware order on routers, `jwt.Parse` options, identity from headers such as `X-User-Id`, CORS middleware, and `http.Redirect` with request values.
- Python: Flask login decorators, Django `permission_classes` and `LoginRequiredMixin`, FastAPI dependencies, `jwt.decode` options, model forms and serializers with `__all__`, and `csrf_exempt`.
- JavaScript and TypeScript: Express middleware order, Next.js route handlers and server actions (public by default), `jsonwebtoken` options, `cors` configuration, `Model.create(req.body)`, and `res.redirect`.
- Java and Kotlin: `SecurityFilterChain` rules (first match wins), `@PreAuthorize` and method security, jjwt and Auth0 parsing calls, Ktor `validate` blocks, and `redirect:` views.
- PHP: Laravel route groups and `auth` middleware, policies and `authorize()`, `$guarded = []`, `$request->all()` into models, and `header('Location: ...')`.
- C#: `[Authorize]` and fallback policies, `TokenValidationParameters`, CORS policies, `TryUpdateModelAsync`, and `Redirect` versus `LocalRedirect`.
- GitHub Actions and Terraform: workflow triggers and `permissions:`, `pull_request_target` checkouts, IAM policy documents, S3 ACLs, and security group rules.

## Common false positives

- A route that looks public but is protected by a gateway, a parent router, or a global filter (confirm by reading the configuration, not by assuming).
- A deliberately public endpoint (health check, login page, static assets, public profile) with no sensitive data.
- Identity headers set by a trusted gateway that strips the same headers from external traffic.
- A permissive-looking policy that is scoped elsewhere (a wildcard action on a single bucket, a permissions boundary or service control policy that caps the role).
- Reflection of the origin without credentials on data that is already public.
- Reading unverified token fields only to select a key, followed by full verification.
- Test, sample, and local-only configuration that is not deployed.

## Remediation patterns

- Deny by default: require authentication globally and open specific routes explicitly (fallback policies, `anyRequest().authenticated()`, authenticated router groups).
- Centralize authorization: one policy layer or shared helper, with owner or tenant conditions built into data access (`WHERE id = ? AND owner_id = ?`).
- Verify tokens fully with a key and an explicit algorithm list; require expiry, issuer, and audience; never read claims before verification.
- Take identity and roles from the verified session or token, never from client-supplied headers or fields.
- Bind requests to dedicated input objects with only the editable fields; mark server-controlled fields read-only.
- Use an exact allow-list of origins when credentials are involved; never reflect the request origin with credentials.
- Redirect only to relative paths with a fixed first segment, or to allow-listed hosts; prefer framework helpers that reject external targets.
- Grant the least privilege: scoped IAM actions and resources, private storage with public access blocked, narrow network rules, minimal CI token permissions, and protected deployment environments.
- Write tests that call each protected route as another user and as an anonymous caller.

```java
// vulnerable
http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
// fixed
http.authorizeHttpRequests(auth -> auth.requestMatchers("/public/**", "/login").permitAll().anyRequest().authenticated());
```

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-jwt-none-algorithm-accepted](../../rules/go/go-jwt-none-algorithm-accepted.yaml) | Go | The `none` algorithm accepted or issued |
| [go-jwt-parse-unverified-claims](../../rules/go/go-jwt-parse-unverified-claims.yaml) | Go | Claims read without signature verification |
| [python-jwt-signature-verification-disabled](../../rules/python/python-jwt-signature-verification-disabled.yaml) | Python | JWTs decoded without a signature check |
| [js-jwt-verify-insecure-options](../../rules/javascript/js-jwt-verify-insecure-options.yaml) | JavaScript and TypeScript | JWT checks weakened by options |
| [java-jwt-parse-unsigned-claims](../../rules/java/java-jwt-parse-unsigned-claims.yaml) | Java | JWT parsing that skips the signature |
| [csharp-jwt-validation-disabled](../../rules/csharp/csharp-jwt-validation-disabled.yaml) | C# | Weakened token validation settings |
| [go-authz-trust-client-identity-header](../../rules/go/go-authz-trust-client-identity-header.yaml) | Go | Identity read from client headers |
| [go-cors-reflected-origin-credentials](../../rules/go/go-cors-reflected-origin-credentials.yaml) | Go | Reflected `Origin` with credentials |
| [js-cors-reflected-origin-credentials](../../rules/javascript/js-cors-reflected-origin-credentials.yaml) | JavaScript and TypeScript | Reflected origins combined with credentials |
| [csharp-cors-allow-any-origin-credentials](../../rules/csharp/csharp-cors-allow-any-origin-credentials.yaml) | C# | Any origin combined with credentials |
| [python-mass-assignment-modelform-all-fields](../../rules/python/python-mass-assignment-modelform-all-fields.yaml) | Python | `fields = "__all__"` and `exclude` lists |
| [js-mass-assignment-orm-req-body](../../rules/javascript/js-mass-assignment-orm-req-body.yaml) | JavaScript and TypeScript | Whole request bodies passed to model writes |
| [php-mass-assignment-laravel-guarded-empty](../../rules/php/php-mass-assignment-laravel-guarded-empty.yaml) | PHP | Unguarded models and `$request->all()` writes |
| [csharp-mass-assignment-tryupdatemodel-no-include](../../rules/csharp/csharp-mass-assignment-tryupdatemodel-no-include.yaml) | C# | Model updates without property lists |
| [go-open-redirect-http-redirect-user-url](../../rules/go/go-open-redirect-http-redirect-user-url.yaml) | Go | Request-controlled redirect targets |
| [js-open-redirect-res-redirect-user-url](../../rules/javascript/js-open-redirect-res-redirect-user-url.yaml) | JavaScript and TypeScript | Request-controlled redirect targets |
| [java-open-redirect-spring-redirect-user-url](../../rules/java/java-open-redirect-spring-redirect-user-url.yaml) | Java | Request-controlled redirect targets |
| [php-open-redirect-header-location-user-url](../../rules/php/php-open-redirect-header-location-user-url.yaml) | PHP | Request-controlled redirect targets |
| [csharp-open-redirect-redirect-user-url](../../rules/csharp/csharp-open-redirect-redirect-user-url.yaml) | C# | Request-controlled redirect targets |
| [java-spring-security-permit-all-any-request](../../rules/java/java-spring-security-permit-all-any-request.yaml) | Java | Security configuration that permits everything |
| [kotlin-auth-fake-authenticator-accepts-any-credentials](../../rules/kotlin/kotlin-auth-fake-authenticator-accepts-any-credentials.yaml) | Kotlin (experimental) | Sample authenticators that accept any login |
| [gha-pull-request-target-checkout-pr-head](../../rules/github-actions/gha-pull-request-target-checkout-pr-head.yaml) | GitHub Actions | Fork code checked out under `pull_request_target` |
| [gha-permissions-write-all](../../rules/github-actions/gha-permissions-write-all.yaml) | GitHub Actions | `permissions: write-all` |
| [terraform-aws-iam-policy-wildcard-admin](../../rules/terraform/terraform-aws-iam-policy-wildcard-admin.yaml) | Terraform | Policies that allow every action on every resource |
| [terraform-aws-s3-bucket-public-acl](../../rules/terraform/terraform-aws-s3-bucket-public-acl.yaml) | Terraform | Public ACLs and disabled public access blocks |
| [terraform-aws-security-group-open-ingress-admin-ports](../../rules/terraform/terraform-aws-security-group-open-ingress-admin-ports.yaml) | Terraform | World-open ingress to SSH, RDP, or all ports |

The rules cover configuration mistakes and token handling. Missing authorization checks and object-level access control have no rules here; they need manual review.

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [GitHub Actions](../../checklists/github-actions.md), [Terraform](../../checklists/terraform.md)
- [Concurrency and business logic](concurrency-and-business-logic.md), for object-level authorization and workflow checks
- [Cryptography and TLS](crypto-and-tls.md), for token and key handling
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
