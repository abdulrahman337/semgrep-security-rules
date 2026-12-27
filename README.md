# source-code-review-playbook

Original Semgrep rules, language-specific review checklists, and a practical methodology for manual source code review.

## Why this repository exists

Scanners find patterns. Reviewers find bugs. Most public rule packs stop at the pattern and leave out the reasoning that turns a match into a confirmed, reportable issue. This repository keeps the two together: every rule has tests and a message that explains the bug and the fix, every language has a checklist for reading the code by hand, and a set of documents describes the process behind both, from scoping to writing the report.

The aim is a set of precise rules rather than a large set of noisy ones, and review material that is useful on its own without sending the reader elsewhere.

## Who it is for

- Bug bounty researchers who review in-scope source code.
- Application security engineers who review services and triage scanner output.
- Developers who want to review their own code the way an auditor would.

## What is inside

1. **A rules pack** in `rules/`: 105 original Semgrep rules. Each rule has a test file with at least three vulnerable cases and three safe cases, including a variant of the vulnerable pattern and a tricky safe near-miss.
2. **Review checklists** in `checklists/`: one per language or platform, with sources and sinks, dangerous patterns with fixes, search commands, framework gotchas, false-positive questions, and a final checkbox list.
3. **A methodology and knowledge base** in `docs/`: the end-to-end review process, false-positive triage, report writing, tooling, and one document per vulnerability class.

## Rules

The table below is the output of `python scripts/generate_index.py`, so it follows the rule files. Taint-mode rules track data from request sources to dangerous sinks inside one function; the other rules match code or configuration shapes.

| Rule ID | Language | Vulnerability | Severity | Confidence | CWE |
|---|---|---|---|---|---|
| `go-authz-trust-client-identity-header` | Go | Authz trust client identity header | WARNING | LOW | CWE-807 |
| `go-command-injection-exec-shell` | Go | Command injection exec shell | ERROR | HIGH | CWE-78 |
| `go-cors-reflected-origin-credentials` | Go | CORS reflected origin credentials | ERROR | MEDIUM | CWE-942 |
| `go-crypto-static-iv-nonce` | Go | Crypto static IV nonce | ERROR | MEDIUM | CWE-1204 |
| `go-jwt-none-algorithm-accepted` | Go | JWT none algorithm accepted | ERROR | HIGH | CWE-347 |
| `go-jwt-parse-unverified-claims` | Go | JWT parse unverified claims | WARNING | LOW | CWE-347 |
| `go-open-redirect-http-redirect-user-url` | Go | Open redirect HTTP redirect user URL | WARNING | MEDIUM | CWE-601 |
| `go-path-traversal-user-path-file-api` | Go | Path traversal user path file API | ERROR | HIGH | CWE-22 |
| `go-path-traversal-zip-slip-archive-entry` | Go | Path traversal zip slip archive entry | ERROR | MEDIUM | CWE-22 |
| `go-secrets-hardcoded-credential-literal` | Go | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `go-secrets-logging-request-dump` | Go | Secrets logging request dump | WARNING | MEDIUM | CWE-532 |
| `go-sql-injection-database-sql-concat` | Go | SQL injection database SQL concat | ERROR | HIGH | CWE-89 |
| `go-sql-injection-gorm-sqlx-raw` | Go | SQL injection gorm sqlx raw | ERROR | MEDIUM | CWE-89 |
| `go-ssrf-http-client-user-url` | Go | SSRF HTTP client user URL | ERROR | MEDIUM | CWE-918 |
| `go-tls-verification-disabled` | Go | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `python-command-injection-subprocess-shell` | Python | Command injection subprocess shell | ERROR | HIGH | CWE-78 |
| `python-config-debug-mode-enabled` | Python | Config debug mode enabled | ERROR | MEDIUM | CWE-489 |
| `python-crypto-insecure-random-token` | Python | Crypto insecure random token | WARNING | MEDIUM | CWE-338 |
| `python-deserialization-pickle-untrusted-data` | Python | Deserialization pickle untrusted data | ERROR | HIGH | CWE-502 |
| `python-deserialization-yaml-unsafe-load` | Python | Deserialization YAML unsafe load | ERROR | MEDIUM | CWE-502 |
| `python-jwt-signature-verification-disabled` | Python | JWT signature verification disabled | ERROR | HIGH | CWE-347 |
| `python-mass-assignment-modelform-all-fields` | Python | Mass assignment modelform all fields | WARNING | LOW | CWE-915 |
| `python-path-traversal-tar-zip-extractall` | Python | Path traversal tar zip extractall | ERROR | MEDIUM | CWE-22 |
| `python-path-traversal-user-path-open` | Python | Path traversal user path open | ERROR | HIGH | CWE-22 |
| `python-secrets-hardcoded-credential-literal` | Python | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `python-sql-injection-raw-query-format` | Python | SQL injection raw query format | ERROR | MEDIUM | CWE-89 |
| `python-ssrf-requests-user-url` | Python | SSRF requests user URL | ERROR | MEDIUM | CWE-918 |
| `python-ssti-template-string-user-input` | Python | SSTI template string user input | ERROR | HIGH | CWE-1336 |
| `python-tls-verification-disabled` | Python | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `python-xss-mark-safe-user-input` | Python | XSS mark safe user input | ERROR | HIGH | CWE-79 |
| `js-code-injection-eval-new-function` | JavaScript/TypeScript | Code injection eval new function | ERROR | HIGH | CWE-95 |
| `js-command-injection-child-process-exec` | JavaScript/TypeScript | Command injection child process exec | ERROR | HIGH | CWE-78 |
| `js-cors-reflected-origin-credentials` | JavaScript/TypeScript | CORS reflected origin credentials | ERROR | MEDIUM | CWE-942 |
| `js-crypto-math-random-token` | JavaScript/TypeScript | Crypto math random token | WARNING | MEDIUM | CWE-338 |
| `js-jwt-verify-insecure-options` | JavaScript/TypeScript | JWT verify insecure options | ERROR | HIGH | CWE-347 |
| `js-mass-assignment-orm-req-body` | JavaScript/TypeScript | Mass assignment orm req body | WARNING | MEDIUM | CWE-915 |
| `js-nosql-injection-mongo-operator-object` | JavaScript/TypeScript | NoSQL injection mongo operator object | ERROR | MEDIUM | CWE-943 |
| `js-open-redirect-res-redirect-user-url` | JavaScript/TypeScript | Open redirect res redirect user URL | WARNING | MEDIUM | CWE-601 |
| `js-path-traversal-user-path-fs` | JavaScript/TypeScript | Path traversal user path fs | ERROR | HIGH | CWE-22 |
| `js-prototype-pollution-merge-user-object` | JavaScript/TypeScript | Prototype pollution merge user object | ERROR | MEDIUM | CWE-1321 |
| `js-secrets-hardcoded-credential-literal` | JavaScript/TypeScript | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `js-sql-injection-query-string-build` | JavaScript/TypeScript | SQL injection query string build | ERROR | HIGH | CWE-89 |
| `js-ssrf-http-client-user-url` | JavaScript/TypeScript | SSRF HTTP client user URL | ERROR | MEDIUM | CWE-918 |
| `js-tls-verification-disabled` | JavaScript/TypeScript | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `js-xss-express-res-send-reflected` | JavaScript/TypeScript | XSS express res send reflected | ERROR | HIGH | CWE-79 |
| `java-command-injection-runtime-exec` | Java | Command injection runtime exec | ERROR | MEDIUM | CWE-78 |
| `java-crypto-weak-cipher-or-hash` | Java | Crypto weak cipher or hash | WARNING | MEDIUM | CWE-327 |
| `java-deserialization-objectinputstream-untrusted` | Java | Deserialization objectinputstream untrusted | ERROR | HIGH | CWE-502 |
| `java-jwt-parse-unsigned-claims` | Java | JWT parse unsigned claims | ERROR | MEDIUM | CWE-347 |
| `java-open-redirect-spring-redirect-user-url` | Java | Open redirect spring redirect user URL | WARNING | MEDIUM | CWE-601 |
| `java-path-traversal-user-path-file` | Java | Path traversal user path file | ERROR | HIGH | CWE-22 |
| `java-secrets-hardcoded-credential-literal` | Java | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `java-spring-security-permit-all-any-request` | Java | Spring security permit all any request | WARNING | MEDIUM | CWE-306 |
| `java-sql-injection-jdbc-string-concat` | Java | SQL injection jdbc string concat | ERROR | HIGH | CWE-89 |
| `java-ssrf-url-open-connection-user-url` | Java | SSRF URL open connection user URL | ERROR | MEDIUM | CWE-918 |
| `java-tls-verification-disabled` | Java | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `java-xxe-xml-parser-default-features` | Java | XXE XML parser default features | ERROR | MEDIUM | CWE-611 |
| `kotlin-auth-fake-authenticator-accepts-any-credentials` | Kotlin | Auth fake authenticator accepts any credentials | ERROR | MEDIUM | CWE-287 |
| `kotlin-crypto-weak-cipher-or-hash` | Kotlin | Crypto weak cipher or hash | WARNING | MEDIUM | CWE-327 |
| `kotlin-secrets-hardcoded-credential-literal` | Kotlin | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `kotlin-tls-verification-disabled` | Kotlin | TLS verification disabled | ERROR | MEDIUM | CWE-295 |
| `php-code-injection-eval-include` | PHP | Code injection eval include | ERROR | HIGH | CWE-94 |
| `php-command-injection-shell-exec` | PHP | Command injection shell exec | ERROR | HIGH | CWE-78 |
| `php-config-debug-and-info-exposure` | PHP | Config debug and info exposure | WARNING | MEDIUM | CWE-489 |
| `php-crypto-insecure-random-token` | PHP | Crypto insecure random token | WARNING | MEDIUM | CWE-338 |
| `php-crypto-weak-hash-password-md5-sha1` | PHP | Crypto weak hash password MD5 SHA-1 | WARNING | MEDIUM | CWE-327 |
| `php-deserialization-unserialize-untrusted` | PHP | Deserialization unserialize untrusted | ERROR | HIGH | CWE-502 |
| `php-mass-assignment-laravel-guarded-empty` | PHP | Mass assignment laravel guarded empty | WARNING | MEDIUM | CWE-915 |
| `php-open-redirect-header-location-user-url` | PHP | Open redirect header location user URL | WARNING | MEDIUM | CWE-601 |
| `php-path-traversal-user-path-file` | PHP | Path traversal user path file | ERROR | HIGH | CWE-22 |
| `php-secrets-hardcoded-credential-literal` | PHP | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `php-sql-injection-query-concat` | PHP | SQL injection query concat | ERROR | HIGH | CWE-89 |
| `php-ssrf-curl-file-get-contents-user-url` | PHP | SSRF curl file get contents user URL | ERROR | MEDIUM | CWE-918 |
| `php-tls-verification-disabled` | PHP | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `php-xss-echo-unescaped-user-input` | PHP | XSS echo unescaped user input | ERROR | HIGH | CWE-79 |
| `php-xxe-simplexml-libxml-noent` | PHP | XXE simplexml libxml noent | ERROR | HIGH | CWE-611 |
| `csharp-command-injection-process-start` | C# | Command injection process start | ERROR | MEDIUM | CWE-78 |
| `csharp-cors-allow-any-origin-credentials` | C# | CORS allow any origin credentials | ERROR | MEDIUM | CWE-942 |
| `csharp-crypto-insecure-random-token` | C# | Crypto insecure random token | WARNING | MEDIUM | CWE-338 |
| `csharp-crypto-weak-algorithm-md5-sha1-des` | C# | Crypto weak algorithm MD5 SHA-1 des | WARNING | MEDIUM | CWE-327 |
| `csharp-deserialization-binaryformatter-typenamehandling` | C# | Deserialization binaryformatter typenamehandling | ERROR | HIGH | CWE-502 |
| `csharp-jwt-validation-disabled` | C# | JWT validation disabled | ERROR | HIGH | CWE-345 |
| `csharp-mass-assignment-tryupdatemodel-no-include` | C# | Mass assignment tryupdatemodel no include | WARNING | LOW | CWE-915 |
| `csharp-open-redirect-redirect-user-url` | C# | Open redirect redirect user URL | WARNING | MEDIUM | CWE-601 |
| `csharp-path-traversal-user-path-file` | C# | Path traversal user path file | ERROR | HIGH | CWE-22 |
| `csharp-secrets-hardcoded-credential-literal` | C# | Secrets hardcoded credential literal | WARNING | MEDIUM | CWE-798 |
| `csharp-sql-injection-ado-ef-raw` | C# | SQL injection ado ef raw | ERROR | HIGH | CWE-89 |
| `csharp-ssrf-httpclient-user-url` | C# | SSRF httpclient user URL | ERROR | MEDIUM | CWE-918 |
| `csharp-tls-verification-disabled` | C# | TLS verification disabled | ERROR | HIGH | CWE-295 |
| `csharp-xss-html-raw-user-input` | C# | XSS HTML raw user input | ERROR | MEDIUM | CWE-79 |
| `csharp-xxe-xml-parser-dtd-processing` | C# | XXE XML parser dtd processing | WARNING | MEDIUM | CWE-611 |
| `gha-deprecated-set-env-command` | GitHub Actions | Deprecated set env command | WARNING | HIGH | CWE-77 |
| `gha-permissions-write-all` | GitHub Actions | Permissions write all | WARNING | HIGH | CWE-250 |
| `gha-pull-request-target-checkout-pr-head` | GitHub Actions | Pull request target checkout pr head | ERROR | MEDIUM | CWE-829 |
| `gha-script-injection-github-script-untrusted-context` | GitHub Actions | Script injection github script untrusted context | ERROR | HIGH | CWE-94 |
| `gha-script-injection-untrusted-context-in-run` | GitHub Actions | Script injection untrusted context in run | ERROR | HIGH | CWE-78 |
| `gha-secrets-echoed-to-logs` | GitHub Actions | Secrets echoed to logs | WARNING | MEDIUM | CWE-532 |
| `gha-unpinned-third-party-action` | GitHub Actions | Unpinned third party action | WARNING | MEDIUM | CWE-829 |
| `terraform-aws-iam-policy-wildcard-admin` | Terraform | AWS IAM policy wildcard admin | ERROR | HIGH | CWE-269 |
| `terraform-aws-s3-bucket-public-acl` | Terraform | AWS s3 bucket public acl | ERROR | HIGH | CWE-732 |
| `terraform-aws-security-group-open-ingress-admin-ports` | Terraform | AWS security group open ingress admin ports | ERROR | HIGH | CWE-284 |
| `terraform-aws-storage-encryption-disabled` | Terraform | AWS storage encryption disabled | WARNING | HIGH | CWE-311 |
| `terraform-hardcoded-credentials-in-config` | Terraform | Hardcoded credentials in config | ERROR | MEDIUM | CWE-798 |
| `terraform-provider-debug-logging-secrets` | Terraform | Provider debug logging secrets | WARNING | MEDIUM | CWE-532 |
| `terraform-sensitive-output-without-sensitive-flag` | Terraform | Sensitive output without sensitive flag | WARNING | MEDIUM | CWE-200 |

### Rule count by language

| Language | Rules |
|---|---|
| Go | 15 |
| Python | 15 |
| JavaScript/TypeScript | 15 |
| Java | 12 |
| Kotlin | 4 |
| PHP | 15 |
| C# | 15 |
| GitHub Actions | 7 |
| Terraform | 7 |
| **Total** | **105** |

## Checklists

| Checklist | Covers |
|---|---|
| [checklists/go.md](checklists/go.md) | Go services on net/http, chi, gorilla/mux, gin, echo, gorm, and sqlx |
| [checklists/python.md](checklists/python.md) | Flask, Django, Django REST framework, and FastAPI |
| [checklists/javascript.md](checklists/javascript.md) | Node.js, Express, and Next.js API routes (JavaScript and TypeScript) |
| [checklists/java.md](checklists/java.md) | Spring Boot and servlets, with a section on Kotlin and Ktor |
| [checklists/php.md](checklists/php.md) | Laravel and plain PHP |
| [checklists/csharp.md](checklists/csharp.md) | ASP.NET Core, Entity Framework Core, and Dapper |
| [checklists/github-actions.md](checklists/github-actions.md) | GitHub Actions workflows and actions |
| [checklists/terraform.md](checklists/terraform.md) | Terraform for AWS |

## Documentation

| Document | Purpose |
|---|---|
| [docs/methodology.md](docs/methodology.md) | End-to-end review process: scope, threat model, data-flow tracing, validation, notes |
| [docs/triage-false-positives.md](docs/triage-false-positives.md) | Decision tree for scanner output |
| [docs/report-writing.md](docs/report-writing.md) | Report structure, safe proof of concept, severity reasoning, and a fictional example |
| [docs/tooling.md](docs/tooling.md) | ripgrep, Semgrep, ast-grep, CodeQL, and editor navigation |
| [docs/vuln-classes/injection.md](docs/vuln-classes/injection.md) | Command, SQL, NoSQL, template, code, and script injection; XSS; prototype pollution |
| [docs/vuln-classes/authn-authz.md](docs/vuln-classes/authn-authz.md) | Authentication, tokens, authorization, mass assignment, CORS, redirects, privileges |
| [docs/vuln-classes/ssrf.md](docs/vuln-classes/ssrf.md) | Server-side request forgery |
| [docs/vuln-classes/path-traversal-file-handling.md](docs/vuln-classes/path-traversal-file-handling.md) | Path traversal, archive extraction, uploads |
| [docs/vuln-classes/deserialization.md](docs/vuln-classes/deserialization.md) | Deserialization, XML external entities, integrity of loaded code |
| [docs/vuln-classes/secrets-and-logging.md](docs/vuln-classes/secrets-and-logging.md) | Hardcoded secrets, secrets in logs, debug exposure |
| [docs/vuln-classes/crypto-and-tls.md](docs/vuln-classes/crypto-and-tls.md) | TLS verification, weak algorithms, IVs, randomness, password hashing |
| [docs/vuln-classes/concurrency-and-business-logic.md](docs/vuln-classes/concurrency-and-business-logic.md) | Races, check-then-use, business logic, workflow bypass |

## Quick start

Install Semgrep and run the rules against a codebase:

```
pip install semgrep
semgrep --config rules/ path/to/code
```

Validate the rule files and run the rule tests:

```
semgrep --validate --config rules/
semgrep --test rules/
```

Print the rules table and lint the rule files (needs PyYAML):

```
pip install pyyaml
python scripts/generate_index.py
```

To run a single language or rule, point `--config` at a subfolder or a file, for example `semgrep --config rules/go/ path/to/code`. On Windows PowerShell, use backslashes in paths.

## Repository layout

```
README.md, LICENSE, CONTRIBUTING.md, SECURITY.md, CODE_OF_CONDUCT.md, CHANGELOG.md
.github/workflows/semgrep-test.yml        validates rules, runs rule tests, lints the index
.github/ISSUE_TEMPLATE/                   false-positive and new-rule-request templates
.github/pull_request_template.md
scripts/generate_index.py                 rules table and consistency checks
rules/<language>/<rule-id>.yaml           one Semgrep rule per file
rules/<language>/<rule-id>.<ext>          test file with the same base name
rules/github-actions/<rule-id>.test.yaml  test file for YAML rules
checklists/<language>.md                  manual review checklists
docs/                                     methodology, triage, reporting, tooling
docs/vuln-classes/                        one document per vulnerability class
```

Rule folders are `go`, `python`, `javascript` (JavaScript and TypeScript, ids start with `js-`), `java`, `kotlin`, `php`, `csharp`, `github-actions`, and `terraform`. Test files use `// ruleid:` and `// ok:` annotations (or `#` for Python, YAML, and Terraform) on the line before the target line.

## How to use the checklists

1. Pick the checklist for the language and framework you are reviewing.
2. Follow "Where to start" to find entry points, routing, authentication wiring, and configuration.
3. Use the sources and sinks tables to decide what to search for, and run the search commands (labelled for bash with ripgrep and for PowerShell).
4. For each hit, compare the code with the vulnerable and fixed snippets in "Dangerous patterns", then use "False positive killers" to decide quickly whether it is exploitable.
5. Read the "Manual-only checks": they list bugs that no rule in this repository covers, such as object-level authorization and race conditions.
6. Finish with the checkbox list, and use the related rules to scan the code base for the same patterns.

The process documents explain what to do before and after reading code: scoping and threat modeling in `docs/methodology.md`, triage in `docs/triage-false-positives.md`, and reporting in `docs/report-writing.md`.

## Limitations

- Static analysis misses things. A rule that does not fire is not evidence that code is safe, and a rule that fires needs manual validation of reachability, attacker control, sanitization, and impact.
- The rule tests pass with Semgrep 1.190.0 (`semgrep --validate` and `semgrep --test` are both green in CI). Newer Semgrep versions can change matching details, so a failing run may report rules or test cases that need small updates.
- Taint-mode rules follow data inside one function, for a fixed set of request sources (for example `net/http` and gin for Go, Flask, Django, and FastAPI for Python, Express for JavaScript, Spring MVC for Java, Laravel and superglobals for PHP, ASP.NET Core for C#). Other frameworks and cross-file flows need extra sources or a different tool such as CodeQL.
- The GitHub Actions and Terraform rules, the Kotlin rules, and a few others match text with regular expressions. They are less precise than rules that match syntax trees. Kotlin support in Semgrep is limited, so the four Kotlin rules are marked experimental.
- Some rules look at names (variables, functions, receivers) to avoid noise, so unusual naming can hide a bug or cause a false alarm.
- There are no rules for authorization logic, object-level access control, race conditions, or business logic flaws. The documents and checklists cover how to look for them by hand.
- Examples are fictional and minimal. They show shapes of bugs, not complete applications.

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md). False-positive reports and new rule requests have issue templates under `.github/ISSUE_TEMPLATE/`, and pull requests have a checklist. Contributions must be original work and must not name real targets or include details of unreported vulnerabilities.

## Security

To report a problem with the contents of this repository (for example unsafe guidance or a leaked secret), follow [SECURITY.md](SECURITY.md). False positives and missed detections are not security reports; use the issue templates for those.

## License

MIT. See [LICENSE](LICENSE).
