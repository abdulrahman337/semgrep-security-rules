# Changelog

All notable changes to this project are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- All 105 rules now pass `semgrep --validate` and `semgrep --test` with Semgrep 1.190.0 (15 rules failed before this fix).
- 13 rules had name-based `metavariable-regex` constraints written without a leading `.*`. Semgrep anchors these regexes at the start of the metavariable text, so any value whose sensitive name was not the first token (for example `self.session`, `$pdo`, `$client`, `new XStream()`, `webClient`, `GenerateApiKey`, `hashPassword`, `forms.ModelForm`, `resetToken`) never matched, and the rules silently missed their own test cases: `csharp-crypto-insecure-random-token`, `csharp-crypto-weak-algorithm-md5-sha1-des`, `java-crypto-weak-cipher-or-hash`, `java-deserialization-objectinputstream-untrusted`, `java-ssrf-url-open-connection-user-url`, `js-crypto-math-random-token`, `php-crypto-insecure-random-token`, `php-crypto-weak-hash-password-md5-sha1`, `php-sql-injection-query-concat`, `php-ssrf-curl-file-get-contents-user-url`, `python-crypto-insecure-random-token`, `python-mass-assignment-modelform-all-fields`, `python-tls-verification-disabled`.
- `csharp-crypto-insecure-random-token` also never matched C# variable declarations (`var token = random.Next(...)`), because `$X = <... ... ...>` assignment patterns do not match `var` declarations in C# and `$TYPE $X = ...` patterns are a parse error for C#. The rule now has a `pattern-regex` branch with a named capture group for declarations.
- `php-open-redirect-header-location-user-url` fired on safe redirects. The `Location` header regex used `\s*:\s*` before a negative lookahead, and regex backtracking re-checked the lookahead one character early (at the whitespace), which defeated the guard for every input. The whitespace quantifier is now possessive (`*+`) so it cannot give characters back.
- `go-crypto-static-iv-nonce` fired on fresh nonces. The `[]byte{...}` composite-literal source also matched `make([]byte, n)` in Semgrep's Go normalization, so every standard `nonce := make([]byte, gcm.NonceSize())` was treated as a constant. The source is now a `pattern-regex` that matches only real composite literals.

### Changed

- README limitation text updated: the rules are now tested with Semgrep 1.190.0 instead of untested.

## [0.1.0] - Initial release

### Added

- 105 original Semgrep rules, each with a test file that has at least three vulnerable and three safe cases: Go (15), Python (15), JavaScript and TypeScript (15), Java (12), Kotlin (4, experimental), PHP (15), C# (15), GitHub Actions workflows (7), and Terraform (7).
- Eight review checklists: Go, Python, JavaScript and TypeScript, Java (with a Kotlin section), PHP, C#, GitHub Actions, and Terraform.
- Process documents: review methodology, false-positive triage with a decision tree, report writing with a fictional example report, and a tooling guide.
- Eight vulnerability class documents: injection, authentication and authorization, SSRF, path traversal and file handling, deserialization and XML entities, secrets and logging, cryptography and TLS, and concurrency and business logic.
- `scripts/generate_index.py`, which prints the rules table and lints rule files, rule ids, metadata, and test annotations.
- Continuous integration workflow that validates the rules, runs the rule tests, and checks the rules index.
- Repository files: license, contributing guide, security policy, code of conduct, issue templates, and pull request template.
