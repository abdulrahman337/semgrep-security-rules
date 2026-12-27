# Secrets and logging

Credentials committed to source control, secrets printed into logs, and debug features left on all have the same shape: a value that should stay inside a small trusted boundary ends up somewhere many people (or an attacker) can read it. These bugs rarely need clever exploitation. They are found by reading files, history, and log output, and the damage is immediate because a working credential is already a capability.

## What it is

- Hardcoded credentials: passwords, API keys, tokens, signing keys, and connection strings written into source files, configuration, infrastructure code, or sample code.
- Secrets in logs: tokens, cookies, passwords, and full request or response dumps written to log files, standard output, build logs, or monitoring systems.
- Information exposure through debug features: debug pages, stack traces, diagnostic endpoints, and verbose provider logging that reveal configuration, paths, environment variables, and secrets.
- Secrets exposed through infrastructure outputs and state: values printed by plan or apply output, stored in plain text state, or passed through environment files in CI.

## Root causes

- Convenience: a literal value is the quickest way to make something work, and "temporary" values stay.
- Copied sample code and templates with placeholder credentials that became real.
- Version control remembers: removing a secret from the current files does not remove it from history, forks, and clones.
- Logging by default: debug logging of whole requests, headers, and objects, and exception handlers that print configuration.
- Redaction that matches only the exact value: transformed, split, encoded, or tool-printed values escape it.
- Debug flags enabled in production because the same file is used for every environment.
- Secrets passed through channels that are not private: command lines (visible in process lists), build arguments, container image layers, URLs, and CI output.
- Over-shared storage: logs readable by many people, state files with broad access, and artifacts that include environment dumps.

## How to find it by reading code

### Language-agnostic approach

1. Search for credential-shaped names in all file types, not only code: configuration files, environment files, scripts, infrastructure code, container and CI files, documentation, and test fixtures. Typical names are password, secret, token, key, credential, and connection string.
2. Look at the value. Real secrets mix letters and digits, have no spaces, and are not obvious placeholders. Compare against how the secret is supposed to be supplied (environment variable, secret manager).
3. Search history as well as the working tree: old commits, deleted files, and other branches can still hold the value. A secret found in history is compromised even if it has been removed.
4. Find the logging calls and the debug switches. Look for log statements that take a whole request, response, header map, or exception with configuration, and for debug or verbose flags in every environment's configuration.
5. Read what error handling shows to the caller: stack traces, SQL text, file paths, and configuration values in responses.
6. Check CI and infrastructure files for secrets echoed into output, passed on command lines, written to environment files, or exposed as outputs.
7. Check where sensitive values are stored: state files, caches, backups, and artifacts, and who can read them.

### Per-language pointers

- Go: credential-named constants and struct fields, `gin.BasicAuth` accounts with literal passwords, `httputil.DumpRequest`, and `log.Printf` of `r.Header`.
- Python: `SECRET_KEY` and password settings in `settings.py`, `DEBUG = True`, `app.run(debug=True)`, and `logging` calls that receive request objects.
- JavaScript and TypeScript: constants and config objects with literal secrets, `console.log(req.headers)`, `NEXT_PUBLIC_` variables that carry secrets into the browser bundle, and committed `.env` files.
- Java and Kotlin: literal passwords in fields, setters, and `application.properties`, Actuator endpoints that expose the environment, and string templates in log messages that include secrets.
- PHP: committed `.env` files, `APP_DEBUG`, `phpinfo()`, `display_errors`, literal credentials in config arrays and `define` calls, and `env('NAME', 'fallback')` defaults.
- C#: literal credentials in classes and `appsettings.json`, publish profiles, `UseDeveloperExceptionPage` outside development, and logging of whole request objects or exceptions that contain connection strings.
- GitHub Actions: `echo` of `secrets.*`, secrets written to files or environment files, and `::set-env` commands.
- Terraform: provider and variable credentials, outputs without `sensitive = true`, `TF_LOG` set to DEBUG or TRACE, and state files committed or stored with broad access.

## Common false positives

- Names that only look like secrets: the name of a form field, an HTTP header, an environment variable, or a configuration key.
- Documented placeholders such as example values, and empty defaults.
- Public values that look like keys: public keys, certificate fingerprints, public identifiers, and client ids that are meant to be visible.
- Fixtures and test code with fake credentials that are never valid anywhere.
- Hashes and encrypted values that are not themselves secrets.
- Debug settings in development-only configuration files or entry points that are never deployed.
- A diagnostic page that is behind authentication and disabled by environment configuration.

## Remediation patterns

- Take secrets from the environment or a secret manager at run time. Keep the code and the configuration free of values, and give each environment its own credentials.
- Rotate first: any secret that was committed, logged, or printed is compromised. Revoke it, issue a new one, and only then clean up. Rewriting history does not undo exposure.
- Add pre-commit and CI secret scanning, and review `.gitignore` for environment files and state files.
- Log decisions, not data: log identifiers, methods, paths, and outcomes, and use an allow-list of fields for structured logs. Never log whole requests, headers, bodies, or credentials.

```go
// vulnerable
dump, _ := httputil.DumpRequest(r, true)
log.Printf("request: %s", dump)
// fixed
log.Printf("method=%s path=%s request_id=%s", r.Method, r.URL.Path, requestID(r))
```

- Redact at the logging layer for known sensitive fields, and treat redaction as a safety net rather than the control.
- Keep debug off by default and make it an explicit, per-environment setting that production does not use. Return generic error messages and log details privately.
- In CI, pass secrets only to the step that needs them through `env`, never print them, mask derived values, and write to the environment files instead of using retired workflow commands.
- In infrastructure code, mark secret outputs sensitive (or avoid them), use data sources and secret managers instead of literals, encrypt and restrict access to remote state, and keep provider logging at low verbosity.
- Prefer short-lived, narrowly scoped credentials (workload identity, assumed roles) over long-lived keys.

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-secrets-hardcoded-credential-literal](../../rules/go/go-secrets-hardcoded-credential-literal.yaml) | Go | Literal credentials in code |
| [python-secrets-hardcoded-credential-literal](../../rules/python/python-secrets-hardcoded-credential-literal.yaml) | Python | Literal credentials in code and settings |
| [js-secrets-hardcoded-credential-literal](../../rules/javascript/js-secrets-hardcoded-credential-literal.yaml) | JavaScript and TypeScript | Literal credentials in code |
| [java-secrets-hardcoded-credential-literal](../../rules/java/java-secrets-hardcoded-credential-literal.yaml) | Java | Literal credentials in code |
| [kotlin-secrets-hardcoded-credential-literal](../../rules/kotlin/kotlin-secrets-hardcoded-credential-literal.yaml) | Kotlin (experimental) | Literal credentials in properties and arguments |
| [php-secrets-hardcoded-credential-literal](../../rules/php/php-secrets-hardcoded-credential-literal.yaml) | PHP | Literal credentials in code and config |
| [csharp-secrets-hardcoded-credential-literal](../../rules/csharp/csharp-secrets-hardcoded-credential-literal.yaml) | C# | Literal credentials in code |
| [terraform-hardcoded-credentials-in-config](../../rules/terraform/terraform-hardcoded-credentials-in-config.yaml) | Terraform | Literal credentials in providers, resources, and variable defaults |
| [go-secrets-logging-request-dump](../../rules/go/go-secrets-logging-request-dump.yaml) | Go | Request dumps and header maps in logs |
| [python-config-debug-mode-enabled](../../rules/python/python-config-debug-mode-enabled.yaml) | Python | Debug flags and diagnostic debuggers enabled |
| [php-config-debug-and-info-exposure](../../rules/php/php-config-debug-and-info-exposure.yaml) | PHP | `phpinfo`, error display, and debug flags |
| [terraform-sensitive-output-without-sensitive-flag](../../rules/terraform/terraform-sensitive-output-without-sensitive-flag.yaml) | Terraform | Secret-carrying outputs without `sensitive = true` |
| [terraform-provider-debug-logging-secrets](../../rules/terraform/terraform-provider-debug-logging-secrets.yaml) | Terraform | DEBUG and TRACE logging of Terraform and providers |
| [gha-secrets-echoed-to-logs](../../rules/github-actions/gha-secrets-echoed-to-logs.yaml) | GitHub Actions | Secrets printed by `echo` and `printf` |
| [gha-deprecated-set-env-command](../../rules/github-actions/gha-deprecated-set-env-command.yaml) | GitHub Actions | Retired `set-env` and `add-path` commands |

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [GitHub Actions](../../checklists/github-actions.md), [Terraform](../../checklists/terraform.md)
- [Cryptography and TLS](crypto-and-tls.md) for how stored secrets and tokens should be generated and protected
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
