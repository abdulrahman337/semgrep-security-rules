# Injection

Injection happens when data crosses into a different language without being kept apart from the instructions. User text ends up inside an SQL statement, a shell command, a template, a script, or an HTML page, and the interpreter on the other side cannot tell data from code. The fix is almost always structural: keep instructions constant, pass data separately, and encode for the context when data must be embedded.

## What it is

- Command injection: user data becomes part of a command line run through a shell, or controls the program or its options.
- SQL injection: user data becomes part of an SQL statement text instead of a bound parameter.
- NoSQL injection: user-supplied objects carry query operators (for example `$ne` or `$where` in MongoDB) into a filter.
- Code injection and eval injection: user data is evaluated as source code in the application's language.
- Server-side template injection: user data becomes template source, and the template engine evaluates expressions inside it.
- Cross-site scripting (XSS): user data is written into an HTML page without encoding for the context, so the browser runs the attacker's script.
- Prototype pollution: user-controlled keys such as `__proto__` reach a deep merge or setter and change the behavior of every object in the process.
- CI script injection: user-controlled text (titles, branch names, comments) is substituted into a workflow script before the shell parses it.

## Root causes

- Building strings with concatenation, formatting, or interpolation where the target language has a parameter mechanism.
- Believing that quoting or escaping by hand is enough; each context (SQL, shell, HTML, attribute, URL, JavaScript) has different rules and edge cases.
- Passing objects where primitives were expected, so a field that should hold text holds an operator.
- Using dynamic features (`eval`, template strings, dynamic queries) for convenience.
- Switching off the framework's automatic protection (raw output helpers, raw query methods, `mark_safe`, `Html.Raw`).
- Validation by block-list: filtering "bad" characters instead of using a safe construction.
- Second-order flows: data stored safely and later used unsafely by another component.
- Dependency behavior: deep-merge, template, and expression libraries with dangerous defaults.

## How to find it by reading code

### Language-agnostic approach

1. Make a list of interpreters that the application talks to: databases, shells, template engines, script evaluators, HTML output, XML and LDAP parsers, and CI systems.
2. For each, find the calls that send text to the interpreter (query execution, process start, template render, response write, workflow `run:` steps).
3. Look at how that text is built. A constant string with bound parameters is safe. Concatenation, formatting, interpolation, or a string that came from another function is a candidate.
4. Trace every non-constant piece back to its origin. Request data, stored user data, headers, file names, queue messages, and third-party responses all count.
5. Check what stands between source and sink: parameter binding, allow-lists, type conversion to numbers or UUIDs, and context-aware encoders. Be skeptical of hand-written escaping.
6. For identifiers that cannot be parameterized (column names, sort order, table names), check that the value is chosen from a fixed list.
7. For objects from JSON bodies, check that fields are forced to primitive types or validated with a schema before they reach a query, a merge, or a model.
8. For output, check the encoding for the context where the value lands (HTML body, attribute, JavaScript, URL), and check where the framework's escaping is switched off.

### Per-language pointers

- Go: `exec.Command` with `sh -c`, `database/sql` `Query` and `Exec` with built strings, gorm `Raw`, `Where`, and `Order`, sqlx `Get` and `Queryx`, and `text/template` or `template.HTML`.
- Python: `subprocess` with `shell=True`, `os.system`, `cursor.execute` with formatting, Django `raw` and `extra`, `render_template_string`, `mark_safe`, and `Markup`.
- JavaScript and TypeScript: `child_process.exec`, `eval`, `new Function`, `query` and `raw` with concatenation, MongoDB filters built from `req.body`, `res.send` with HTML strings, and lodash `merge` and `set` on request data.
- Java and Kotlin: `Runtime.exec` and `ProcessBuilder` with shells, `Statement` and `createNativeQuery` with concatenation, SpEL and template engines with user expressions, and string templates in Kotlin SQL.
- PHP: `system` and friends, `eval` and `include` with variables, `mysqli_query` and `whereRaw` with concatenation, and `echo` of request values.
- C#: `Process.Start`, `SqlCommand` and `FromSqlRaw` with built strings, `Html.Raw`, `HtmlString`, and `Content` with HTML.
- GitHub Actions: `${{ ... }}` with untrusted contexts inside `run:` and `github-script` code.

## Common false positives

- The value is a constant, an enum, a number converted with a strict parser, or a UUID that is re-serialized.
- The value is chosen from a fixed list (a branch that picks between literals) and never contains request text.
- The framework parameterizes automatically (a struct or map condition in an ORM, an interpolated-string helper that turns holes into parameters).
- Output is encoded by the template engine, or the content type is not HTML (plain text, JSON).
- A shell is used with a constant script and the user value is passed as a positional parameter, not spliced into the script.
- The "eval" is in tooling or tests that never see untrusted input.
- A method with a similar name on an unrelated object (a cache `query`, a regular-expression `exec`).

## Remediation patterns

- Parameterize: bind values separately from the statement text for SQL and for ORMs' raw methods, and map identifiers to allow-lists.
- Avoid shells: call programs with an argument array, put `--` before user-supplied names, validate against allow-lists, and pass values as positional parameters when a shell is unavoidable.
- Force types at the boundary: convert numbers and identifiers, cast request fields to strings before they reach a database filter, and validate bodies against a schema.
- Keep template source constant and pass user data only as context variables; use a sandboxed engine when users author templates.
- Encode output for its context with the framework's default escaping, and avoid raw output helpers; sanitize user-authored HTML with an allow-list sanitizer.
- Never evaluate user data as code; use data formats such as JSON and tables of allowed operations.
- Copy only allow-listed fields before merging objects, and use null-prototype objects for maps keyed by user input.
- In CI, pass untrusted values through environment variables and read them as quoted variables.

```js
// vulnerable
db.query("SELECT id FROM users WHERE name = '" + req.query.name + "'");
// fixed
db.query("SELECT id FROM users WHERE name = ?", [req.query.name]);
```

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-command-injection-exec-shell](../../rules/go/go-command-injection-exec-shell.yaml) | Go | Request data in shell scripts run by `exec` |
| [python-command-injection-subprocess-shell](../../rules/python/python-command-injection-subprocess-shell.yaml) | Python | Request data in shell commands |
| [js-command-injection-child-process-exec](../../rules/javascript/js-command-injection-child-process-exec.yaml) | JavaScript and TypeScript | Request data in shell commands |
| [java-command-injection-runtime-exec](../../rules/java/java-command-injection-runtime-exec.yaml) | Java | Request data in command lines and shell scripts |
| [php-command-injection-shell-exec](../../rules/php/php-command-injection-shell-exec.yaml) | PHP | Request data reaching shell functions |
| [csharp-command-injection-process-start](../../rules/csharp/csharp-command-injection-process-start.yaml) | C# | Request data reaching `Process.Start` |
| [go-sql-injection-database-sql-concat](../../rules/go/go-sql-injection-database-sql-concat.yaml) | Go | Request data in `database/sql` query text |
| [go-sql-injection-gorm-sqlx-raw](../../rules/go/go-sql-injection-gorm-sqlx-raw.yaml) | Go | Request data in gorm and sqlx raw fragments |
| [python-sql-injection-raw-query-format](../../rules/python/python-sql-injection-raw-query-format.yaml) | Python | Request data formatted into SQL |
| [js-sql-injection-query-string-build](../../rules/javascript/js-sql-injection-query-string-build.yaml) | JavaScript and TypeScript | Request data built into SQL text |
| [java-sql-injection-jdbc-string-concat](../../rules/java/java-sql-injection-jdbc-string-concat.yaml) | Java | Request data in JDBC, JPQL, and native queries |
| [php-sql-injection-query-concat](../../rules/php/php-sql-injection-query-concat.yaml) | PHP | Request data built into SQL text |
| [csharp-sql-injection-ado-ef-raw](../../rules/csharp/csharp-sql-injection-ado-ef-raw.yaml) | C# | Request data in ADO.NET, EF raw, and Dapper SQL |
| [js-nosql-injection-mongo-operator-object](../../rules/javascript/js-nosql-injection-mongo-operator-object.yaml) | JavaScript and TypeScript | Request objects used as MongoDB filters |
| [python-ssti-template-string-user-input](../../rules/python/python-ssti-template-string-user-input.yaml) | Python | Request data used as template source |
| [js-code-injection-eval-new-function](../../rules/javascript/js-code-injection-eval-new-function.yaml) | JavaScript and TypeScript | Request data evaluated as code |
| [php-code-injection-eval-include](../../rules/php/php-code-injection-eval-include.yaml) | PHP | Request data in `eval`, `include`, and callables |
| [python-xss-mark-safe-user-input](../../rules/python/python-xss-mark-safe-user-input.yaml) | Python | Request data marked as safe HTML |
| [js-xss-express-res-send-reflected](../../rules/javascript/js-xss-express-res-send-reflected.yaml) | JavaScript and TypeScript | Request data written into HTML responses |
| [php-xss-echo-unescaped-user-input](../../rules/php/php-xss-echo-unescaped-user-input.yaml) | PHP | Request data echoed without escaping |
| [csharp-xss-html-raw-user-input](../../rules/csharp/csharp-xss-html-raw-user-input.yaml) | C# | Request data written as raw HTML |
| [js-prototype-pollution-merge-user-object](../../rules/javascript/js-prototype-pollution-merge-user-object.yaml) | JavaScript and TypeScript | Request objects deep-merged into other objects |
| [gha-script-injection-untrusted-context-in-run](../../rules/github-actions/gha-script-injection-untrusted-context-in-run.yaml) | GitHub Actions | Untrusted expressions inside `run:` scripts |
| [gha-script-injection-github-script-untrusted-context](../../rules/github-actions/gha-script-injection-github-script-untrusted-context.yaml) | GitHub Actions | Untrusted expressions inside `github-script` code |

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [GitHub Actions](../../checklists/github-actions.md)
- [Path traversal and file handling](path-traversal-file-handling.md), the same idea applied to file paths
- [Deserialization, XML entities, and integrity](deserialization.md)
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
