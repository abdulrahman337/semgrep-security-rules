# Tooling for source code review

Tools find candidates. You decide what is real. This guide covers the tools that fit the method in [methodology.md](methodology.md): ripgrep for fast search, Semgrep for rules (including the ones in this repository), ast-grep for syntax-aware search, CodeQL for deeper data-flow queries, and editor navigation for reading code.

## ripgrep

ripgrep (`rg`) searches files quickly and respects `.gitignore`. It is the best first tool for the checklists' search commands.

```
rg -n 'pattern' path/
rg -n --type py 'subprocess\.run\(.*shell'
rg -n -g '*.{js,ts}' -g '!node_modules' 'child_process'
rg -n -C 3 'pattern' path/
rg -l 'pattern' path/
```

Useful flags: `-n` line numbers, `-C 3` context, `-l` file names only, `-g` glob filters, `--type` language filters, `-i` case-insensitive, and `-U` multi-line matching with `--multiline-dotall` when needed.

PowerShell equivalent when `rg` is not installed:

```
Get-ChildItem -Recurse -Filter *.py | Select-String -Pattern 'subprocess\.run\(.*shell'
```

Search history for secrets that were removed:

```
git log -p -S 'AKIA' --all
git grep -n 'password' $(git rev-list --all)
```

## Semgrep

Semgrep matches code patterns and, in taint mode, follows data from sources to sinks inside a function.

Install and run the rules in this repository:

```
pip install semgrep
semgrep --config rules/ path/to/code
semgrep --config rules/go/ path/to/code
semgrep --config rules/python/python-ssrf-requests-user-url.yaml path/to/code
```

Validate and test the rules themselves:

```
semgrep --validate --config rules/
semgrep --test rules/
```

Useful options:

- `--json`, `--sarif`: machine-readable output for other tools.
- `--severity ERROR`: only the higher severity findings.
- `--exclude tests --exclude vendor`: skip paths that do not matter.
- `--metrics off`: do not send usage metrics.
- `--dataflow-traces`: show the path from source to sink for taint findings.

Notes on this repository's rules:

- Taint rules follow data inside one function for a fixed set of request sources. A flow that crosses files or layers needs extra sources or another tool.
- Some rules match names or text with regular expressions. They are less precise than syntax-tree rules, so triage each result.
- The Kotlin rules are experimental.
- The tests are written to be validated by CI. See the limitations section of the main README.

To write a rule of your own, start from a vulnerable example, write the pattern, write tests with `ruleid` and `ok` annotations, run `semgrep --test`, and read [../CONTRIBUTING.md](../CONTRIBUTING.md) for the conventions of this repository.

## ast-grep

ast-grep searches and rewrites code using syntax-tree patterns, which makes it good for quick structural searches that are awkward with regular expressions.

```
sg run --pattern 'exec.Command($SHELL, "-c", $CMD)' --lang go path/
sg run --pattern 'eval($X)' --lang javascript path/
```

Use `$NAME` for a single node and `$$$ARGS` for a list. It does not do data-flow analysis, so treat results as candidates.

## CodeQL

CodeQL builds a database from the code and runs queries with data-flow and taint tracking across files. It takes longer to set up than Semgrep and is the right tool when a flow crosses many layers.

Typical steps:

```
codeql database create db --language=python --source-root=path/to/code
codeql database analyze db codeql/python-queries --format=sarif-latest --output=results.sarif
```

Check the license terms for your use case before running it on code that you do not own. Read the SARIF output in an editor extension or a viewer, and triage results like any other tool output.

## Dependency and secret scanners

- Dependency audit tools (`pip-audit`, `npm audit`, `osv-scanner`, `cargo audit`, `dotnet list package --vulnerable`) list known vulnerable versions. Check whether the vulnerable function is reachable before reporting anything.
- Secret scanners (for example `gitleaks` and `trufflehog`) search the working tree and the history. Treat a hit as a lead: confirm that the value is real, and never test credentials that you are not authorized to use.

## Editor and navigation

Reading is the main work, so use a good editor:

- Go to definition and find all references: follow a value from source to sink and list every caller of a function.
- Call hierarchy views (incoming and outgoing calls) for tracing paths.
- Full-text search across the repository with regular expressions.
- Git blame and history for context on why code looks the way it does, and for finding when a control was added or removed.
- Open the same checklist in a second pane and tick items as you go.

## A practical workflow

1. Read the README and run the application locally if possible.
2. Run the checklist's search commands with ripgrep to find entry points and sinks.
3. Run Semgrep with the rules for the language; sort by severity and confidence.
4. Triage each finding with [triage-false-positives.md](triage-false-positives.md).
5. For flows the rules cannot follow, read the code with go-to-definition, or write a CodeQL query.
6. Check authorization and business logic by hand.
7. Record decisions in your notes and write the report with [report-writing.md](report-writing.md).

## See also

- [Review methodology](methodology.md)
- [Triage guide](triage-false-positives.md)
- [Report writing](report-writing.md)
