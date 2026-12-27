# Contributing

Thank you for helping improve this playbook. The goal is a small set of sharp, well-tested rules and accurate review material, not a large pile of noisy patterns. Quality beats quantity.

## Ground rules

- **Original work only.** Do not copy or lightly rephrase rules from other projects (Semgrep community rules, CodeQL queries, Bandit, gosec, ESLint plugins, and similar). Start from a bug pattern you have seen in real code and encode it yourself.
- **Defensive and authorized-testing purpose only.** No weaponized exploit chains, no attack payload kits, and no details of unreported vulnerabilities in real products.
- **Fictional examples.** Do not name real companies, programs, or products as targets. Example code and example reports must be invented.
- **No invented facts.** Do not add CVEs, statistics, bounties, or case studies you cannot verify. If you cite a real CVE, you must be certain of it and mark it "verify before publishing".
- **Honest testing claims.** Do not write that a rule "has been tested" unless CI shows the tests passing.

## Adding or changing a rule

### Layout and naming

- Folder: `rules/<language>/`. Folder names are `go`, `python`, `javascript` (JavaScript and TypeScript), `java`, `kotlin`, `php`, `csharp`, `github-actions`, and `terraform`.
- One rule per file. The file name is the rule id: `rules/go/go-tls-verification-disabled.yaml`.
- Rule id format: `<lang>-<vuln-class>-<specific-bug>` in kebab-case, unique across the whole repository.
- The test file sits next to the rule with the same base name and the language extension (`.go`, `.py`, `.js`, `.ts`, `.java`, `.kt`, `.php`, `.cs`, `.tf`). For GitHub Actions rules the test file is `<rule-id>.test.yaml`.

### Required fields

Every rule has `id`, `languages`, `severity`, `message`, and `metadata`.

- `message`: two to four sentences covering what is wrong, why it is exploitable, and how to fix it.
- `metadata` must include `cwe` (the full CWE string), `owasp`, `confidence`, `likelihood`, `impact`, `category: security`, `subcategory: [vuln]`, `technology`, and `references`.
- `references` may only contain real, well-known URLs (OWASP, CWE/MITRE, official language or framework documentation). If you are not sure a URL exists, leave it out.
- Add `fix:` or `fix-regex:` only when the autofix is safe and always correct.

`rules/go/go-tls-verification-disabled.yaml` is a compact example of a complete rule.

### Design principles

- Start from the three most common ways developers write the vulnerable code, and cover those variants.
- Precision first. A rule that fires on safe code gets ignored. If a pattern cannot be made precise, set `confidence: LOW` and say so in the message, or drop the rule.
- Use taint mode (`mode: taint`) for source-to-sink bugs and plain patterns for syntactic bugs.
- Use `pattern-not`, `pattern-inside`, `pattern-not-inside`, and the `metavariable-*` operators to cut false positives.
- When you are unsure a construct is valid Semgrep syntax, choose a simpler formulation that you are certain about.

### Tests

- At least three vulnerable cases and three safe cases per rule.
- Include one variant of the vulnerable pattern (different variable names, a wrapped call, or an intermediate variable) and one tricky safe near-miss.
- Annotate the line immediately before the target line: `// ruleid: <rule-id>` and `// ok: <rule-id>` for Go, JavaScript, TypeScript, Java, Kotlin, PHP, and C#; `# ruleid: <rule-id>` and `# ok: <rule-id>` for Python, YAML, and Terraform.
- Put explanatory comments above the annotation line, never between the annotation and the code.
- PHP test files start with `<?php`. Test code must be realistic, small, fictional, and syntactically valid.

### Validate locally

```
pip install semgrep pyyaml
semgrep --validate --config rules/
semgrep --test rules/
python scripts/generate_index.py
```

`scripts/generate_index.py` also lints the rules: it checks required fields, id format, the file name, unique ids, the presence of a test file, and the minimum number of annotations.

## Adding or changing a checklist or document

- Checklists follow the structure used by the existing files in `checklists/`.
- Every rule id mentioned in a checklist or document must exist in `rules/`.
- Commands must be syntactically correct and labeled with the shell they are written for.

## Pull requests

1. Keep each pull request focused: one rule, one checklist, or one document.
2. Fill in the pull request template.
3. Make sure the `semgrep-test` workflow passes.
4. Update `CHANGELOG.md` under "Unreleased".

## Reporting false positives and requesting rules

Use the issue templates. A minimal code snippet that triggers the problem is the most useful thing you can provide.
