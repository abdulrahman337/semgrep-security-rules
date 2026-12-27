## What does this pull request change?

## Type of change

- [ ] New rule
- [ ] Change to an existing rule
- [ ] Checklist or document
- [ ] Tooling or CI

## Checklist

- [ ] The work is original and is not copied or lightly rephrased from another project
- [ ] Rule id follows `<lang>-<vuln-class>-<specific-bug>` and matches the file name
- [ ] Required fields and metadata are present, and every reference URL is real
- [ ] The test file has at least 3 `ruleid` and 3 `ok` cases, including a variant and a tricky safe near-miss
- [ ] `semgrep --validate --config rules/` passes
- [ ] `semgrep --test rules/` passes
- [ ] `python scripts/generate_index.py` reports no problems
- [ ] Any rule id mentioned in a checklist or document exists in `rules/`
- [ ] Examples are fictional and contain no real company, program, or unreported vulnerability
- [ ] `CHANGELOG.md` is updated under "Unreleased"
