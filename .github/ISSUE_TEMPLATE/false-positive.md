---
name: False positive report
about: A rule flagged code that is not exploitable
title: "[False positive] rule-id"
labels: false-positive
---

## Rule

Rule id (for example `go-tls-verification-disabled`):

Semgrep version (`semgrep --version`):

## Code that was flagged

Please provide the smallest snippet that still triggers the rule. Remove anything private.

```
paste the snippet here
```

## Why this is not exploitable

Explain what makes the flagged code safe (for example: the value is a constant, the input is validated by an allow-list, the code only runs in tests, the framework encodes the output).

## Suggested improvement

If you know how the rule could avoid this case (for example a `pattern-not` or a sanitizer), describe it. A proposed test case for `ok:` is very welcome.
