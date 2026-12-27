# Security Policy

## Scope

This repository contains Semgrep rules, Markdown documents, and a small Python script. It does not ship a running service.

Please report privately if you find:

- a problem in `scripts/generate_index.py` or in the CI workflow that could be abused (for example, unsafe handling of untrusted input);
- guidance in a rule message, checklist, or document that would lead a reader to introduce a vulnerability (for example, an unsafe remediation example presented as a fix);
- accidentally committed secrets or personal data.

## Out of scope

False positives and false negatives in rules are not security vulnerabilities. Please open an issue using the "False positive" or "New rule request" template instead.

## How to report

Use GitHub private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Please include the affected file, a short description of the problem, and how you found it.

## What to expect

This is a volunteer-maintained project. Reports are handled on a best-effort basis, with no guaranteed response time and no bounty. Confirmed problems are fixed and noted in `CHANGELOG.md`.

## Testing other people's systems

The material in this repository is for defensive work and authorized security testing only. Always stay within the scope and rules of engagement of the program or organization you are working with.
