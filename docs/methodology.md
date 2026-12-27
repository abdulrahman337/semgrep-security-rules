# Source code review methodology

This document describes a repeatable way to review a code base for security problems. It works for a bounty target with published source, an internal service you are asked to assess, or your own project. The goal is a short list of confirmed, reportable findings, each with a clear attack path, rather than a long list of suspicious lines.

Tools and checklists help at every step, but they do not replace the main work: understanding what the application is for, who can talk to it, and what it must never allow.

## 1. Scope and rules

Before reading any code, settle these questions and write the answers in your notes:

- What is in scope: repositories, services, branches, versions, and deployed environments? What is explicitly out of scope?
- What is the legal and contractual basis for the work (a bounty program policy, a statement of work, or ownership)? Stay inside it.
- Which kinds of testing are allowed against live systems? Source review is passive, but any test of a hypothesis against a running system is not. Prefer a local or test instance that you own.
- What counts as impact for this target (data exposure, account takeover, code execution, financial loss), and which classes are excluded by the rules?
- Where do findings go, and what format is expected? See [report-writing.md](report-writing.md).

## 2. Understand the application

Spend the first hour on the application rather than on bugs.

1. Read the README, the architecture notes, the API description, and the deployment files. Write a five-line summary of what the application does.
2. Identify the assets that matter: user accounts, personal data, payment data, secrets, administrative functions, and the build and deploy pipeline.
3. Identify the actors: anonymous visitors, ordinary users, administrators, internal services, and automation. Note what each should be able to do.
4. Run the application locally if you can. Seeing the routes and screens makes the code much easier to read.
5. Record the languages, frameworks, and key libraries with their versions. This decides which checklist and which rules apply.

## 3. Threat model in one page

A short threat model keeps the review focused. Keep it to one page and update it as you learn.

- Entry points: routes, handlers, message consumers, scheduled jobs, command line tools, file uploads, webhooks, and workflow triggers.
- Trust boundaries: where data crosses from an outsider to the application, between services, or from the application to a database, shell, file system, or another network.
- Data flows for the assets from step 2: where they are created, stored, read, changed, logged, and sent elsewhere.
- Abuse stories in plain language: "a user reads another user's invoice", "an anonymous visitor makes the server fetch an internal URL", "a pull request from a fork runs with deploy secrets". Each story points at code to read.

Use the vulnerability class documents in [vuln-classes/](vuln-classes/) to turn each story into things to search for.

## 4. Map the attack surface

1. List every entry point with its intended caller. The language checklists have a "Where to start" section for finding them.
2. For each, note how authentication and authorization are enforced and what the input looks like.
3. Mark the entry points that handle risky operations: file access, outgoing requests, commands, queries, deserialization, templates, redirects, and administrative actions.
4. Read configuration and deployment files, because many findings live there: debug flags, open CORS, broad IAM, permissive workflows, exposed ports, and secrets.

## 5. Read with intent: trace data from source to sink

Reading every file is rarely possible. Read the paths that matter.

1. Pick a sink from the checklist (a query, a command, a file operation, an outgoing request, an output call).
2. Work backwards: where does each argument come from? Follow the value through helper functions, class fields, and configuration until you reach its origin.
3. Work forwards from sources: start at an entry point and follow request data through the code.
4. At each step, ask what the value can be: any string, a number, an object, a file name, a header. Note every check, conversion, or encoding it passes through, and whether that check holds for every path.
5. When the value reaches the sink unchanged or only partly constrained, you have a candidate. Write it down with file, line, source, sink, and the controls you saw.
6. Read authorization separately. For each operation on an object, find the check that the caller may access that object. Missing checks do not show up in data-flow tracing, so look for them deliberately.
7. Keep a list of invariants for logic bugs ("a coupon is used once", "only the owner can edit"), and check each place that changes the related state. See [vuln-classes/concurrency-and-business-logic.md](vuln-classes/concurrency-and-business-logic.md).

## 6. Use tools to widen coverage

Run the tools after you have a mental model, not before.

- Run the Semgrep rules in this repository for the languages in use, and read the findings with the checklist beside you. See [tooling.md](tooling.md).
- Use `ripgrep` for targeted searches from the checklists.
- Use a dependency scanner to list known vulnerable versions, then check whether the vulnerable function is reachable.
- Use secret scanning on the working tree and on history.
- Treat every tool result as a lead. A tool can point at a place to look and cannot decide whether a bug exists.

## 7. Validate each finding

A candidate becomes a finding only after validation. Use the questions in [triage-false-positives.md](triage-false-positives.md):

1. Is the code reachable from an entry point that an attacker can use?
2. Does the attacker control the value, and to what extent?
3. Is there a control (validation, encoding, framework protection, network control) that stops the attack?
4. What is the real impact, and who can cause it?
5. Can you demonstrate it safely? Prefer reasoning from code plus a test on your own instance with your own accounts and data. Do not access other people's data, and do not run destructive tests.

Write down why a candidate was rejected. It saves time when a similar pattern appears later.

## 8. Take notes as you go

Good notes make the report easy and make your work repeatable.

- Keep a running file per target: scope, versions, entry points, threat model, candidate list, and rejected candidates with reasons.
- For each candidate record the file and line, the commit hash, the source, the sink, the controls, and your decision.
- Save the exact commands and test inputs you used on your own instance.
- Record dates and the version you reviewed, because code changes.

## 9. Report

1. Pick the findings that have a clear attack path and real impact. Combine duplicates and drop weak ones.
2. For each finding, write the summary, the affected code with a permanent link to a commit, the attack scenario in steps, the impact, a minimal proof of concept that is safe to run, and the recommended fix. See [report-writing.md](report-writing.md).
3. Reason about severity from impact and likelihood for this application, not from the vulnerability name.
4. Stay inside the rules of the program and be polite and precise in follow-up discussion.

## 10. Common mistakes

- Starting with a scanner and reporting its output without validation.
- Reading code without a model of the application, so everything looks equally important.
- Reporting a dangerous function without showing that attacker data reaches it.
- Skipping authorization because no scanner reports it.
- Testing against live systems outside the permitted scope.
- Overstating severity, or describing theoretical issues as exploitable.
- Not recording the commit that was reviewed.

## 11. Where to go next

- [Language checklists](../checklists/): pick the one for the code base.
- [Vulnerability class documents](vuln-classes/): what each class is, how to find it, and how to fix it.
- [Triage guide](triage-false-positives.md), [report writing](report-writing.md), and [tooling](tooling.md).
