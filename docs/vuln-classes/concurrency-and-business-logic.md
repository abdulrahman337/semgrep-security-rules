# Concurrency and business logic

Some of the most valuable bugs have no dangerous function in them. The code does exactly what it says; the problem is what it says. Two requests arrive at once and both pass the same check. A client sets a negative quantity or its own price. A step of a multi-step flow is skipped. A token is accepted twice. Scanners cannot find these, because there is no pattern to match: the bug is a rule of the business that the code fails to enforce. This document is a guide to finding them by reading and thinking, and it is honest about the limits of the tooling in this repository.

## What it is

- Race conditions and check-then-use gaps (time-of-check to time-of-use): the code verifies a condition, then acts, and the state changes in between. Examples are spending a balance twice, redeeming a coupon in parallel, creating two accounts with the same unique name, and opening a file after checking its permissions.
- Missing atomicity: a read-modify-write sequence (read a counter, add one, write it back) that is not protected by a lock, a transaction, or an atomic update.
- Business logic flaws: server-side rules that are missing or incomplete, such as trusting a client-supplied price, accepting negative or fractional quantities, applying a discount more than once, or crossing a limit through many small requests.
- Workflow and state-machine bypass: calling a later step directly (confirm payment without paying, approve your own request, reset a password without the emailed token), or moving an object into a state the flow never allows.
- Object-level authorization as logic: acting on another user's object by changing an identifier, or on another tenant's data, when each individual check looks fine.
- Replay and idempotency failures: a request or token that should work once works many times.
- Missing limits: no rate limit, no quota, no maximum size, so a legitimate feature can be abused at scale.
- Numeric edge cases: integer overflow, rounding, currency conversion, and signed versus unsigned mistakes.

## Root causes

- The rule lives only in the user interface, so a direct request skips it.
- The check and the action are separate statements with a gap between them, and nothing makes them one unit.
- Per-instance protection used in a multi-instance deployment: a process-local lock or an in-memory flag does not stop two servers.
- State kept in the client: hidden fields, cookies, prices, discount flags, and step markers that the server trusts on the way back.
- The data model does not enforce the invariant: no unique constraint, no foreign key, no check constraint, no version column.
- Multi-step flows implemented as independent endpoints with no shared server-side state about which step the user is on.
- One-time values (tokens, links, coupons) that are validated but never marked as used, or marked as used after a slow step.
- Optimistic assumptions about ordering: events and messages arrive once and in order.
- Authorization written per feature by copy and paste, so one copy lacks the owner check.

## How to find it by reading code

### Language-agnostic approach

1. Write down the invariants of the business in plain sentences: "a balance never goes negative", "a coupon is used once per customer", "only the owner can view an invoice", "an order is shipped only after payment", "a reset link works once". These are the properties the code must protect.
2. For each invariant, find every place that changes the relevant state, including background jobs, imports, administrative tools, and old API versions.
3. At each place, read the sequence: what is checked, what is changed, and what happens between the two. Look for gaps and for reads that feed later writes without a lock.
4. Ask what happens if two requests run at the same moment, if one request is repeated, if the steps are called out of order, and if a number is zero, negative, huge, or fractional.
5. Check where each value comes from. Prices, totals, discounts, roles, and statuses should be computed or looked up on the server, not read from the request.
6. Read the data layer for enforcement: unique indexes, check constraints, transactions and their isolation level, and version or row-lock mechanisms.
7. For each object lookup by identifier, find the ownership or tenant check, and confirm it is part of the query or enforced by a shared helper.
8. Look at one-time tokens and idempotent operations: where is the "used" mark written, and is it written atomically with the action?
9. Check limits: rate limits on authentication and expensive operations, maximum sizes, and quotas.
10. Test hypotheses safely, on your own instance with your own test accounts: repeat a request, send two at once with a small count, change a number, and call a step out of order. Do not test races against production systems or other people's data.

### Per-language pointers

- Go: shared state in goroutines without a mutex or atomic operation, read-then-write sequences on a `database/sql` connection outside a transaction, `os.Stat` followed by `os.Create` on the same name, and per-process maps used as locks in multi-instance services.
- Python: Django `Model.save()` after reading a value (use `F()` expressions, `select_for_update`, or constraints), `get_or_create` without a unique constraint, and in-process caches used as locks.
- JavaScript and TypeScript: `await` gaps between a check and an update in async handlers, read-then-write against MongoDB or SQL instead of atomic operators (`$inc`, `findOneAndUpdate`, conditional `UPDATE`), and module-level variables used as state.
- Java and Kotlin: `@Transactional` boundaries that do not cover the check, missing `@Version` or row locking, `synchronized` blocks that protect one JVM only, and `findById` followed by `save` on a balance or counter.
- PHP: read-modify-write on Eloquent models without `DB::transaction` and `lockForUpdate`, session-based flow state that a parallel request can change, and file-based locks on shared storage.
- C#: Entity Framework updates without concurrency tokens or row versions, `SaveChanges` after a separate read, and static fields used as caches or locks across requests.
- GitHub Actions and Terraform: workflows without `concurrency` control that deploy the same environment in parallel, and Terraform pipelines running `apply` without state locking.

## Common false positives

- A race on a value where the worst outcome is harmless (a view counter off by one, a cache refreshed twice).
- Operations that are idempotent by design: setting a field to a fixed value twice does no harm.
- A check that looks missing but is enforced one layer down, such as a database constraint, a repository method that always filters by owner, or a gateway rule.
- Single-user or single-process tools where concurrent requests cannot happen.
- Client-side values that the server ignores and recomputes.
- An "IDOR" on an identifier that is intentionally public (a public profile, a shared document with a public link), where the data is meant to be readable.
- A rate limit gap on an endpoint that is cheap, unauthenticated by design, and already protected upstream.

## Remediation patterns

- Make the check and the action one atomic step. Prefer a single conditional statement over read-then-write:

```sql
UPDATE accounts SET balance = balance - 25 WHERE id = 7 AND balance >= 25;
```

then check the affected row count to see whether the debit happened.

- Let the database enforce invariants: unique indexes for "once per customer", check constraints for ranges, foreign keys for ownership, and version columns for optimistic locking.
- Use transactions with an isolation level and locking that match the invariant (row locks for read-modify-write sequences), and retry on conflict.
- Use idempotency keys for operations that must not repeat (payments, orders), and store the key and the result atomically.
- Consume one-time tokens atomically: delete or mark the token in the same statement that authorizes the action, and give tokens a short life.
- Compute prices, totals, discounts, and roles on the server from trusted data. Treat request fields as hints, never as authority.
- Model flows as explicit state machines on the server: store the current state, define the allowed transitions, and reject a request that is not valid from that state.
- Put the owner or tenant condition into the data access path (`WHERE id = ? AND owner_id = ?`) or a shared helper, so no handler can forget it.
- Validate numeric ranges: reject negative, zero, fractional, and oversized values where they are not allowed, use decimal types for money, and guard against overflow.
- Add rate limits, quotas, and size limits that match the cost and risk of each operation, and monitor for abuse.
- Use distributed locks or database-level locking when more than one instance can run the code; a process-local lock does not help.
- Write regression tests that run the operation twice in parallel and out of order.

## Related rules

This repository has no rules for race conditions, business logic flaws, or workflow bypass. Those bugs need an understanding of what the application is supposed to do, so they are found by manual review and testing on a system you own. The closest material is in these documents:

| Document | Why it relates |
|---|---|
| [authn-authz.md](authn-authz.md) | Object-level and function-level authorization, mass assignment, and identity handling |
| [path-traversal-file-handling.md](path-traversal-file-handling.md) | Check-then-use gaps on files, symbolic links, and temporary files |
| [../methodology.md](../methodology.md) | Mapping entry points and writing invariants before reading code |
| [../triage-false-positives.md](../triage-false-positives.md) | Deciding whether a suspected race or logic gap has real impact |

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [GitHub Actions](../../checklists/github-actions.md), [Terraform](../../checklists/terraform.md)
- [Report writing](../report-writing.md), because logic bugs need an especially clear attack scenario
- [Tooling](../tooling.md)
