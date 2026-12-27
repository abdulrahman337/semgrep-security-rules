# Triage: deciding whether a scanner finding is real

A scanner reports places that look like a bug. Triage decides whether a place is a bug. Most findings fail one of a few simple tests, and asking the tests in a fixed order makes the decision fast and consistent.

## The decision tree

```mermaid
flowchart TD
    A[Finding from a rule or a manual search] --> B{Is the code reachable from a real entry point?}
    B -- No --> R1[Reject: dead code, test code, unused path. Note it and move on]
    B -- Yes --> C{Does attacker data reach the sensitive operation?}
    C -- No --> R2[Reject: value is a constant, configuration, or server generated]
    C -- Yes --> D{Is there a control that stops the attack on every path?}
    D -- Yes --> R3[Reject, or lower to a hardening note: allow-list, parameter binding, encoding, framework protection]
    D -- Not sure --> E[Read the control closely and try to bypass it on paper]
    E --> D
    D -- No --> F{What can the attacker do with it?}
    F -- Nothing useful --> R4[Reject or note as low value]
    F -- Real impact --> G{Can you show it safely on your own instance?}
    G -- Yes --> H[Confirmed finding: write it up]
    G -- Not possible --> I[Report only if the code reasoning is airtight, and say what was not tested]
```

## The questions in detail

### 1. Reachability

- Which route, job, consumer, or command calls this code? Follow callers upward until you reach an entry point.
- Is the entry point enabled in production? Check feature flags, build tags, profiles, and deployment files.
- Is it test code, a migration, a script, or an example? Those usually do not count.

### 2. Attacker control

- Where does each part of the value come from? A constant, a configuration value, a database column written only by the server, and a number parsed from input are not attacker text.
- Can the attacker write the stored value earlier (second-order flows)?
- How much control is there: the whole value, a prefix, or only a suffix? A fixed scheme and host with a user-controlled path is a different problem from a user-controlled host.

### 3. Controls

- Look for allow-lists, parameter binding, encoding for the right context, type conversion, path confinement, authentication, and network controls.
- Check that the control applies on every path to the sink, not only the main one.
- Try to bypass it: encodings, case changes, alternative separators, type confusion, objects instead of strings, second requests, redirects.
- A control that is weaker than it looks (a prefix check, a block-list, escaping by hand) does not remove the finding.

### 4. Impact

- What is the worst realistic outcome: data read, data changed, code run, account takeover, or only a nuisance?
- Who is affected: the attacker only, one victim, or everyone?
- What privileges does the attacker need first? A bug that needs administrator access has a different value from one that needs none.

### 5. Evidence

- Can you demonstrate it on your own instance with your own accounts? A short, safe proof is the strongest evidence.
- If you cannot run it, can you explain every step of the attack from code, with file and line references?
- Say clearly in the report what you verified and what you inferred.

## Typical false positives by cause

| Cause | Example | How to confirm |
|---|---|---|
| Constant or server-generated value | A query built from a fixed string and an enum | Trace every part of the value to its origin |
| Safe construction the rule did not recognize | Parameter binding in a helper, a custom sanitizer, an allow-list in a wrapper | Read the helper; check every caller |
| Framework protection | Automatic output encoding, built-in CSRF protection, ORM parameterization | Check the framework version and the settings |
| Dead or non-production code | Test fixtures, examples, scripts, disabled modules | Check build files and entry points |
| Name-based match | A method called `query` on a cache, `copy` on a clipboard object | Check the receiver's type |
| Compensating control elsewhere | A gateway that strips identity headers, an egress proxy, a permissions boundary | Read the infrastructure configuration |
| Low-impact data | Reflection without credentials on public data, a debug flag in a local-only file | Check what the data is and who can reach it |

## Typical false negatives to keep in mind

A clean scan is not a clean bill of health. Rules that follow data inside one function miss flows across files and layers. Rules based on names miss unusual names. No rule finds a missing authorization check, a business logic flaw, or a race. Use the checklists to cover those by hand.

## Handling a rule that is wrong

If a rule in this repository fires on safe code or misses a common vulnerable form, open an issue with the "False positive" or "New rule request" template and include a minimal snippet. See [../CONTRIBUTING.md](../CONTRIBUTING.md).

## Recording decisions

For every rejected candidate write one line: location, rule or search that found it, and the reason it was rejected. When the same pattern appears again, the note saves a repeat investigation, and when the code changes you can check whether the reason still holds.

## See also

- [Review methodology](methodology.md)
- [Report writing](report-writing.md)
- [Tooling](tooling.md)
