# GitHub Actions source code review checklist

Applies to workflow files under `.github/workflows/`, composite actions, and reusable workflows. A workflow is code that runs with secrets and a repository token, so review it like a service that an outsider can partly control. Use it together with the rules in `rules/github-actions/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- List every file in `.github/workflows/` and every `action.yml` under `.github/actions/`.
- For each workflow, read the `on:` triggers first. Note which events an outsider can cause: `pull_request`, `pull_request_target`, `issues`, `issue_comment`, `workflow_run`, `fork`, `discussion`, and `workflow_dispatch` inputs.
- Read `permissions:` at workflow and job level. The default token permissions depend on repository settings, so a missing block is a finding to understand.
- List every `secrets.*` reference and every `environment:` with its protection rules.
- List every `uses:` line and how it is pinned (full commit SHA, tag, or branch), and whether it comes from a trusted owner.
- Check self-hosted runners (`runs-on: self-hosted`): they keep state between jobs and may sit on an internal network.
- Look at release, deploy, and publish workflows first. They hold the most valuable secrets.

## 2. Sources and sinks

### Sources (untrusted input)

| Expression | Why it matters | Typical bug |
|---|---|---|
| `github.event.issue.title`, `github.event.issue.body` | Written by any user who can open an issue | Script injection |
| `github.event.pull_request.title`, `.body`, `.head.ref`, `.head.label` | Chosen by the author of a pull request, including forks | Script injection |
| `github.head_ref`, branch and tag names | Anyone who can push or fork chooses them | Script injection |
| `github.event.comment.body`, `review.body`, `review_comment.body` | Written by any commenter | Script injection |
| `github.event.head_commit.message`, `commits[*].message`, author names and emails | Chosen by the committer | Script injection |
| `inputs.*` of `workflow_dispatch` and `workflow_call` | Chosen by whoever triggers the run | Script injection |
| Files and artifacts from a pull request or a `workflow_run` | Contents are attacker controlled | Code execution, cache poisoning |

### Sinks (dangerous places)

| Place | Why it matters | Typical bug |
|---|---|---|
| `run:` scripts with `${{ }}` inside | Expression is substituted before the shell parses it | Command injection |
| `actions/github-script` `script:` input | Expression is substituted into JavaScript | Code injection |
| `actions/checkout` with `ref:` of the pull request under `pull_request_target` | Runs fork code with secrets | Secret theft, repository takeover |
| `uses:` with a tag or branch | Publisher can change the code later | Supply chain compromise |
| `permissions: write-all` | Gives the token every scope | Privilege escalation |
| `echo`, `printf` of secrets | Prints to logs | Secret exposure |
| `::set-env`, `::add-path`, `ACTIONS_ALLOW_UNSECURE_COMMANDS` | Output is parsed as commands | Environment injection |
| `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT` writes | Later steps trust the content | Environment injection |
| Caches and artifacts shared between workflows | Poisoned content is trusted later | Code execution |

## 3. Dangerous patterns

### 3.1 Expression injected into a run script

Vulnerable:

```yaml
- run: echo "New issue ${{ github.event.issue.title }}"
```

Fixed:

```yaml
- env:
    TITLE: ${{ github.event.issue.title }}
  run: echo "New issue $TITLE"
```

How to spot it: `${{ ... }}` with an untrusted context inside `run:`. Values that are safe by construction (`github.sha`, `github.run_id`, `github.repository`) are fine.

### 3.2 Expression injected into github-script

Vulnerable:

```yaml
- uses: actions/github-script@v7
  with:
    script: console.log("${{ github.event.comment.body }}")
```

Fixed:

```yaml
- uses: actions/github-script@v7
  env:
    COMMENT: ${{ github.event.comment.body }}
  with:
    script: console.log(process.env.COMMENT)
```

How to spot it: `script:` blocks that contain `${{ ... }}` with an untrusted context. Reading `context.payload` inside the script is the other safe option.

### 3.3 Fork code checked out under pull_request_target

Vulnerable:

```yaml
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
```

Fixed:

```yaml
on: pull_request
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - run: npm ci && npm test
```

How to spot it: `pull_request_target` or `workflow_run` workflows that check out `head.sha`, `head.ref`, `github.head_ref`, or `refs/pull/...`, or that run scripts from the pull request. If privileged work must follow, pass data through artifacts and treat it as untrusted.

### 3.4 Token with every permission

Vulnerable:

```yaml
permissions: write-all
```

Fixed:

```yaml
permissions:
  contents: read
```

How to spot it: `write-all` at workflow or job level, and missing `permissions:` blocks on workflows that handle untrusted events. Grant write scopes per job, only where needed.

### 3.5 Third-party action not pinned

Vulnerable:

```yaml
- uses: tj-actions/changed-files@v44
```

Fixed:

```yaml
- uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567 # v44.0.0
```

How to spot it: `uses:` lines for owners other than `actions` and `github` that end in a tag or branch. Reusable workflows (`owner/repo/.github/workflows/x.yml@ref`) follow the same rule. Pin to the full 40-character SHA and update through a dependency tool.

### 3.6 Secret printed to logs

Vulnerable:

```yaml
- run: echo "Token is ${{ secrets.API_TOKEN }}"
```

Fixed:

```yaml
- env:
    API_TOKEN: ${{ secrets.API_TOKEN }}
  run: ./deploy.sh   # the script reads $API_TOKEN and never prints it
```

How to spot it: `echo`, `printf`, or here-strings with `secrets.*`, debug steps that dump the environment (`env`, `printenv`, `set`), and `ACTIONS_STEP_DEBUG` turned on.

### 3.7 Retired workflow commands

Vulnerable:

```yaml
- run: echo "::set-env name=VERSION::1.2.3"
```

Fixed:

```yaml
- run: echo "VERSION=1.2.3" >> "$GITHUB_ENV"
```

How to spot it: `::set-env`, `::add-path`, and `ACTIONS_ALLOW_UNSECURE_COMMANDS: true`. Also check that anything written to `GITHUB_ENV` or `GITHUB_PATH` is not attacker controlled.

### 3.8 Manual-only checks

No rule covers these, so read for them:

- `workflow_run` workflows that download artifacts from a pull request and use their contents.
- Caches (`actions/cache`) keyed on values an outsider controls, and caches shared between pull request and release workflows.
- Self-hosted runners used for public repositories or for fork pull requests.
- Secrets passed to steps that do not need them (`env:` at workflow level), `secrets: inherit` to reusable workflows, and long-lived cloud keys instead of OIDC with a narrow trust policy.
- OIDC trust conditions that accept any branch or any pull request (`sub` claim checks).
- `if:` conditions that are meant to guard dangerous steps (`github.actor == 'dependabot[bot]'`) and can be bypassed.
- Third-party actions that download and run code at runtime, and `curl | sh` installers in `run:` steps.
- Branch protection, required reviews for workflow changes, and `CODEOWNERS` on `.github/`.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n 'pull_request_target|workflow_run' .github/workflows
rg -n 'run:.*\$\{\{' .github/workflows
rg -n 'script:' .github/workflows
rg -n 'github\.event\.(issue|pull_request|comment|review|head_commit|discussion)|github\.head_ref|inputs\.' .github/workflows
rg -n 'permissions:' .github/workflows
rg -n 'write-all' .github/workflows
rg -n 'uses:\s*[^./ ]+/[^@ ]+@' .github/workflows
rg -n 'uses:\s*[^./ ]+/[^@ ]+@[0-9a-f]{40}' .github/workflows
rg -n 'secrets\.' .github/workflows
rg -n '::set-env|::add-path|ACTIONS_ALLOW_UNSECURE_COMMANDS|ACTIONS_STEP_DEBUG' .github/workflows
rg -n 'self-hosted' .github/workflows
rg -n 'curl .*\|\s*(sh|bash)' .github/workflows
```

Shell: PowerShell:

```
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern 'pull_request_target|workflow_run'
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern 'run:.*\$\{\{'
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern 'github\.head_ref|github\.event\.(issue|pull_request|comment)'
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern 'write-all'
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern 'uses:'
Get-ChildItem .github\workflows -Include *.yml,*.yaml -Recurse | Select-String -Pattern '::set-env|::add-path|ACTIONS_ALLOW_UNSECURE_COMMANDS'
```

## 5. Platform gotchas

- `pull_request` from a fork runs with a read-only token and no secrets. `pull_request_target`, `workflow_run`, `issue_comment`, and `issues` run in the context of the base repository, with secrets and often write access, and they act on content written by outsiders.
- Expressions are replaced before the shell sees the script. Quoting inside the script does not help, because the substituted text can close the quotes.
- Environment variables in `env:` are plain strings seen by the shell as data, which is why they are the safe route.
- Log masking only covers exact secret values. A transformed or split secret is not masked.
- Tags and branches of an action can move. A pinned SHA cannot, though a fork network can hold commits that are not on the original repository, so prefer commits from the official repository.
- The default `GITHUB_TOKEN` permission depends on organization and repository settings (read-only or read-write). A missing `permissions:` block inherits that default.
- Workflow files on the default branch are what privileged triggers run, but a pull request can change a workflow file for `pull_request` events in the same repository.
- A composite action or reusable workflow runs with the permissions of its caller.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Trigger: can an outsider cause this workflow to run, or only maintainers (a push to a protected branch, a manual dispatch by admins)?
2. Attacker control: is the interpolated value untrusted (title, body, branch, comment, input), or built in (`github.sha`, `github.run_id`, a numeric id)?
3. Privilege: what does the job hold (secrets, write token, deployment environment), and is the environment protected by required reviewers?
4. Isolation: is the checked-out code ever executed (installed, built, tested), or only read as data?
5. Pinning: is the action owned by `actions` or `github`, a local path, or pinned to a full SHA already?
6. Impact: what can an attacker reach with this token and these secrets?

## 7. Final review checklist

- [ ] Every workflow and action file listed with its triggers, permissions, secrets, and environments
- [ ] No untrusted expression inside `run:` or `script:`; values pass through `env:`
- [ ] No fork code checked out or executed under `pull_request_target` or `workflow_run`
- [ ] `permissions:` set to the minimum at workflow and job level; no `write-all`
- [ ] Every third-party action and reusable workflow pinned to a full commit SHA
- [ ] Secrets never printed; derived values masked; secrets given only to the steps that need them
- [ ] No retired workflow commands; writes to `GITHUB_ENV` and `GITHUB_PATH` use trusted data only
- [ ] Self-hosted runners limited to trusted workflows
- [ ] Caches and artifacts from untrusted events not trusted by privileged workflows
- [ ] Deployment environments protected; cloud access through OIDC with a narrow trust policy
- [ ] Changes to `.github/` require review

## 8. Related rules

| Rule | What it finds |
|---|---|
| [gha-script-injection-untrusted-context-in-run](../rules/github-actions/gha-script-injection-untrusted-context-in-run.yaml) | Untrusted expressions inside `run:` scripts |
| [gha-script-injection-github-script-untrusted-context](../rules/github-actions/gha-script-injection-github-script-untrusted-context.yaml) | Untrusted expressions inside `github-script` code |
| [gha-pull-request-target-checkout-pr-head](../rules/github-actions/gha-pull-request-target-checkout-pr-head.yaml) | Fork code checked out under `pull_request_target` |
| [gha-permissions-write-all](../rules/github-actions/gha-permissions-write-all.yaml) | `permissions: write-all` |
| [gha-unpinned-third-party-action](../rules/github-actions/gha-unpinned-third-party-action.yaml) | Third-party actions not pinned to a SHA |
| [gha-secrets-echoed-to-logs](../rules/github-actions/gha-secrets-echoed-to-logs.yaml) | Secrets printed by `echo` and `printf` |
| [gha-deprecated-set-env-command](../rules/github-actions/gha-deprecated-set-env-command.yaml) | Retired `set-env` and `add-path` commands |
