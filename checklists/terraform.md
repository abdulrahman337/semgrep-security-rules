# Terraform (AWS) source code review checklist

Applies to Terraform configurations for AWS: root modules, child modules, variable files, and the pipelines that run them. Infrastructure code decides who can reach data, so a small mistake exposes a lot. Use it together with the rules in `rules/terraform/`: the rules find candidates quickly, and this checklist tells you what to read by hand.

## 1. Where to start

- Root modules: find directories that contain a `terraform` block with `required_providers` and a backend. Each one is a deployable unit.
- `provider` blocks: credentials, `assume_role`, regions, and `default_tags`. Look for literal keys and for profiles that grant more than the code needs.
- Backend and state: `backend "s3"` (encryption, locking, bucket policy, who can read the state), local state files committed to git, and `terraform_remote_state` data sources.
- Variables and outputs: `variable` blocks with secret defaults, `*.tfvars` files in the repository, and `output` blocks that return secrets.
- Network and access resources first: `aws_security_group`, `aws_vpc_security_group_*`, `aws_s3_bucket*`, `aws_iam_*`, `aws_kms_*`, and public load balancers.
- Modules: sources pinned to a version or commit (`source = "git::https://...?ref=..."`), registry modules from unknown publishers, and `local-exec` provisioners inside them.
- Pipeline files: how plans and applies run in CI, what credentials they use, who can approve, and where plan output is stored.

## 2. Sources and sinks

### Sources (where unsafe values come from)

| Source | Why it matters | Typical bug |
|---|---|---|
| Literal values in `.tf` and `.tfvars` files | Committed to git and copied into state | Hardcoded credentials |
| `variable` defaults and `default = "..."` | Used when nobody overrides them | Insecure defaults, secret defaults |
| Module inputs from other teams or the registry | Unknown behavior | Over-broad access |
| Remote state outputs | Contain whatever was output | Secrets passed between stacks |
| Data from `external` and `http` data sources, `local-exec` output | Executes or fetches at plan time | Code execution, injection into resources |

### Sinks (dangerous resources and attributes)

| Resource or attribute | Why it matters | Typical bug |
|---|---|---|
| `aws_s3_bucket*` ACLs, policies, `aws_s3_bucket_public_access_block` | Decides public access to objects | Public data exposure |
| `aws_security_group` ingress rules | Decides network reachability | Open admin ports, open databases |
| `aws_iam_policy`, `aws_iam_role_policy`, policy documents | Decides what an identity may do | Wildcard administrator access |
| `encrypted`, `storage_encrypted`, `kms_key_id`, `encrypt_at_rest` | Decides encryption at rest | Unencrypted data |
| `output` blocks | Printed in logs and read by other modules | Secret exposure |
| `provisioner "local-exec"` and `environment` | Runs commands with the pipeline's credentials | Command injection, debug logging |
| `provider` credentials | Authenticates to the cloud | Credential leakage |
| `aws_db_instance` `publicly_accessible`, `deletion_protection`, backup settings | Decides exposure and recovery | Public databases, data loss |
| `aws_lb_listener` protocols, `ssl_policy` | Decides transport security | Plain HTTP, weak TLS |

## 3. Dangerous patterns

### 3.1 Public S3 bucket

Vulnerable:

```hcl
resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  acl    = "public-read"
}
```

Fixed:

```hcl
resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

How to spot it: `public-read`, `public-read-write`, `authenticated-read`, any of the four block settings set to `false`, and bucket policies with `Principal = "*"`.

### 3.2 Security group open to the world

Vulnerable:

```hcl
ingress {
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
```

Fixed:

```hcl
ingress {
  from_port       = 22
  to_port         = 22
  protocol        = "tcp"
  security_groups = [aws_security_group.bastion.id]
}
```

How to spot it: `0.0.0.0/0` or `::/0` on ingress for 22, 3389, database ports, or protocol `-1`. Egress rules are a separate question.

### 3.3 Hardcoded credentials

Vulnerable:

```hcl
provider "aws" {
  access_key = "k9x7Q2mP4vL8zR1t"
  secret_key = "s3cr3t-9d8f7a-xyz-0042"
}
```

Fixed:

```hcl
provider "aws" {
  # credentials come from the environment, a profile, or an assumed role
}
```

How to spot it: `access_key`, `secret_key`, `token`, `password`, and `client_secret` with string literals, and `variable` defaults for credentials. Check git history and state files too.

### 3.4 Encryption switched off

Vulnerable:

```hcl
resource "aws_db_instance" "main" {
  storage_encrypted = false
}
```

Fixed:

```hcl
resource "aws_db_instance" "main" {
  storage_encrypted = true
  kms_key_id        = aws_kms_key.data.arn
}
```

How to spot it: `encrypted = false`, `storage_encrypted = false`, `at_rest_encryption_enabled = false`, `encrypt_at_rest { enabled = false }`, and `aws_ebs_encryption_by_default` disabled.

### 3.5 Administrator policy for everyone

Vulnerable:

```hcl
statement {
  effect    = "Allow"
  actions   = ["*"]
  resources = ["*"]
}
```

Fixed:

```hcl
statement {
  effect    = "Allow"
  actions   = ["s3:GetObject", "s3:ListBucket"]
  resources = [aws_s3_bucket.reports.arn, "${aws_s3_bucket.reports.arn}/*"]
}
```

How to spot it: `"*"` for actions and resources together, `iam:*` or `sts:AssumeRole` on `"*"`, `NotAction` allow statements, and trust policies with `Principal = "*"`.

### 3.6 Secret output without the sensitive flag

Vulnerable:

```hcl
output "db_password" {
  value = aws_db_instance.main.password
}
```

Fixed:

```hcl
output "db_password" {
  value     = aws_db_instance.main.password
  sensitive = true
}
```

How to spot it: outputs whose names mention `password`, `secret`, `token`, or `key`, or whose values come from `random_password`, `tls_private_key`, or database password attributes. `sensitive = true` hides the value in CLI output, but it is still stored in state.

### 3.7 Debug logging in provisioners and pipelines

Vulnerable:

```hcl
provisioner "local-exec" {
  command = "terraform apply -auto-approve"
  environment = {
    TF_LOG = "TRACE"
  }
}
```

Fixed:

```hcl
provisioner "local-exec" {
  command = "terraform apply -auto-approve"
  environment = {
    TF_LOG = "INFO"
  }
}
```

How to spot it: `TF_LOG`, `TF_LOG_CORE`, and `TF_LOG_PROVIDER` set to `DEBUG` or `TRACE` in code, CI files, and Dockerfiles, and provider blocks with `debug = true`.

### 3.8 Manual-only checks

No rule covers these, so read for them:

- State: local state committed to git, remote state buckets without encryption, versioning, or access restrictions, and missing locking. State contains every secret that a resource ever received.
- Public databases and caches (`publicly_accessible = true`), missing `deletion_protection`, and missing backups.
- Load balancers and CDNs: listeners on HTTP without redirect, weak `ssl_policy`, missing WAF where required.
- Logging and monitoring: CloudTrail, VPC flow logs, S3 access logs, and log retention, all of which are often absent.
- IAM details: roles that any account can assume, missing `ExternalId` for cross-account trust, `iam:PassRole` on `"*"`, and long-lived access keys created by Terraform.
- Module and provider supply chain: unpinned versions, `ref=main`, and modules that run `local-exec`.
- Drift and ownership: resources created outside Terraform that the code overwrites, and `lifecycle { ignore_changes }` hiding insecure edits.
- Instance metadata: `http_tokens = "optional"` (IMDSv1) and instance profiles that are too broad.

## 4. Search commands

Shell: bash (ripgrep):

```
rg -n --glob '*.tf' --glob '*.tfvars' 'acl\s*=\s*"(public-read|public-read-write|authenticated-read)"'
rg -n --glob '*.tf' '(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false'
rg -n --glob '*.tf' '0\.0\.0\.0/0|::/0'
rg -n --glob '*.tf' 'protocol\s*=\s*"-1"|from_port\s*=\s*(22|3389)'
rg -n --glob '*.tf' --glob '*.tfvars' '(access_key|secret_key|token|password|client_secret|api_key)\s*=\s*"'
rg -n --glob '*.tf' '(encrypted|storage_encrypted|at_rest_encryption_enabled|transit_encryption_enabled)\s*=\s*false'
rg -n --glob '*.tf' '(actions|Action)\s*=\s*(\[\s*)?"\*"'
rg -n --glob '*.tf' '^\s*output\s+"'
rg -n --glob '*.tf' 'sensitive\s*=\s*true'
rg -n 'TF_LOG|debug\s*=\s*true'
rg -n --glob '*.tf' 'publicly_accessible\s*=\s*true|http_tokens\s*=\s*"optional"|local-exec'
rg -n --glob '*.tf' 'source\s*=\s*"(git::|github\.com)'
```

Shell: PowerShell:

```
Get-ChildItem -Recurse -Include *.tf,*.tfvars | Select-String -Pattern 'acl\s*=\s*"(public-read|public-read-write|authenticated-read)"'
Get-ChildItem -Recurse -Include *.tf | Select-String -Pattern '0\.0\.0\.0/0|::/0'
Get-ChildItem -Recurse -Include *.tf,*.tfvars | Select-String -Pattern '(access_key|secret_key|token|password)\s*=\s*"'
Get-ChildItem -Recurse -Include *.tf | Select-String -Pattern '(encrypted|storage_encrypted)\s*=\s*false'
Get-ChildItem -Recurse -Include *.tf | Select-String -Pattern 'output\s+"'
Get-ChildItem -Recurse -Include *.tf | Select-String -Pattern 'TF_LOG|local-exec'
```

## 5. Platform gotchas

- Terraform state holds resource attributes in plain text, including generated passwords and private keys. `sensitive = true` only hides values in CLI output.
- Resource arguments differ between AWS provider versions. Newer providers split S3 settings into separate resources (`aws_s3_bucket_acl`, `aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration`), so a missing resource can mean a missing control.
- Many encryption and access settings can only be changed by replacing the resource, which pushes teams to leave insecure values in place.
- `0.0.0.0/0` appears legitimately on egress rules and on public web listeners. Read the direction and the port.
- Default encryption exists for some services (S3 default encryption), so a missing block is not always a finding; check the provider version and account settings.
- Variables marked `sensitive` can still be echoed by provisioners and shown in plan output for non-sensitive attributes derived from them.
- `terraform plan` output is often stored as a CI artifact. If the plan contains secrets, so does the artifact.
- Modules from the registry can create wildcard policies or open security groups through defaults. Read the module's variables as well as its inputs in your code.
- `count` and `for_each` can hide risky resources behind conditions, so confirm what the production variables select.

## 6. False positive killers

Ask these in order; stop at the first "no".

1. Reality: does the resource exist in a real environment, or is it an example, a test fixture, or a disabled module (`count = 0`)?
2. Direction and port: is `0.0.0.0/0` on ingress to an administration or data port, or on egress or a public HTTPS listener?
3. Data: what is stored or exposed (public website assets versus logs, backups, or customer data)?
4. Compensating controls: a service control policy, a permissions boundary, an account-level public access block, a WAF, or private subnets with no route to the internet?
5. Source of the value: is the value a literal, a variable with a safe default, or a data source from a secret manager?
6. Impact: who can reach it, and what can they do with it?

## 7. Final review checklist

- [ ] Every root module, provider, backend, and workspace listed
- [ ] State stored remotely, encrypted, versioned, locked, and readable only by the pipeline and a few people
- [ ] No credentials in `.tf`, `.tfvars`, variable defaults, or history
- [ ] No public S3 ACLs or policies; all four public access block settings on
- [ ] Security groups: no world-open ingress to admin or data ports
- [ ] IAM: no wildcard administrator policies; trust policies list specific principals
- [ ] Encryption at rest and in transit enabled; keys managed and rotated
- [ ] Secret outputs marked sensitive, or removed
- [ ] No debug logging in code or pipelines; plan output protected
- [ ] Databases private, backed up, and protected against deletion
- [ ] Load balancers redirect HTTP and use a strong TLS policy
- [ ] Logging and monitoring enabled (CloudTrail, flow logs, access logs)
- [ ] Modules and providers pinned to versions or commits
- [ ] Instance metadata requires IMDSv2

## 8. Related rules

| Rule | What it finds |
|---|---|
| [terraform-aws-s3-bucket-public-acl](../rules/terraform/terraform-aws-s3-bucket-public-acl.yaml) | Public ACLs and disabled public access blocks |
| [terraform-aws-security-group-open-ingress-admin-ports](../rules/terraform/terraform-aws-security-group-open-ingress-admin-ports.yaml) | World-open ingress to SSH, RDP, or all ports |
| [terraform-hardcoded-credentials-in-config](../rules/terraform/terraform-hardcoded-credentials-in-config.yaml) | Literal credentials in providers, resources, and variable defaults |
| [terraform-aws-storage-encryption-disabled](../rules/terraform/terraform-aws-storage-encryption-disabled.yaml) | Encryption explicitly switched off |
| [terraform-aws-iam-policy-wildcard-admin](../rules/terraform/terraform-aws-iam-policy-wildcard-admin.yaml) | Policies that allow every action on every resource |
| [terraform-sensitive-output-without-sensitive-flag](../rules/terraform/terraform-sensitive-output-without-sensitive-flag.yaml) | Secret-carrying outputs without `sensitive = true` |
| [terraform-provider-debug-logging-secrets](../rules/terraform/terraform-provider-debug-logging-secrets.yaml) | DEBUG and TRACE logging of Terraform and providers |
