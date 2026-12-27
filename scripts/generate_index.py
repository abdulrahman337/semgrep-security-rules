#!/usr/bin/env python3
"""Generate the Markdown rules index and lint the Semgrep rules.

Usage:
    python scripts/generate_index.py
    python scripts/generate_index.py --rules-dir rules

What it does:
    1. Reads every rule YAML file under the rules directory. Test files named
       *.test.yaml or *.test.yml are skipped.
    2. Lints each rule: required fields, required metadata keys, rule id format,
       file name equal to the rule id, unique ids, a test file next to the rule,
       and at least three "ruleid" and three "ok" annotations in that test file.
    3. Prints a Markdown table of all rules and a per-language count table.

Exit status:
    0  everything is consistent
    1  at least one lint problem was found (details are printed to stderr)
    2  the rules directory is missing or PyYAML is not installed

This script does not run Semgrep. It requires PyYAML: pip install pyyaml
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.stderr.write("PyYAML is required. Install it with: pip install pyyaml\n")
    sys.exit(2)

REQUIRED_FIELDS = ("id", "languages", "severity", "message", "metadata")
REQUIRED_METADATA = (
    "cwe",
    "owasp",
    "confidence",
    "likelihood",
    "impact",
    "category",
    "subcategory",
    "technology",
)
VALID_SEVERITY = ("ERROR", "WARNING", "INFO")
VALID_LEVELS = ("HIGH", "MEDIUM", "LOW")
MIN_CASES = 3

RULE_ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)+$")
CWE_RE = re.compile(r"CWE-\d+")

GROUP_NAMES = {
    "go": "Go",
    "python": "Python",
    "javascript": "JavaScript/TypeScript",
    "java": "Java",
    "kotlin": "Kotlin",
    "php": "PHP",
    "csharp": "C#",
    "github-actions": "GitHub Actions",
    "terraform": "Terraform",
}
GROUP_ORDER = list(GROUP_NAMES)

ACRONYMS = {
    "sql": "SQL",
    "nosql": "NoSQL",
    "ssrf": "SSRF",
    "xss": "XSS",
    "tls": "TLS",
    "ssl": "SSL",
    "jwt": "JWT",
    "xxe": "XXE",
    "cors": "CORS",
    "csrf": "CSRF",
    "ssti": "SSTI",
    "http": "HTTP",
    "https": "HTTPS",
    "json": "JSON",
    "xml": "XML",
    "yaml": "YAML",
    "api": "API",
    "rce": "RCE",
    "ldap": "LDAP",
    "aws": "AWS",
    "iam": "IAM",
    "md5": "MD5",
    "sha1": "SHA-1",
    "iv": "IV",
    "url": "URL",
    "uri": "URI",
    "html": "HTML",
    "os": "OS",
    "id": "ID",
    "gcm": "GCM",
    "cbc": "CBC",
    "dos": "DoS",
    "idor": "IDOR",
}


def is_rule_file(path: Path) -> bool:
    """Return True for rule YAML files and False for *.test.yaml test files."""
    if path.suffix not in (".yaml", ".yml"):
        return False
    return not path.name.endswith((".test.yaml", ".test.yml"))


def display_group(group: str) -> str:
    return GROUP_NAMES.get(group, group)


def group_sort_key(group: str) -> tuple[int, str]:
    if group in GROUP_ORDER:
        return (GROUP_ORDER.index(group), group)
    return (len(GROUP_ORDER), group)


def humanize(rule_id: str) -> str:
    """Turn 'go-command-injection-exec-shell' into 'Command injection exec shell'."""
    tokens = rule_id.split("-")
    if len(tokens) > 1:
        tokens = tokens[1:]
    words = [ACRONYMS.get(token, token) for token in tokens]
    text = " ".join(words)
    return text[:1].upper() + text[1:] if text else rule_id


def cwe_ids(metadata: dict) -> str:
    raw = metadata.get("cwe", "")
    if isinstance(raw, list):
        raw = " ".join(str(item) for item in raw)
    found = CWE_RE.findall(str(raw))
    return ", ".join(dict.fromkeys(found)) or "n/a"


def count_annotations(text: str, rule_id: str, kind: str) -> int:
    pattern = re.compile(
        r"(?:#|//)\s*" + kind + r":\s*" + re.escape(rule_id) + r"(?![\w-])"
    )
    return len(pattern.findall(text))


def lint_rule(rule: dict, path: Path) -> list[str]:
    problems: list[str] = []
    where = path.as_posix()

    for field in REQUIRED_FIELDS:
        if field not in rule or rule[field] in (None, "", [], {}):
            problems.append(f"{where}: missing required field '{field}'")

    rule_id = str(rule.get("id", ""))
    if rule_id:
        if not RULE_ID_RE.match(rule_id):
            problems.append(f"{where}: rule id '{rule_id}' is not kebab-case")
        if rule_id != path.stem:
            problems.append(
                f"{where}: file name must equal the rule id ('{rule_id}')"
            )

    severity = rule.get("severity")
    if severity is not None and severity not in VALID_SEVERITY:
        problems.append(f"{where}: severity must be one of {', '.join(VALID_SEVERITY)}")

    languages = rule.get("languages")
    if languages is not None and not isinstance(languages, list):
        problems.append(f"{where}: 'languages' must be a list")

    metadata = rule.get("metadata")
    if isinstance(metadata, dict):
        for key in REQUIRED_METADATA:
            if key not in metadata or metadata[key] in (None, "", [], {}):
                problems.append(f"{where}: missing metadata key '{key}'")
        for key in ("confidence", "likelihood", "impact"):
            value = metadata.get(key)
            if value is not None and str(value).upper() not in VALID_LEVELS:
                problems.append(
                    f"{where}: metadata.{key} must be one of {', '.join(VALID_LEVELS)}"
                )
        cwe = str(metadata.get("cwe", ""))
        if cwe and not cwe.startswith("CWE-"):
            problems.append(f"{where}: metadata.cwe must start with 'CWE-'")
    elif metadata is not None:
        problems.append(f"{where}: 'metadata' must be a mapping")

    return problems


def lint_tests(rule_id: str, path: Path) -> list[str]:
    tests = [
        candidate
        for candidate in path.parent.glob(path.stem + ".*")
        if candidate != path and candidate.is_file()
    ]
    if not tests:
        return [
            f"{path.as_posix()}: no test file next to the rule "
            f"(expected {path.stem}.<extension>)"
        ]
    text = "\n".join(
        candidate.read_text(encoding="utf-8", errors="replace") for candidate in tests
    )
    problems: list[str] = []
    for kind in ("ruleid", "ok"):
        found = count_annotations(text, rule_id, kind)
        if found < MIN_CASES:
            problems.append(
                f"{tests[0].as_posix()}: only {found} '{kind}' annotation(s) for "
                f"{rule_id}, at least {MIN_CASES} are required"
            )
    return problems


def collect(rules_dir: Path) -> tuple[list[dict], list[str]]:
    entries: list[dict] = []
    problems: list[str] = []
    seen_ids: dict[str, str] = {}

    files = sorted(
        candidate
        for candidate in rules_dir.rglob("*")
        if candidate.is_file() and is_rule_file(candidate)
    )
    for path in files:
        where = path.as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            problems.append(f"{where}: invalid YAML ({exc})")
            continue

        rules = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(rules, list) or not rules:
            problems.append(f"{where}: no 'rules' list found")
            continue
        if len(rules) != 1:
            problems.append(
                f"{where}: expected exactly one rule per file, found {len(rules)}"
            )

        relative = path.relative_to(rules_dir)
        group = relative.parts[0] if len(relative.parts) > 1 else "other"

        for rule in rules:
            if not isinstance(rule, dict):
                problems.append(f"{where}: a rule entry is not a mapping")
                continue
            problems.extend(lint_rule(rule, path))

            rule_id = str(rule.get("id", ""))
            if rule_id:
                if rule_id in seen_ids:
                    problems.append(
                        f"{where}: duplicate rule id '{rule_id}' "
                        f"(also defined in {seen_ids[rule_id]})"
                    )
                seen_ids[rule_id] = where
                problems.extend(lint_tests(rule_id, path))

            metadata = rule.get("metadata")
            if not isinstance(metadata, dict):
                metadata = {}
            entries.append(
                {
                    "id": rule_id or path.stem,
                    "group": group,
                    "severity": str(rule.get("severity", "n/a")),
                    "confidence": str(metadata.get("confidence", "n/a")).upper(),
                    "cwe": cwe_ids(metadata),
                }
            )
    return entries, problems


def render(entries: list[dict]) -> str:
    ordered = sorted(entries, key=lambda e: (group_sort_key(e["group"]), e["id"]))
    lines = [
        "## Rules index",
        "",
        "| Rule ID | Language | Vulnerability | Severity | Confidence | CWE |",
        "|---|---|---|---|---|---|",
    ]
    for entry in ordered:
        lines.append(
            f"| `{entry['id']}` | {display_group(entry['group'])} "
            f"| {humanize(entry['id'])} | {entry['severity']} "
            f"| {entry['confidence']} | {entry['cwe']} |"
        )

    counts = Counter(entry["group"] for entry in entries)
    lines += ["", "## Rule count by language", "", "| Language | Rules |", "|---|---|"]
    for group in sorted(counts, key=group_sort_key):
        lines.append(f"| {display_group(group)} | {counts[group]} |")
    lines.append(f"| **Total** | **{len(entries)}** |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    default_dir = Path(__file__).resolve().parent.parent / "rules"
    parser = argparse.ArgumentParser(
        description="Print the Markdown rules index and lint the Semgrep rules."
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=default_dir,
        help="directory that contains the rule folders (default: ./rules)",
    )
    args = parser.parse_args(argv)

    rules_dir: Path = args.rules_dir
    if not rules_dir.is_dir():
        sys.stderr.write(f"Rules directory not found: {rules_dir}\n")
        return 2

    entries, problems = collect(rules_dir)
    print(render(entries))

    if problems:
        sys.stderr.write(f"\n{len(problems)} problem(s) found:\n")
        for problem in problems:
            sys.stderr.write(f"  - {problem}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
