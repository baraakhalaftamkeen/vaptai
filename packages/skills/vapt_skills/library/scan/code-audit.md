---
id: scan-code-audit
title: White-box source code audit
phase: scan
when_to_use: >-
  The engagement provides source code (a repository, plugin, or application bundle).
  Perform attacker-first forward analysis from every user-controllable input to
  dangerous sinks, with adversarial verification and measured impact. Covers
  secrets detection, dependency vulnerabilities, and SAST scanning.
tools_available: [semgrep_scan, dep_audit, gitleaks_scan]
target_kinds: [local]
auth_sensitive: false
mitre_attack: [T1588.004, T1195.002]
cwe: [CWE-798, CWE-502, CWE-78, CWE-89, CWE-79]
owasp: [A03:2021, A06:2021, A08:2021, A09:2021]
confidence: high
version: 1
---

## Workflow

1. **Secrets scan** — `gitleaks_scan` on the repository to detect hardcoded
   credentials, API keys, tokens, and private keys.
2. **SAST** — `semgrep_scan` with security-audit rules to identify code-level
   vulnerabilities: injection sinks, deserialization, path traversal, XSS.
3. **Dependency audit** — `dep_audit` to check package manifests (package.json,
   requirements.txt, go.mod, pom.xml) for known CVEs in dependencies.
4. **Triage** — correlate SAST findings with dependency results. Prioritize
   findings where a vulnerable dependency is imported in a reachable code path.

## Notes
- Input-to-sink trace is the gold standard: a finding without a trace is
  informational, not confirmed.
- Semgrep rules cover the OWASP Top 10 patterns; custom rules can be added
  for framework-specific sinks (e.g., Django ORM, Express middleware).
- For large codebases, run incremental scans on changed files to stay within
  time budgets.
