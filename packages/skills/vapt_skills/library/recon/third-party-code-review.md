---
id: recon-third-party-code-review
title: Third-party code safety review
phase: recon
when_to_use: >-
  Before using any third-party code during an engagement — public exploits, PoCs,
  GitHub files, cloned repos, pip/npm/go packages, or scripts piped to a shell.
  Pre-audit the code for backdoors, C2 callbacks, destructive payloads, and
  supply chain indicators before execution.
tools_available: [semgrep_scan, gitleaks_scan, dep_audit]
target_kinds: [local]
auth_sensitive: false
mitre_attack: [T1195.002, T1059]
cwe: [CWE-829, CWE-506]
owasp: [A08:2021]
confidence: high
version: 1
---

## Workflow

1. **Isolate** — download the code to an isolated directory; never run directly
   from an untrusted source.
2. **Secrets check** — `gitleaks_scan` to detect any embedded credentials,
   tokens, or keys that suggest compromise.
3. **SAST review** — `semgrep_scan` with security rules to identify:
   - Outbound network calls (C2 callbacks, data exfiltration)
   - File system writes outside expected paths
   - Process execution (`exec`, `eval`, `system`, `subprocess`)
   - Obfuscated code (base64 decode → eval chains)
4. **Dependency check** — `dep_audit` to verify none of the dependencies are
   known-malicious or typosquatting packages.
5. **Gate** — only proceed with execution after the review passes. Flag any
   suspicious patterns for manual operator review.

## Notes
- Public exploit code is the #1 vector for supply chain attacks against
  pentesters. Never trust, always verify.
- Look for differences between what the README claims and what the code does.
- Check commit history for recent suspicious additions.
