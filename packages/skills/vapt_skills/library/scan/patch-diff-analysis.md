---
id: scan-patch-diff-analysis
title: Patch diff vulnerability recovery
phase: scan
when_to_use: >-
  Recovering a vulnerability from a vendor fix — a CVE with a patch but no
  public PoC, Patch Tuesday triage, a distribution backport gap, or a
  closed-source security patch that needs root-cause analysis. Diff the patched
  and unpatched builds, infer the bug class from added guards, and verify with
  a PoC that crashes only the unpatched build.
tools_available: [semgrep_scan, dep_audit, vapt_python_probe]
target_kinds: [local]
auth_sensitive: false
mitre_attack: [T1588.005, T1588.006]
cwe: [CWE-1395]
owasp: [A06:2021]
confidence: medium
version: 1
---

## Workflow

1. **Obtain both versions** — download or checkout the patched and unpatched
   versions of the software.
2. **Diff analysis** — compare the two versions to identify the security-relevant
   changes: new bounds checks, sanitization, type checks, or access control.
3. **Bug class inference** — from the patch, determine the vulnerability class
   (buffer overflow, type confusion, use-after-free, injection, etc.).
4. **SAST confirmation** — `semgrep_scan` on the unpatched version to verify
   the vulnerable pattern exists and is absent in the patched version.
5. **PoC development** — `vapt_python_probe` to craft a proof-of-concept that
   triggers the bug in the unpatched version and fails safely on the patched one.

## Notes
- Focus on what the patch ADDED (checks, guards, sanitizers) — that reveals
  what was missing.
- Backport gaps occur when upstream patches are not applied to LTS or
  distribution-maintained forks.
