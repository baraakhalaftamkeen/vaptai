---
id: attack-php-lfi-to-rce
title: PHP LFI to RCE via session upload progress
phase: attack
when_to_use: >-
  A confirmed LFI vulnerability exists on a PHP target that may run PHP 5.4–8.x
  with default session.upload_progress settings. Escalates a read-only LFI into
  verified RCE via the session-file-injection chain. Also covers passive
  detection of the vulnerable configuration.
tools_available: [vapt_http_probe, vapt_python_probe]
target_kinds: [web]
auth_sensitive: false
mitre_attack: [T1190, T1059.004]
cwe: [CWE-98, CWE-434]
owasp: [A03:2021]
confidence: medium
version: 1
---

## Workflow

1. **Prerequisite check** — confirm the LFI finding allows reading
   `/tmp/sess_*` or the configured `session.save_path`.
2. **Config detection** — `vapt_http_probe` to check `phpinfo()` or error
   messages for `session.upload_progress.enabled = On` (default).
3. **Race condition exploit** — `vapt_python_probe` to simultaneously:
   a. Send a multipart upload with `PHP_SESSION_UPLOAD_PROGRESS` set to a
      PHP payload.
   b. Race-read the session file via LFI before PHP cleans it up.
4. **Verification** — confirm code execution with a benign canary command
   (e.g., `echo VAPT_CANARY`), never destructive operations.

## Notes
- This technique requires a race condition window — success rate varies by
  server load and PHP version.
- Always verify in a lab/staging environment before attempting on production.
- The session file path is typically `/tmp/sess_<PHPSESSID>` but may vary.
