---
id: scan-active-directory-ghosthound
title: AD attack-surface prioritization (GhostHound)
phase: scan
target_kinds: [network, host]
when_to_use: >-
  BloodHound data has been collected (bloodhound_python ran) and you need
  PRIORITIZED Active Directory attack surface — a domain risk score, cross-signal
  correlations (e.g. Kerberoastable + Domain Admin), and ranked privilege-escalation
  chains to Domain Admin — not just a raw dump of ACL edges. Run alongside
  bloodhound_analyzer; the two complement each other.
tools_available: [ghosthound_analyzer, bloodhound_analyzer, bloodhound_python]
mitre_attack: [T1078, T1558.003, T1550.003, T1484.001]
cwe: [CWE-284, CWE-269]
owasp: []
confidence: high
version: 1
---

## When to use
After `bloodhound_python -c All` has produced the BloodHound JSON collection
(users/computers/groups/domains/gpos/ous/containers). `ghosthound_analyzer`
post-processes that SAME collection — no second collection, no Neo4j.

Run it **in addition to** `bloodhound_analyzer`, not instead of it:
- `bloodhound_analyzer` → raw enumeration of dangerous ACLs (GenericAll, WriteDacl,
  ForceChangePassword…), GPO abuse, and delegation.
- `ghosthound_analyzer` → correlation + a 0–1000 domain risk score + MITRE mapping +
  ranked attack-path chains. It surfaces the *prioritized* story the raw edges don't:
  which exposures are CRITICAL and why.

## Workflow (advisory)
1. `bloodhound_python` with domain creds → BloodHound JSON in the run's loot dir.
2. `bloodhound_analyzer .` → ACL/GPO/delegation abuse paths.
3. `ghosthound_analyzer .` → risk score + correlated findings + attack-path chains.
   The wrapper points GhostHound at the same directory; it tolerates
   bloodhound-python's timestamp-prefixed filenames (it builds canonical
   `users.json` etc. internally) and emits GhostHound's native JSON.

## Reading the output
- **Domain risk score** (0–1000, LOW/MEDIUM/HIGH/CRITICAL) with factor breakdown —
  use it as the headline AD risk for the engagement.
- **Correlation findings** (CRITICAL): Privileged Kerberoastable, Privileged AS-REP,
  Tier-0 Exposure, Privileged Account Sprawl, High-Value Targets — treat these as
  top remediation priorities; each carries affected objects + MITRE technique.
- **Attack paths**: `source -> target` with a chain (e.g. `GenericAll → Reset
  Password → Domain Admin`) and a per-path risk score. These are the escalation
  routes to prove/exploit in the attack phase.

## Known pitfalls
- GhostHound only *analyzes* existing BloodHound data — it does not collect. If
  `bloodhound_python` has not run (or produced no users/computers), the tool records
  a clean skip, not a finding.
- It is an external GPLv3 tool invoked as a separate process; if the checkout is
  missing it skips with an install hint (`third_party/ghosthound` or
  `$VAPT_GHOSTHOUND_HOME`). It does not fail the engagement.
- Its findings are *aggregated categories* with counts, not one row per object —
  read `affected_objects`/`count` for scope. Use `bloodhound_analyzer` when you need
  the per-edge detail.
