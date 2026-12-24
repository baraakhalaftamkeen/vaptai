# VAPT-AI v2 vs ARTEX / PENSIEVE / DarkMoon — capability gap analysis

_2026-12-23. Compares our platform (`packages/*`, `services/orchestrator/vapt_orch/graph/engagement.py`) against three open-source autonomous-pentest projects. Goal: find what they do that we don't, and how to build it so we lead all three._

---

## 1. The one-paragraph picture

All four are "LLM plans, real tools execute, findings carry evidence" platforms, but each optimizes a different axis:

- **We** are the strongest at *actually finding and exploiting web vulns*, especially **authenticated** ones — ~65 tools incl. ~40 bespoke probes, self-registration + credential store, WAF-evasion + origin-IP pivot, SAST↔DAST correlation. None of the three matches this depth.
- **ARTEX** (Go) optimizes *agent reasoning + evidence fidelity + containment*: a dual graph (asset + exploration) with a **capability-chain inference engine**, a **recording MITM proxy**, and a Landlock/Docker sandbox.
- **PENSIEVE** (Node) optimizes *provability + determinism*: a zero-dependency SDK owns scope verdicts, CVSS, a **hash-chained evidence ledger**, and the **state-machine gates** — "AI proposes, SDK decides."
- **DarkMoon** (opencode) optimizes *privacy + breadth*: a **tokenizing privacy gateway** (real IPs/creds never reach the model), **50 specialist Markdown agents** (cloud/K8s/IaC/AD/CI-CD), and a **server-verified attack-path graph**.

**Where we're behind:** (1) provable/tamper-evident evidence, (2) data-privacy tokenization, (3) causal attack-path reasoning, (4) network-layer containment, (5) breadth beyond web/network (cloud/K8s/IaC/supply-chain/LLM-target), (6) ecosystem (MCP/SARIF/notifications). Several of these directly attack our known **false-positive** pain (see `memory/run-0a945554-false-positives.md`).

---

## 2. Capability matrix

Legend: ✅ strong · 🟡 partial · ❌ absent

| Capability | Us | ARTEX | PENSIEVE | DarkMoon |
|---|:--:|:--:|:--:|:--:|
| Deep web-vuln probes + custom exploitation | ✅ | 🟡 | ❌ | 🟡 |
| Authenticated scans (self-reg, cred store, OTP) | ✅ | 🟡 | 🟡 | 🟡 |
| WAF evasion + origin-IP pivot | ✅ | 🟡 | ❌ | 🟡 |
| SAST↔DAST correlation / white-box source | ✅ | 🟡 | ✅ | 🟡 |
| CVE/NVD/searchsploit/Tenable intel | ✅ | 🟡 | ❌ | 🟡 |
| Versioned, contract-bounded agent manifests | ✅ | 🟡 | 🟡 | ❌ |
| Deterministic policy engine (deny-by-default) | ✅ | 🟡 | ✅ | 🟡 |
| Graph checkpoint resume | ✅ | ✅ | ✅ | 🟡 |
| RBAC + multi-user API + web dashboard + signoff | ✅ | ✅ | ❌ | 🟡(Pro) |
| **Hash-chained / tamper-evident evidence ledger** | ❌ | 🟡 | ✅ | 🟡 |
| **Recording MITM proxy binding findings↔traffic** | ❌ | ✅ | 🟡 | 🟡 |
| **Deterministic CVSS (LLM proposes vector only)** | ❌ | 🟡 | ✅ | 🟡 |
| **Independent-validator + mandatory negative control** | 🟡 | ✅ | ✅ | 🟡 |
| **Privacy tokenization (data never reaches model)** | ❌ | 🟡(JEPA) | ❌ | ✅ |
| **Causal attack-path / capability-chain graph** | ❌ | ✅ | ✅ | ✅ |
| **Network-layer egress scope enforcement** | ❌ | ✅ | ✅ | 🟡 |
| **Hardened disposable per-run sandbox (Landlock)** | 🟡 | ✅ | ✅ | 🟡 |
| **Argv-prefix interception rules (allow/deny/ask)** | 🟡 | ✅ | 🟡 | 🟡 |
| **Specialist breadth: cloud/K8s/IaC/CI-CD/secrets** | ❌ | 🟡 | 🟡 | ✅ |
| **LLM-target testing (OWASP LLM Top-10 / garak)** | ❌ | ❌ | ❌ | ✅ |
| **Adversarial self-review rubric in prompts** | 🟡 | ✅ | ✅ | ✅ |
| **Embedded ATT&CK/WSTG/CWE taxonomies** | 🟡 | ✅ | ✅ | 🟡 |
| **SARIF export (CI ingestion)** | ❌ | 🟡 | ✅ | 🟡 |
| **MCP server (expose us as tools)** | ❌ | ✅ | 🟡 | ✅ |
| **Notifications + chat-ops + CI/IDE integrations** | ❌ | ✅ | 🟡 | ✅(Pro) |
| **Learnings loop (promote confirmed patterns)** | ❌ | 🟡 | ✅ | 🟡 |
| Binary RE (Ghidra) / mobile / world-model sidecars | ❌ | ✅ | 🟡 | 🟡 |

---

## 3. The gaps that matter, and how to build each in our stack

Ordered by return-on-effort for *our* architecture.

### T1-A. Adversarial self-review rubric (cheapest high-value win — FP killer)
**They:** every DarkMoon agent and ARTEX/PENSIEVE validators carry an explicit rubric — *challenge your own claim* before labelling it `EXPLOITED` / `CONFIRMED` / `UNCONFIRMED`, and sub-agents "MUST NOT finalize."
**Us:** validation is logic-driven but prompts don't force self-adversarial reasoning.
**Build:** add a status-qualification rubric block to the `validate@1` and `analysis@1` system prompts (`packages/agents/vapt_agents/manifests.py` prompt versions + the prompt templates feeding `validate`/`deep_analysis` nodes). Require the model to state the disproving test it ran before promoting `candidate→confirmed`. Directly targets the FP patterns in `memory/run-0a945554-false-positives.md`.

### T1-B. Deterministic decision core ("AI proposes, code decides")
**They:** PENSIEVE's SDK computes CVSS, evidence hashes, state transitions, and the report-ready gate deterministically with tests; the LLM only proposes the CVSS *vector string* and prose.
**Us:** we already do this for the **policy engine** — extend the same discipline.
**Build (3 pieces):**
1. **Deterministic CVSS module** in `packages/domain` or a new `packages/scoring`: 3.1 + 4.0 calculators; LLM proposes the vector, code computes score + severity band; store both raw + any business adjustment. Replaces any model-chosen severity.
2. **Report-ready gate**: a deterministic function that refuses to build a report while any finding is still `candidate` (mirror of PENSIEVE's draft gate). Wire into the `report` node and the `/report/build` route.
3. Keep the pattern: anything a model "decides" that affects a client deliverable should be re-derivable by code.

### T1-C. Tamper-evident evidence ledger
**They:** PENSIEVE hash-chains every evidence record (`entry_hash = sha256(prev|seq|id|sha256|path|…)`) with a `verifyChain()` walker that refuses a corrupted ledger loudly. ARTEX encrypts evidence at rest + ships an `evidence-verify` CLI.
**Us:** `Artifact` already stores `sha256` per blob — but records aren't chained, so deletion/reordering is undetectable.
**Build:** add `seq` + `prev_hash` + `entry_hash` columns to `Artifact`/`FindingObservation` (`packages/persistence/vapt_persistence/models.py`, additive migration), compute the chain on insert, add a `verify_evidence_chain(run_id)` function + a `/runs/{id}/evidence/verify` route and a CLI. This makes our reports court-defensible, which is a real differentiator for a commercial VAPT product.

### T1-D. Causal attack-path / capability-chain graph (biggest capability leap)
**They (all three, three flavors):**
- ARTEX: a **capability ledger** — findings grant capability verbs (`read_file`, `know_signing_key`, `act_as_admin`…); a perceptor derives multi-step chains and feeds *leads* back to the planner.
- DarkMoon: agents declare `enabled_by`; the server promotes a link to **Evidence-Backed only from its own execution records — no model call** (else it stays "Possible").
- PENSIEVE: a deterministic **Dijkstra** shortest-path foothold→crown-jewel with chokepoints, each edge evidence-cited.
**Us:** `ExplorationFact` is a flat fact list (we even expose an `/exploration-graph` route) but has no typed causal edges, no capability ledger, no promotion rule.
**Build:** give exploration facts typed edges (`spawns`/`yields`/`proves`/`enabled_by`), add a capability ledger keyed off confirmed findings, and a **deterministic promoter** that marks a chain "evidence-backed" only when every hop is backed by a `ToolActionRecord`/`FindingObservation` (no LLM in the verdict — copy DarkMoon's rule). Feed derived leads into `intra_planner.py` / the `deep_analysis` node. Plays straight to our existing `deep_analysis` phase and raises us from "list of findings" to "proven kill-chain."

### T2-A. Privacy tokenization gateway (the clearest single feature gap)
**They:** DarkMoon's `PrivacyVault` tokenizes IPs/hosts/URLs/emails/creds into placeholders **before the model sees them**, rehydrates context-aware (shell-quoted) at tool-run, re-tokenizes tool output, and **degrades-not-denies** (if a token would hit an exfil sink the command still runs with the literal token). Rationale: local-LLM reasoning where real target data never leaves the perimeter.
**Us:** `packages/llm_gateway/vapt_llm/gateway.py` only redacts secrets from *stored logs* — the real target IPs/creds still go to the model.
**Build:** a `PrivacyVault` in `llm_gateway` that tokenizes `messages` inside `invoke()` and a rehydrate step in the tool broker (`packages/tools/vapt_tools/broker.py`) just before argv execution; re-tokenize tool output before it re-enters a prompt. We already have the gateway/broker split that makes this clean. Big selling point for clients who won't let data touch a hosted model.

### T2-B. Network-layer egress scope enforcement + hardened disposable sandbox
**They:** PENSIEVE generates a **squid egress allowlist from SCOPE.md** so the toolbox has *no route* to anything out of scope — even a mis-fired tool is blocked at the network, independent of the code policy. ARTEX runs each task's tools in a disposable container on an `internal:true` network behind a per-task egress proxy, with Landlock FS confinement and a single socket-holding runner.
**Us:** scope is enforced in code (strong at the decision layer) but there's no second, network-layer line — a bug or injection that bypasses the broker could still reach out.
**Build:** derive a per-run egress allowlist from `RunScope` and front the toolchain with a squid/firewall sidecar (defense-in-depth); run external tools in a hardened, disposable container (non-root, `cap_drop ALL`, no-new-privileges). Incremental — we already have `RunScope`; this just projects it onto the network.

### T2-C. Argv-prefix interception rules (operator-editable allow/deny/ask)
**They:** ARTEX has DB-driven rules matching by string/regex/**argv-prefix**, priority-ordered allow/deny/ask, each decision recording who decided (human/rule/model/turbo); destructive/exfil gating ships as *editable* rules.
**Us:** the broker is argv-only and the policy engine is class-based (P0–P3) — but there's no operator-tunable, per-command rule layer with an "ask" queue.
**Build:** an interception rule table + matcher in the broker that emits allow/deny/ask, with "ask" feeding our existing `Approval` queue. Complements (doesn't replace) the policy engine; gives operators fine control without code changes.

### T3-A. Specialist breadth — cloud / K8s / IaC / CI-CD / secrets / LLM-target
**They:** DarkMoon ships 50 specialist agents (AWS/Azure/GCP/Entra/K8s/Terraform/GitHub/GitLab/Jenkins/Vault/DBs…), **artifact-gated** (only fire on a concrete leaked key / reachable IMDS), plus a dedicated **LLM-target** agent running **garak** (OWASP LLM Top-10).
**Us:** 8 roles + 57 skills, but web/network-centric — no cloud/container/IaC/supply-chain/LLM-target coverage.
**Build:** our skills system already supports this — author new `library/scan/*.md` skills + wire the CLIs (kube-bench/kubescape, trivy, checkov/tfsec, prowler/scoutsuite, gitleaks is already in). Keep DarkMoon's **artifact-gating** so intrusive cloud probes only run when a credential/artifact is actually in hand. Add a `garak`-backed LLM-target probe — nobody else in web/net OSS has clean LLM-app testing and you already have the probe harness.

### T3-B. Embedded taxonomies + SARIF + learnings loop
**They:** ARTEX embeds ATT&CK/WSTG/CWE for planning + citation; PENSIEVE exports **SARIF 2.1.0** and runs a pack **learnings loop** (promote confirmed patterns with a human gate).
**Build:** bundle ATT&CK/WSTG/CWE lookups into `finding_catalog.py` for citation + the `framework-mapping` report skill; add a SARIF exporter in `report.py` (unlocks CI/code-scanning ingestion); add a learnings loop that proposes new skills/probes from repeatedly-confirmed patterns (human-promoted).

### T3-C. Ecosystem: MCP server + notifications
**They:** ARTEX and DarkMoon both expose themselves over **MCP** and push to Slack/Teams/Telegram/webhook; DarkMoon wires GitHub/GitLab/Jenkins/VS Code/JetBrains/Splunk.
**Build:** an MCP server wrapping our API (start a run, fetch findings, approve) lets us plug into Claude Code / IDEs / n8n; add outbound notifications on approval-needed and run-complete. Lower urgency but cheap and expands reach.

### Optional / likely out-of-scope
Recording MITM proxy (ARTEX) — high-fidelity but heavy; our `burp_request` + `vapt_browser_fetch` + `FindingObservation` cover much of the value. Ghidra/binary-RE, mobile/ADB, JEPA world-model, Dreamer (ARTEX) — out of our stated web/network/source scope; revisit only if we expand.

---

## 4. Where we already lead (don't regress these)

- **Exploitation depth**: ~40 custom probes (`idor_probe`, `bfla_write_probe`, `mass_assign_probe`, `jwt_forge_probe`, `nosqli_probe`, `ssrf_probe`, `xxe_probe`, `auth_bypass_probe`, `impact_probe`/proof-of-impact) — ARTEX/DarkMoon lean on generic nuclei/sqlmap; PENSIEVE barely runs tools itself.
- **Authenticated testing**: self-registration + `TestAccount` store + OTP/login/form-map (`web_login.py`, `form_map.py`) — the hardest part of real web pentests, and our clear moat.
- **WAF evasion + origin-IP pivot** (`waf_evasion.py`, `origin_ip_discovery`) — none of the three has this.
- **Versioned contract-bounded manifests** (`manifests.py`) — stronger governance than DarkMoon's prompt-only agents.
- **Deterministic P0–P3 policy engine** + RBAC + multi-user API + report signoff — enterprise posture the OSS CLIs lack.

**Strategy:** keep the exploitation moat; borrow the other three's *rigor* (provability, privacy, causal chaining, containment) and *breadth* (cloud/K8s/LLM-target). That combination beats all three.

---

## 5. Suggested sequencing

1. **T1-A** adversarial rubric + **T1-B** deterministic CVSS/report-gate — days, immediate FP + credibility win.
2. **T1-C** hash-chained evidence + **T1-D** attack-path/capability graph — the two features that most change how our output is perceived.
3. **T2-A** privacy vault + **T2-B** network egress sandbox — the "enterprise / local-only" story.
4. **T3** breadth (cloud/K8s/LLM-target), SARIF/MCP/notifications — reach and ecosystem.
