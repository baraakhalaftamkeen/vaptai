# How ARTEX / PENSIEVE / DarkMoon actually work — mechanics reference

_2026-12-23. Companion to `competitive-analysis-artex-pensieve-darkmoon.md`. This is the implementation-level "how", organized by subsystem, with the concrete file formats, schemas and algorithms, and — for each — **what to copy and where it lands in our stack**. Read this before building any gap fix._

Quick orientation on each codebase's shape:
- **ARTEX** — Go. The agent *runtime* (the `Skill` meta-tool, tool SDK `actool`, the generic loop) lives in an external dep `Norma` (not vendored); this repo holds the **content** (skills, tool defs, prompts) + registration/gating glue. Prompts are DB-seeded Go `const` templates, editable in a UI.
- **PENSIEVE** — Node. Markdown commands → workflows → spawned subagents, all backed by a **zero-dependency CLI `pensieve-sdk`** (~92 verbs) that owns every deterministic decision. "LLM proposes, CLI adjudicates."
- **DarkMoon** — forked **opencode** TUI driving a **Python FastMCP** toolbox in Docker. Agents are plain Markdown; native opencode tools are disabled so *everything* funnels through 13 MCP tools behind an allowlist + privacy gateway.

---

## 1. Skills / methodology — how knowledge is packaged and injected

### ARTEX
- Layout: `skills/<name>/SKILL.md` (+ optional `scripts/`, `wordlists/`, `reference.md`). Dir **basename is the identity**.
- Manifest: YAML frontmatter `name` + `description` (+ optional `mcps:` to gate an MCP server), then Markdown body. Descriptions are **trigger-oriented** ("Invoke this skill when the task is …") — that text is what the model matches on.
- **Two-part injection** (the key insight): (a) a names-only **index line in the *system prompt* every turn** (`agent/deferred.go SkillIndexBlock`, capped 1200 bytes) — they found that with skills listed only inside a tool description, the model called `Skill` **zero times across 485 traces**; moving a one-line index into the system prompt fixed it. (b) The actual body is loaded **on demand** via a `Skill` meta-tool-call that injects `SKILL.md` as a prompt fragment. Invocations are replayed on resume to re-unlock skill-gated MCPs.
- **Skill-gated MCP**: a heavy/credentialed tool server stays deferred+locked until the matching skill is invoked — keeps the always-on tool schema small.

### PENSIEVE
- Two layers: **methodology packs** (`packs/<area>/<slug>/pack.yaml` + `checklist.md` + optional `learnings.md` + `runbooks/<ITEM>/SKILL.md`) and **per-item runbooks**.
- `pack.yaml` carries `slug` (the path *is* the slug), `tier` (DEFAULT/DEEP), `applies_to`, and `tools:` rows in a `name|lane|kind|spec` grammar (lane A = in-container, B = host-manual).
- **Stable IDs** are the checklist category IDs (`API1…API10`, `V2-AUTH-*`, `PERIM-01…`). A plan's frontmatter must cite these; the `mapped→planned` state gate runs `checklist.gate()` which **refuses to advance if any cited id doesn't resolve** to a real pack item (fail-closed on hallucinated ids).
- Runbook `SKILL.md` has required frontmatter (`name, item, description, agents, pack`) and required body headings verbatim (`## Tools`, `## Steps`, `## Expected Evidence`, `## Pass/Fail`), enforced by a `runbook-lint` verb ("a gate produces an artifact, not an opinion"). Injected on spawn **filtered by the `agents:` list**, with realpath traversal confinement.
- **Learnings loop**: `pack.learn` appends candidates; after 2 independent confirmations (or a human `pack.promote`) the item is spliced into the checklist's "Engagement learnings" section.

### DarkMoon
- Agents *are* the methodology: `conf/agents/*.md`, opencode-native frontmatter (`name` + `description` only). The `description` is load-bearing — it's the **only** thing the orchestrator reads to route.
- Body = prose with `===`-ruled ALL-CAPS banners (`STATUS QUALIFICATION`, `ANTI-BRUTEFORCE`, `TARGETED-VULN-SWEEP`, `EXPLOITATION MODULES`).
- **Overlay system** (`agents-overlay.py`): `runtime = image-default-agents + user-overlay`, rebuilt each start; same-name overlay replaces, new name adds; a sha256 manifest distinguishes shipped-untouched (safe to prune) from customized. Clean "ship prompts you can hot-patch" pattern.

### → What we copy, and where
Our skills (`packages/skills/vapt_skills/`, 57 `library/<phase>/*.md`) are already closest to ARTEX's model but are **only RAG-retrieved into the planner prompt** — we never force the agent to open and follow them. Adopt:
1. **ARTEX's system-prompt index line** — add a names-only "Skills available to you — invoke the matching skill before hunting a class" block to every agent's system prompt, not just RAG snippets. (Our `skills/registry.py` retriever + the prompt assembly in `graph/engagement.py`.)
2. **PENSIEVE's runbook contract + lint** — give our SKILL files required headings (`## Steps`, `## Expected Evidence`, `## Pass/Fail`) and a loader-time lint (we already fail-loud on bad frontmatter in `registry.py` — extend it).
3. **PENSIEVE's learnings loop** — promote repeatedly-confirmed finding patterns into new skills (human-gated). Ties into our `SkillUsage` table.
4. **DarkMoon's `agents:` filter + overlay** — tag each skill with which agent role(s) it applies to; inject only matching ones.

---

## 2. Tools — how a tool is defined, shown to the model, and executed

### ARTEX
- Tool = `actool.Spec{Name, Description, Schema, ReadOnly, Concurrent, Permissions, Run, RawInput}`. Tiny schema combinators `obj()/str()/intp()` build standard JSON-Schema. `RawInput:true` skips the harness schema check so the handler validates itself and returns **soft errors as tool results** (not exceptions).
- Model sees tools via the provider tool list; **rarely-used/MCP tools are deferred** behind a block rendered as the *last* system-prompt segment (cache-boundary trick keeps the fixed prompt cacheable); a `toolrag` layer keeps `Skill` always-visible and RAG-selects the rest.
- **Ingest-by-path tools** (`ingest_scan_output`, `ingest_bbot`, …) read nmap/bbot output from a file path so **raw bytes never enter the context window** — the model gets a structured summary. Big context-hygiene win.
- Graph is manipulated *only* through tools (`graph_overview`, `node_detail`, `add_intent`, `record_fact`, `report_finding`, `record_capability`, …) — the graph is never dumped wholesale; `graph_overview` is pre-injected at the top of each planner turn so no turn is wasted fetching it.

### PENSIEVE
- No in-process tools — the agent shells out to the **CLI bridge**: `pensieve-sdk <domain.verb> [positional] [--flags]`, one JSON envelope `{"ok":true,"data":…}`/`{"ok":false,"error":…}` to stdout + exit code. `refuseUnknownFlags` fail-closes on a typo'd flag **before any state write**; secrets go via stdin, never argv. ~92 verbs grouped `scope.* state.* evidence.* cvss.* findings.* graph.* pack.* clientlist.* report.* sarif …`.

### DarkMoon
- **13 MCP tools total**; the one that matters is `execute_command(command, timeout, workdir, session_id)`. Native opencode tools (bash/edit/webfetch/grep) are **disabled for every agent** so all execution funnels through it. Guard chain in `executor.py`: `blocked_patterns` (`rm -rf`, `dd if=`, fork-bomb, `> /dev/sda`) → an **"can't-finish" classifier** (e.g. `hydra -P rockyou.txt` ≈ 14M candidates → refused with a *remediation* `instead:` field, not just "no") → `shlex.split`, `tool_name = parts[0].basename` must be in `EXECUTOR_ALLOWED_TOOLS` (~130 tools; nmap deliberately removed in favor of naabu). Returns `Verdict(blocked,label,why,instead)`.

### → What we copy, and where
Our `packages/tools/vapt_tools/registry.py` (argv-only `ToolSpec` + `build_argv`) is already close to ARTEX's spec model and stronger than DarkMoon's string-exec. Adopt:
1. **Ingest-by-path** for big outputs — our nmap/nuclei/wapiti wrappers should write raw output to an `Artifact` and hand the model a parsed summary + artifact id, not the raw blob. (Touches `registry.py` builders + the scan nodes in `engagement.py`.)
2. **DarkMoon's "can't-finish" classifier with a `instead:` remediation** — add to our broker so a doomed command (giant wordlist, no rate limit) is refused *with a fix*, reducing wasted budget. Complements our policy engine.
3. **ARTEX's deferred-tool + cache-boundary** prompt layout if our tool list grows — keep the fixed prompt cacheable.
4. **Soft-error-as-result** convention so a tool failure teaches the model instead of crashing the node.

---

## 3. Agent prompts — structure, safety tails, dispatch

### ARTEX (the richest prompt engineering)
- Prompts = **editable body [A]** (DB table `agent_prompts`, has `{{.Goal}}` vars) + **code-owned non-editable tails [B]/[C]** appended at render — UI edits can never drop safety text. Roles: goals-decomposer, planner, worker, retester, orchestrator.
- **Worker = exactly one intent** ("complete this one intent, write findings back, then stop"). Writes into three separate graphs with distinct tools; every fact carries `source` (target_response / tool_output / third_party_intel / operator_input / inference), `confidence` (observed/inferred), and `observation_scope` on negatives. **`target_response` is explicitly non-authoritative** for goal-proving (the target can plant it) — strong anti-injection + anti-FP rule.
- **Adversarial finding gate**: before `report_finding`, the worker must argue the opposite on 5 axes (reachability / preconditions / downstream-controls / scope / simpler-explanation), give measured impact *with a denominator*, and a proof-basis label. Plus falsification-first differential probing and a mutation budget (stop after 3 no-change mutations).

### DarkMoon
- The **STATUS QUALIFICATION rubric** (identical block in all 51 agents) is the single most copyable prompt artifact:
  - `EXPLOITED` = impact executed end-to-end; `CONFIRMED` = impact demonstrated with exact request + raw response + extracted data; `UNCONFIRMED` = real lead, impact not demonstrated → **severity ≤ low, CVSS ≤ 3.9**.
  - "Before writing CONFIRMED/EXPLOITED, **adversarially challenge your own claim — try to break it.**" Keep UNCONFIRMED if the evidence is only: a bare 200 / reachable route (SPA routes 200 on anything); a differential response alone; a payload stored/echoed in JSON (XSS needs execution in a rendered sink); a file served but not executed; the mere presence of a key; a public-by-design secret (Stripe `pk_`, Sentry DSN, `NEXT_PUBLIC_`) → info/low.
  - Governs **status and severity only — never the finding count** ("report every finding").
- **Registry-free dispatch**: the orchestrator is forbidden to hardcode routing; it reads the available agents from the `task` tool's own `- <name>: <description>` list, scores description↔detected-plane relevance, dispatches, then re-runs a signal-detection loop (DETECT→DISPATCH→COLLECT→RE-EVALUATE) after every sub-agent. Sub-agents **must not finalize** the campaign.

### PENSIEVE
- Commands are thin shims ("Follow workflows/<x>.md exactly"); workflows hold the procedure + a `success_criteria:` block and **spawn isolated subagents** (`subagent_type: pensieve-tester`) each briefed via `pensieve-sdk subagent.brief`. Workers return an **H2 completion marker** (`## TEST RUN COMPLETE`); findings stay `draft` until an independent validator (producer ≠ checker).

### → What we copy, and where
This is our **highest-ROI, lowest-effort** change set and directly attacks `memory/run-0a945554-false-positives.md`:
1. **Drop DarkMoon's STATUS QUALIFICATION rubric verbatim** into our `validate@1` and `analysis@1` prompts (`manifests.py` prompt versions / the prompt bodies feeding the `validate` + `deep_analysis` nodes). The UNCONFIRMED→severity-cap rule is a deterministic FP throttle.
2. **ARTEX's `source`/`confidence`/`observation_scope` on every fact** — add those fields to how we persist `ExplorationFact` / observations, and the "target_response is non-authoritative" rule. (Our `ExplorationFact` already has `confidence` + `source` columns — enforce them in the prompts + promotion logic.)
3. **ARTEX's editable-body + code-owned-safety-tail** split — if we ever expose prompt editing, keep guardrails in code. For now, structure prompts that way.
4. **Adversarial 5-axis gate + measured-impact-with-denominator** before any `candidate→confirmed`.

---

## 4. Evidence & findings — provability mechanics

### PENSIEVE (the reference implementation)
- `evidence.store()`: sha256 the file → id `E-<sha[:8]>`, copy to `evidence/raw/`, append a JSONL record. **Hash chain**: `seq = prior+1`, `prev_hash = last.entry_hash`, `entry_hash = sha256("<prev|GENESIS>|<seq>|<id>|<sha256>|<path>|<stored_at>" [+ "|screenshot=…|caption=…"])`. Append runs under an atomic `mkdir`-based index lock (swarm-safe). `verifyChain()` walks records asserting monotonic seq + prev_hash linkage + entry_hash recompute — any edit/reorder breaks every later link.
- **CVSS**: LLM proposes the *vector string only*; `score31()` is a direct 3.1 spec impl with integer `roundup31`; 4.0 via vendored calculator; `severityBand` maps 0/Low/Medium/High/Critical. "Never LLM math."

### ARTEX
- **Recording MITM proxy** (generated CA, SPKI-pinned) traces every Bash/HTTP tool call; findings bind to the exact request/response and are `verified` only when backed by verbatim quotes (gzip/deflate decoded first). Evidence encrypted at rest (AES-256-GCM) + an `evidence-verify` CLI. Retest agent requires a **negative control** and auto-moves to Fixed.

### DarkMoon
- Every finding ships exact command + raw output; `proof_class.qualify_finding()` can **cap status** server-side (artifact-only proof → `unconfirmed`). Only the exec summary is model-written and is labeled "not verified by the server."

### → What we copy, and where
1. **Port PENSIEVE's hash chain verbatim** onto our `Artifact` / `FindingObservation` (`packages/persistence/vapt_persistence/models.py`): add `seq` + `prev_hash` + `entry_hash`, compute on insert under a lock, add `verify_evidence_chain(run_id)` + a `/runs/{id}/evidence/verify` route. We already store `sha256` per blob — this makes the ledger tamper-evident.
2. **Deterministic CVSS module** (new `packages/scoring` or into `domain`): LLM proposes the vector, we compute score + band. Store raw + any business adjustment.
3. **Negative-control requirement** in our `validate` + `retest` nodes (we already have a retest path in `retest.py` / the `remediate` node) — a finding isn't confirmed unless the disproving test was run and failed.

---

## 5. Scope & sandbox — defense-in-depth containment

### PENSIEVE
- Written scope → **squid egress allowlist generated from SCOPE.md** (`egressConf()` emits `dstdomain` lines; `*.foo`→`.foo`; ports = scope asset ports only). The toolbox has **no route out** except through squid (default-deny), so even a mis-fired tool is blocked at the network — independent of the code policy. Second layer = a runtime `scope-guard` hook that tokenizes shell segments and hard-refuses out-of-scope hosts. `check()` is default-deny ordered: exact asset > explicit out-of-scope > in-scope subdomain > deny.

### ARTEX
- Per-task **disposable Docker worker** on an `internal:true` network behind a per-task egress proxy; a single socket-holding `artex-runner` is the only thing touching docker.sock; **Landlock** FS confinement (`artex-exec-wrap`); no-new-privileges, uid-10001. Optional host-firewall egress-guard (dnsmasq + DOCKER-USER chain).

### DarkMoon
- Toolbox has host network (`network_mode: host`) — isolation is explicitly the operator's responsibility; containment is the MCP allowlist, not the network. (This is their *weak* spot — don't copy it.)

### → What we copy, and where
Our scope is enforced in code (strong at the decision layer) but there's **no network-layer line**. Adopt PENSIEVE's model (closest to our architecture):
1. Generate a per-run **egress allowlist from `RunScope`** and front the toolchain with a squid/firewall sidecar — defense-in-depth. (`services/orchestrator` run setup + a compose sidecar; `RunScope` already holds the data.)
2. Run external tools in a **hardened disposable container** (non-root, `cap_drop ALL`, no-new-privileges), à la ARTEX. Our argv-only broker already prevents shell injection; this adds blast-radius control.
3. Keep PENSIEVE's **default-deny ordered `check()`** as the spec for our scope resolution (exact-match wins over a broader out-of-scope rule).

---

## 6. Attack-path / capability reasoning — three approaches

### ARTEX — capability ledger + perceptor (best fit for our `deep_analysis`)
- Fixed capability vocabulary (`read_file`, `know_signing_key`, `act_as_admin`, `execute_command`, …) and a directed **hop graph** (`read_file → know_signing_key` = "read config for the session-signing secret"). Workers *grant* capabilities they proved (`report_finding`/`record_fact` `grants`, with the rule "grant only what you saw work; never put a secret in a grant").
- `chain_perceptor.perceiveUnlockedChains` runs each round (BFS ≤4 hops) over confirmed findings + held capabilities and surfaces `unlocked_chains` **inside `graph_overview` as data (never as goals)**. The planner dispatches **one hop at a time**, ending the intent summary with an opaque `chain_id` so the engine tracks consumption and recomputes the next hop from what actually got granted.

### DarkMoon — zero-model edge promotion (most rigorous verdict)
- Agents declare `enabled_by` on `dashboard_push_finding`. `edge_verifier.qualify_edge` promotes `declared_by_agent < observed_flow < causal_necessity_demonstrated` **with no model call** — purely by matching salted *value fingerprints* across the server's own execution ledger (a value produced by execution `e_a` and consumed by a successful `e_b`, with `e_a.seq < e_b.seq < push`). Rejection classes are explicit (`cross_run`, `no_shared_value`, `value_not_consumed`, `execution_after_push`, `exogenous_value`, …). Causal upgrade needs a recorded **negative control**. Several valid chains → **weakest state wins**. "Never reads a value: fingerprints and ids only." ATT&CK tactic order is a *plausibility warning*, never a block.

### PENSIEVE — objective Dijkstra
- `graph.build()` writes assets → objective node; edges carry `confidence→weight` (confirmed 1.0, missing 2.0); `shortest()` is hand-rolled Dijkstra from each foothold to the objective; `simulate()` finds chokepoints by reachability-with-node-excluded. Every edge cites evidence.

### → What we copy, and where
Our `ExplorationFact` is a flat list (with an `/exploration-graph` route already). This is the **biggest capability leap**, and it lands in our existing `deep_analysis` phase:
1. **Adopt ARTEX's capability ledger + hop graph** as the generative half — derive "next leads" deterministically *outside* the LLM and feed them into `intra_planner.py` / the `deep_analysis` node as data. Dispatch one hop at a time with a tracking id.
2. **Adopt DarkMoon's `qualify_edge` as the verdict half** — promote a chain to "evidence-backed" only by matching producer/consumer records in our `ToolActionRecord`/`FindingObservation` ledger, no LLM in the verdict, weakest-link labeling, explicit rejection reasons. (`edge_verifier.py` is ~portable to Python verbatim.)
3. Optionally **PENSIEVE's Dijkstra** for a "shortest path to crown-jewel + chokepoints" view in the report.

---

## 7. Deterministic scoring & gates — "AI proposes, code decides"

### PENSIEVE — state machine + gates
- Linear `STATUSES` ladder; `setStatus` allows only idempotent / +1-step / a few explicit edges. **Checkpoint gates** hang off specific transitions and return `{ok, errors[]}` that **name the unblocking command**: `scoped→recon` needs approved SCOPE.md + box prerequisites; `mapped→planned` runs the auto-cite gate; `planned→testing` needs every plan approved; `reporting→delivered` needs findings-gate `report_ready` + `report.verify` + approval. Fail-closed: missing status frontmatter = damage, not a fresh start.

### DarkMoon — Cyber Score (explainable, no model call)
- `penalty(unit) = SEVERITY_WEIGHT[sev] × PROOF_FACTOR[proof]`, with `SEVERITY_WEIGHT={critical:30,high:15,medium:5,low:2,info:0}` and `PROOF_FACTOR={exploited:1.0,confirmed:0.8,unconfirmed:0.5}`. Bounded per-unit/per-class increments; `score = max(0, round(100 − Σ penalties))`; **caps by worst evidence** (exploited_critical→39, confirmed_critical→49, exploited_high→59, limited→69). A **coverage-floor status gate** runs *before* any number: `not_rated`/`limited`/`rated` from `MIN_DURATION 1800s, MIN_AGENTS 2, MIN_ASSETS 1, MIN_COMMANDS 10` — you can't get a good score from a shallow run.

### → What we copy, and where
Our `graph/engagement.py` super-step pipeline is our state machine, and our P0–P3 policy engine already proves we can do deterministic decisions. Adopt:
1. **PENSIEVE's gate-on-transition pattern** — make each conditional edge in `engagement.py` (e.g. `→report`) call a fail-closed predicate returning `{ok, errors[]}` that names the fix. The `report` node must refuse while any finding is still `candidate`.
2. **DarkMoon's coverage-floor status gate** — before emitting a score/severity summary, require minimum coverage (duration/tools/assets) or label the run "limited" — honest reporting + anti-shallow-scan. Pairs with the `PROOF_FACTOR` idea (our candidate/confirmed maps straight onto unconfirmed/confirmed/exploited).

---

## 8. Privacy gateway — DarkMoon's algorithm (our clearest single gap)

End-to-end (`mcp/src/privacy/`):
1. **Tokenize before the model sees anything.** Per-session `PrivacyVault`: placeholder scheme `CATEGORY_NNN` (`IP_PRIVATE_001`, `HOST_INTERNAL_001`, `URL_001`, `CRED_NNN`); 9 categories. `register()` keys on `_fingerprint = HMAC(hmac_key, value)` (never plaintext), stores `Fernet.encrypt(value)` with a TTL (6h default) + epoch/lineage so a value can't resolve across MCP restarts. Same value → same placeholder (deterministic). A launch-prompt plugin (`darkmoon-privacy.ts`, zero-dep unix socket to the MCP) tokenizes typed TARGET/CREDS **before the model receives the prompt**, fail-closed.
2. **Rehydrate context-aware at exec, never global replace.** `gateway.process_command` splits the pipeline respecting quotes, judges each segment positionally, and substitutes via `_quote_for_context` (escapes for single/double/bare/`$()` context) so a target containing `;`/`$(…)` can't become injection. Secrets (`CRED`) are never restored into a print/log sink.
3. **Re-tokenize all tool output** before it re-enters a prompt: strip ANSI first (else color codes glue to values and defeat `\b`), decode `/proc/net` hex addresses, detect credentials in output (dozens of patterns + private-key blocks), tokenize, then whole-token replace of known reals.
4. **Degrade, not deny.** If a placeholder would hit an exfil sink (outbound to a foreign host, `/dev/tcp`, nc/telnet off-target), the command **still runs with the token left literal** (the far end receives `IP_PRIVATE_001`) and reports "N value(s) kept tokenized." Born from the blocking version refusing 9/15 ordinary commands. `strict` policy flips to BLOCK.
5. Two FastMCP **middlewares** wrap every call: a privacy sanitizer that scrubs every result + exception fail-closed, and a run-context gate that refuses tools if no prompt reached the socket this run.

### → What we copy, and where
Our `packages/llm_gateway/vapt_llm/gateway.py` only redacts secrets from *stored logs*. Add a `PrivacyVault`:
1. Tokenize `messages` inside `gateway.invoke()` (pre-send), using an HMAC-dedup + Fernet-at-rest map with TTL.
2. Rehydrate in the tool broker (`packages/tools/vapt_tools/broker.py`) right before argv execution, context-quoted — our broker is already argv-structured so quoting is easy and safer than DarkMoon's shell-string case.
3. Re-tokenize tool output (ANSI-strip first) before it re-enters any prompt.
4. **Degrade-not-deny** default + `strict` block, mirroring their policy. This is the feature that unlocks "clients whose data may not touch a hosted model," and our local-model support (Ollama/OpenAI-compatible) already exists to make it meaningful.

---

## 9. One-page "steal list" (ranked by ROI for us)

| # | Pattern | Source | Lands in |
|---|---|---|---|
| 1 | STATUS QUALIFICATION rubric + UNCONFIRMED severity cap | DarkMoon | validate/analysis prompts (`manifests.py`) |
| 2 | Adversarial 5-axis gate + measured-impact-with-denominator | ARTEX | validate/analysis prompts |
| 3 | `source`/`confidence`/`observation_scope` per fact; target_response non-authoritative | ARTEX | `ExplorationFact` + prompts |
| 4 | Hash-chained evidence ledger + `verifyChain` | PENSIEVE | `models.py` Artifact/Observation + route |
| 5 | Deterministic CVSS (LLM→vector, code→score) | PENSIEVE | new `packages/scoring` |
| 6 | Gate-on-transition returning `{ok, errors[]}` naming the fix; report-ready gate | PENSIEVE | `graph/engagement.py` edges |
| 7 | Coverage-floor status gate + severity×proof score | DarkMoon | `report.py` |
| 8 | Capability ledger + hop-graph lead generation | ARTEX | `deep_analysis` + `intra_planner.py` |
| 9 | Zero-model `qualify_edge` promotion (fingerprint/ledger match) | DarkMoon | new attack-path verifier |
| 10 | Privacy vault (tokenize→rehydrate→re-tokenize, degrade-not-deny) | DarkMoon | `llm_gateway` + `broker.py` |
| 11 | Skill index line in system prompt + `agents:` filter + runbook headings/lint | ARTEX+PENSIEVE | `skills/registry.py` + prompts |
| 12 | Ingest-by-path (raw output → artifact, summary → model) | ARTEX | tool builders + scan nodes |
| 13 | "Can't-finish" command classifier with `instead:` remediation | DarkMoon | broker |
| 14 | Per-run egress allowlist from scope + hardened disposable container | PENSIEVE+ARTEX | orchestrator run setup |
| 15 | Learnings loop (confirm×2 → promote into checklist/skill) | PENSIEVE | `SkillUsage` + skills |

Items 1–3 are prompt-only (days, big FP win). 4–7 are deterministic code with tests (our existing strength). 8–10 are the differentiating bets. 11–15 are steady breadth/hygiene gains.
