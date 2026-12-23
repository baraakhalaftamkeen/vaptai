# Per-run egress sandbox (defense-in-depth)

Scope is enforced in application code (the deterministic policy engine in
`packages/policy` + the argv-only broker in `packages/tools`). That is one layer. This adds
a **second, network layer**: the tool toolbox runs on an isolated Docker network whose only
route out is a squid proxy, and the proxy's allowlist is **generated from the same
`RunScope`**. A bug, a misbuilt argv, or a prompt-injected tool argument therefore still
cannot reach a host the engagement did not authorize — the network denies it by default.

## How it works

1. `vapt_agents.egress.build_allowlist(scope)` turns a `RunScope` into
   `{domains, cidrs, ports}` (bare/`*.`-wildcard domains → squid `.domain`; IPs → `/32`;
   ports from `allowed_ports`, defaulting to 80/443 only — no fabricated wide ranges).
2. `render_squid_conf(scope)` / `write_run_egress_conf(scope, path)` emit a **default-deny**
   `squid.conf` that allows egress only to that scope. No in-scope hosts ⇒ deny everything
   (fail-closed).
3. `docker-compose.egress.yml` runs:
   - **egress-proxy** (squid) on an internal + external network, mounting the generated conf;
   - **toolbox** (the scanner image) on the **internal network only**, with all HTTP(S)
     egress forced through the proxy, run non-root, `cap_drop: ALL`, `no-new-privileges`,
     read-only root fs. `NET_RAW` is intentionally withheld, so raw-socket scans fail closed.

## Enabling it (opt-in)

The default run path is unchanged. To enable, the orchestrator writes the per-run conf
before starting the toolbox:

```python
from vapt_agents.egress import write_run_egress_conf
write_run_egress_conf(scope, "infra/egress/run-egress/squid.conf")
```

then brings up the overlay (`docker compose -f infra/egress/docker-compose.egress.yml up`).

## Not covered here

Full lifecycle wiring (per-run compose up/down keyed to the run id, image build for
`vapt-toolbox:local`) is an operational step left to the deployment that adopts this — the
generator and the hardened compose definition are the reusable core, and the allowlist
derivation is unit-tested in `tests/test_egress.py`.
