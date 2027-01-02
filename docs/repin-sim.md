# repin-sim

`cmd/repin-sim` is a stdlib-only virtual fleet load and scenario simulator
for `repin-platform`'s ingest endpoints
(`POST /api/v1/ingest/heartbeat`, `POST /api/v1/ingest/snapshot`). It
simulates 1 to 10,000+ synthetic hosts sending telemetry over HTTP, reusing
`internal/reporter` as its transport and `pkg/telemetry` for payload
shapes and digesting.

It performs **outbound telemetry simulation only**: no inbound listener, no
polling for remote commands, no SSH, no shell execution.

## Flags

Connection & auth:

- `--base-url` (required) — repin-platform ingest base URL.
- `--auth-mode` — `token` (default) or `mtls`.
- `--token-env` (default `REPIN_SIM_TOKEN`) / `--token-file` — bearer token
  source (mutually exclusive). There is no raw `--token` flag.
- `--cert` / `--key` / `--ca` — client certificate material for `mtls`.
- `--timeout`, `--max-retries` — per-request timeout and retry budget
  (retries/backoff are handled by `internal/reporter`).

Fleet & load shaping:

- `--hosts` (default `50`) — number of simulated hosts.
- `--host-profile` — `vm` (default), `k8s-pod`, or `mixed`.
- `--host-prefix` (default `sim`) — synthetic `host_id` prefix.
- `--interval` (default `30s`) — heartbeat tick interval. Note:
  `internal/backoff.ApplyScheduleJitter` clamps every tick to at least 1
  second, so `--interval 1ms` behaves like `--interval 1s`.
- `--snapshot-every` (default `3`) — send a snapshot every N ticks.
- `--duration` / `--ticks` (default `2`) — run length; `--duration=0` (the
  default) runs `--ticks` rounds then exits.
- `--jitter` (default `0.1`) — schedule jitter ratio.
- `--workers` (default `min(hosts, 64)`) — bounded sender goroutines. Also
  sets the shared `*reporter.Client`'s `MaxIdleConnsPerHost`, so raising
  `--workers` at scale keeps the HTTP connection pool sized to match.
- `--rps` (default `0` = unlimited within `--workers`) — optional global
  requests/sec cap.
- `--seed` (default `1`) — deterministic run seed; every generated payload
  is a pure function of `(seed, host index, tick)`.

Output & scenarios:

- `--scenario` — `steady` (default), `drift`, `failures`, `stale`,
  `spoof-tenant`, or `churn`.
- `--stale-ratio` (default `0.2`), `--stale-after-tick` (default `1`) —
  `stale` scenario tuning.
- `--spoof-tenant` (default `spoofed-tenant`) — used only with
  `--scenario spoof-tenant`.
- `--json` — emit the final run report as JSON to stdout (progress/errors
  always go to stderr).
- `--dry-run` — validate config and generate/validate payloads and digests
  without any network traffic.
- `--fail-on-error-rate` — exit `1` if the observed error rate exceeds this
  threshold.

Exit codes: `0` clean run, `1` unexpected auth/config error at runtime or a
breached `--fail-on-error-rate` threshold (or any `401`/`403`), `2` invalid
CLI arguments.

## Scenarios

- **`steady`**: healthy heartbeats, identical snapshot content every
  tick — exercises `/fleet`/`/hosts` dedup-by-`digest_sha256` (first send
  `deduplicated: false`, every repeat `true`).
- **`drift`**: realistic per-host `os`/`arch`/`distro`/`libc`/`env`/`region`
  mix and a managed/unmanaged split — exercises `/fleet` charts and
  `/hosts` filter/sort/pagination.
- **`failures`**: `last_exit_code` cycles `0`/`1`/`2`/`3` and includes a
  harmless `<script>alert(1)</script>` literal in `stderr_redacted` on
  failing ticks — use to verify plain-text XSS escaping on `/hosts/[id]`.
- **`stale`**: a deterministic `--stale-ratio` fraction of hosts stop
  emitting after `--stale-after-tick` — use to verify the `STALE`
  count/badge.
- **`spoof-tenant`**: sends real, authenticated requests with an
  additional spoofed `X-Tenant-ID` header and an injected `tenant_id` body
  field (via an isolated sender, never `internal/reporter`). A correctly
  behaving platform ignores both and attributes the event to the real,
  authenticated tenant (or rejects the request) — it must never route
  data under `--spoof-tenant`'s value.
- **`churn`**: rotates `k8s-pod`-style `host_id`s every 2 ticks to simulate
  autoscaling/pod restarts, with no unbounded state growth.

## Examples

Small smoke test (20 hosts, a couple of ticks, fast interval):

```sh
export REPIN_SIM_TOKEN=... # bearer token for a repin-platform tenant
repin-sim --base-url https://platform.example.com \
  --scenario steady --hosts 20 --ticks 3 --interval 2s --json
```

Validate payloads without any network traffic:

```sh
repin-sim --base-url https://platform.example.com \
  --dry-run --scenario drift --hosts 50 --ticks 2
```

Load test at scale (1,000–10,000 hosts): raise `--workers` to keep the
shared HTTP connection pool (`MaxIdleConnsPerHost`) sized with your
concurrency, and set `--rps` if you need to protect a local dev database
from being flooded:

```sh
export REPIN_SIM_TOKEN=...
repin-sim --base-url https://platform.example.com \
  --scenario drift --hosts 5000 --workers 256 --rps 500 \
  --interval 30s --ticks 5 --json
```

## Verification points

- `/fleet`: host/instance counts, managed/unmanaged split, and per-distro
  charts should reflect `drift`'s generated diversity.
- `/hosts`: filter/sort/pagination across the generated fleet; `STALE`
  badge/count should match `stale`'s `--stale-ratio`.
- `/hosts/[id]`: `stderr_redacted` should render the `failures` scenario's
  `<script>alert(1)</script>` probe as plain text, never executed markup.
- Snapshot ingest responses for `steady` should show `deduplicated: false`
  on the first send per host and `true` on every repeat.
- `spoof-tenant` sends must never appear attributed to `--spoof-tenant`'s
  tenant in any view.
