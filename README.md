# repin

A zero-SSH, pull-based runtime upgrader for Apache Tomcat, the JDK, nginx,
and the Apache HTTP Server (httpd): a single static Go binary
(`CGO_ENABLED=0`, stdlib-only) that performs atomic symlink upgrades and
automatic rollback of Tomcat/JDK/nginx/apache layouts.

## Status & Known v0.1 Limitations

repin v0.1 is **experimental**. Validate it in staging before using it against
production hosts.

- `repin-agent` is a one-shot CLI (`scan`, `verify`, `apply`, `rollback`),
  invoked by a human or an external scheduler (cron, systemd timer). There is
  no daemon or background polling loop in v0.1.
- Out of scope for v0.1: `repin-server` / control plane, web UI, database, OS
  package patching, web SSH, arbitrary shell execution, LLM SDKs inside the Go
  agent.
- repin is not a standalone CVE/backport detector or config-compatibility
  validator, and it does not include a fleet rollout orchestrator or control
  plane.
- The manifest JSON duplicate-key pre-pass is omitted in v0.1.
- `--allow-local-artifact` defaults to `false`; there is no mTLS client
  certificate configuration yet.
- If `stop` fails before a swap, or `swap` fails after `in_progress` is
  recorded, repin leaves `in_progress` set (`stop_failed` / `swap_failed`) and
  exits `3` for operator inspection — it does **not** auto-rollback in that
  case. An explicit `rollback` is required.
- `scan` and `verify` fall back to a per-target prod default allowlist when
  `--allow-path` is omitted — `/opt/tomcat`, `/opt/java`, `/var/lib/tomcat`
  for `target: "tomcat"`/`"jdk"`, `/opt/nginx`, `/var/lib/nginx`,
  `/var/log/nginx` for `target: "nginx"`, or `/opt/apache`,
  `/var/lib/apache`, `/var/log/apache` for `target: "apache"` (see
  [`internal/adapter`](internal/adapter) and
  [`internal/manifest`](internal/manifest)). **`-allow-path` is required on
  every `apply` and `rollback` invocation** (repeated, once per allowed
  root): `internal/artifact` and `internal/swapper` have no default and
  fail closed on an empty allowlist when it is omitted. `apply`'s own
  pre-stage `classifyManaged` check is the one exception — when
  `--allow-path` is omitted there, it still falls back to the target's
  default allowlist above (the same one `scan`/`verify` use), purely to
  decide MANAGED/UNMANAGED; it never widens what `internal/artifact` or
  `internal/swapper` will accept. Every path is resolved with
  `filepath.EvalSymlinks` before allowlist containment is checked.
- nginx's standard layout keeps the immutable, repin-owned
  `symlink_path` under `/opt/nginx/versions/<version>/` (holding
  `sbin/nginx` and a version-scoped webroot) separate from the external,
  unversioned `nginx_prefix`/`nginx_conf` (e.g. under `/var/lib/nginx/`) —
  repin only ever swaps the version directory, never the prefix/conf
  themselves.
- Non-goals for the nginx adapter, same as tomcat/jdk: no OS package
  (`apt`/`dnf`) upgrade path, and no `nginx -s reload`-based binary
  upgrade — `reload` keeps the old master binary running, so repin always
  does `stop` -> swap -> `start`.
- apache's adapter mirrors nginx's exactly: the immutable `symlink_path`
  under `/opt/apache/versions/<version>/` (holding `bin/httpd` and a
  version-scoped webroot) stays separate from the external, unversioned
  `apache_server_root`/`apache_conf` (e.g. under `/var/lib/apache/`), and
  `apply` never calls `apachectl` (a shell wrapper on many distros) — only
  the real `httpd` binary directly, via `-t`/`-k stop`/`-k start`, never
  `-S`/`-D DUMP_*` or `-k graceful`/`-k restart`. Same non-goals: no OS
  package upgrade path, no graceful/restart-based binary upgrade.

## Safety Model

- **Zero shell**: no `sh -c` / `bash -c` / dynamic shell strings anywhere.
  Subprocesses run via `exec.CommandContext` with fixed argv slices against
  typed manifests only.
- **Signed, bounded artifacts**: every manifest is verified for Ed25519
  signature, `expires_at`, and artifact SHA-256 before staging or switching
  symlinks.
- **TOCTOU-safe manifest read**: the manifest is read once into memory and
  all subsequent decisions operate on that single in-memory copy.
- **Hardened, same-filesystem tar extraction**: artifacts are extracted
  with path-traversal and symlink-escape checks, staged on the same
  filesystem as the target (`EXDEV`-safe) so the final swap is a same-FS
  rename.
- **Atomic swap**: a temp symlink plus `os.Rename` swaps the runtime
  pointer; a non-blocking `flock` is held for the duration of `apply` /
  `rollback` and is never explicitly unlinked.
- **Automatic rollback**: on healthcheck timeout, or a fatal log pattern
  (`UnsupportedClassVersionError`, `NoSuchMethodError`,
  `ClassNotFoundException`, `Address already in use`), repin rolls back to
  the previous symlink target without waiting for external control.
- **Secret masking**: secrets in `server.xml`, `context.xml`, `setenv.sh`,
  and `*.properties` are masked (`[REDACTED]`) before being logged or
  printed. repin never reads private keys or certificate contents.
- **UNMANAGED is report-only**: if `CATALINA_HOME`/`CATALINA_BASE` are not
  cleanly separated, the instance is classified `UNMANAGED`; `apply` and
  `rollback` refuse immediately, with no partial action taken.

## Build from Source

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/repin-agent
```

## CLI Reference

| Command | Key flags |
|---|---|
| `scan` | `--proc-root`, `--state-dir`, `--allow-path` (repeatable, demo/tests only) |
| `verify` | `--manifest`, `--pubkey` (required), `--allow-local-artifact`, `--allow-path` |
| `apply` | `--manifest`, `--pubkey` (required), `--allow-local-artifact`, `--state-dir`, `--allow-path` |
| `rollback` | `--state-dir`, `--allow-path` |

`--pubkey` points to a file containing the standard base64 (`encoding/base64`,
`StdEncoding`) encoding of a raw 32-byte Ed25519 public key. A signed
manifest's `signature` field uses the same encoding of the raw 64-byte
Ed25519 signature.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success — `scan`/`verify`/`apply`/`rollback` completed with no issue. |
| `1` | Validation failure or refused action (UNMANAGED instance, expired manifest, blocked by an in-progress marker) or lock contention — always before `stop` is attempted; nothing was mutated. |
| `2` | `apply` swapped and restarted, the healthcheck (or restart itself) failed, and auto-rollback — including its own healthcheck — completed successfully. |
| `3` | Critical failure: a `stop`/`swap` failure after `in_progress` was written (`stop_failed`/`swap_failed`), or a failed auto-rollback/explicit `rollback` (`rollback_failed`). Manual intervention required; state is left as-is for operator diagnosis. |

## Quick Start: Docker Demo

```sh
make demo-up
```

This builds and starts two Tomcat containers:

- `tomcat-managed` (port `127.0.0.1:8081`) — `CATALINA_HOME` is a symlink
  distinct from `CATALINA_BASE`, both inside the allowlist: a MANAGED
  layout that `apply`/`rollback` will act on.
- `tomcat-unmanaged` (port `127.0.0.1:8082`) — `CATALINA_HOME ==
  CATALINA_BASE`: an UNMANAGED layout that `scan` reports but `apply`/
  `rollback` refuse to touch.

Generate a demo signing key and sign a manifest with the standalone helper
(`//go:build ignore`, never compiled into `repin-agent`):

```sh
go run deploy/demo/sign.go keygen demo.key demo.pub
go run deploy/demo/sign.go sign demo.key payload.json manifest.json
```

**Never copy the private key (`demo.key`) onto a target host.** It exists
only to sign manifests from your workstation/CI; only the public key
(`demo.pub`) and the signed manifest should reach a target.

Then run `scan` / `verify` / `apply` / `rollback` against the demo containers
with `--allow-path` pointed at the demo layout, and tear the lab down when
finished:

```sh
make demo-down
```

## Architecture and E2E Flow

### Docker E2E Topology

```mermaid
flowchart LR
    subgraph workstation[Operator Workstation]
        signer[deploy/demo/sign.go]
        key[(demo.key private)]
        pub[(demo.pub public)]
        manifest[manifest.json]
    end

    subgraph host[Target Host]
        agent[repin-agent CLI]
        state[(/var/lib/repin state dir)]
        subgraph managed[tomcat-managed : 8081]
            mhome[CATALINA_HOME symlink]
            mbase[CATALINA_BASE]
        end
        subgraph unmanaged[tomcat-unmanaged : 8082]
            uhome[CATALINA_HOME == CATALINA_BASE]
        end
    end

    key --> signer
    signer --> manifest
    pub -.ships to.-> agent
    manifest -.ships to.-> agent
    agent -- scan/verify/apply/rollback --> managed
    agent -- scan only, report UNMANAGED --> unmanaged
    agent --> state
```

### Tomcat Patch Swap and Rollback Flow

```mermaid
flowchart TD
    scan[scan: classify MANAGED vs UNMANAGED] --> verify[verify: Ed25519 signature, expires_at, SHA-256]
    verify -- invalid --> fail1[exit 1: nothing mutated]
    verify -- valid --> lock[flock state dir]
    lock --> stop[stop Tomcat]
    stop -- stop_failed --> critical[exit 3: manual intervention]
    stop -- ok --> swap[temp symlink + os.Rename atomic swap]
    swap -- swap_failed --> critical
    swap -- ok --> start[start Tomcat on new target]
    start --> health[healthcheck: loopback probe + log scan]
    health -- healthy --> done[exit 0: success]
    health -- timeout or fatal pattern --> rollback[auto-rollback to previous symlink]
    rollback -- healthy --> degraded[exit 2: rolled back successfully]
    rollback -- rollback_failed --> critical
```

## Further Reading

- [Architecture](docs/architecture.md)
- [Manifest Schema](docs/manifest-schema.md)
- [LICENSE](LICENSE) (Apache-2.0)
