# repin

A zero-SSH, pull-based runtime upgrader for Apache Tomcat, the JDK, Nginx, and
Apache HTTP Server (`httpd`): a single static Go binary (`CGO_ENABLED=0`,
stdlib-only) that runs pre-stop preflight checks, performs atomic symlink
upgrades, and automatically rolls back on healthcheck failure.

## Status & Known Limitations (v0.2.1)

`repin` v0.2.1 is **experimental**. Validate it in staging before using it
against production hosts.

- `repin-agent` is a one-shot CLI (`scan`, `verify`, `apply`, `rollback`),
  invoked by a human or an external scheduler (cron, systemd timer). There is
  no daemon or background polling loop.
- Out of scope / not in v0.2.x: `repin-server` / fleet control plane,
  read-only fleet dashboard, database, OS package patching (`apt`/`dnf`),
  `reload`/`graceful` binary upgrades, web SSH, arbitrary shell execution,
  and LLM SDKs inside the Go agent.
- Deferred from earlier v0.2 plans: `in_progress` marker auto-recovery,
  `--json` CLI output, and `mTLS` client certificate configuration.
- `repin` is not a standalone CVE/backport detector or full semantic
  config-compatibility analyzer (it runs syntax/config preflight checks via
  `nginx -t` and `httpd -t`, not semantic application checks).
- The manifest JSON duplicate-key pre-pass is omitted (unknown fields are
  rejected via `DisallowUnknownFields()`).
- `--allow-local-artifact` defaults to `false`.
- **Pre-built tarball layouts only:** `nginx` and `apache` require
  self-contained `.tar.gz` artifacts with versioned symlink directories and
  external config/log paths (see [Supported Targets & Layouts](#supported-targets--layouts)).
- **`direct` mode `pidfile` requirement:** for `nginx` and `apache` in
  `direct` mode, the pidfile path configured in `conf` must match the path
  written by the master process.
- If `stop` fails before a swap, or `swap` fails after `in_progress` is
  recorded, `repin` leaves `in_progress` set (`stop_failed` / `swap_failed`)
  and exits `3` for operator inspection — it does **not** auto-rollback in
  that case. An explicit `rollback` is required.
- **Allowlist behavior (fail-closed):** `apply` and `rollback` require an
  explicit, repeatable `--allow-path` flag — omitting it keeps the allowlist
  empty and fails closed (it does **not** silently fall back to default paths).
  Target-scoped defaults in [`internal/adapter`](internal/adapter) are used
  only for classification (`classifyManaged` / `resolveAllowRoots`). Every
  path is resolved with `filepath.EvalSymlinks` before allowlist containment
  is checked. Never relax allowlists via an environment variable alone.
- **Fixed in v0.2.1:** explicit `rollback` right after an auto-rollback used
  to intermittently exit `3` (`Address already in use`) in the Tomcat demo
  lab, because `internal/swapper.runRollback`'s idempotent path (symlink
  already at the snapshot's previous target) called `Start` without a
  preceding `Stop`. `runRollback` now always calls `Stop` before deciding
  whether the symlink swap itself is a no-op, for every target; verified
  against the Docker demo lab (`deploy/demo/walkthrough.sh`) across multiple
  consecutive runs.

## Supported Targets & Layouts

| Target                        | Runner modes                        | Required / key fields                                        | Classification default paths (`internal/adapter`)   |
| ----------------------------- | ----------------------------------- | ------------------------------------------------------------ | --------------------------------------------------- |
| `tomcat` (Tomcat/JDK layouts) | `catalina` (`--java-home` required) | `symlink_path`, `catalina_base` (distinct)                   | `/opt/tomcat`, `/opt/java`, `/var/lib/tomcat`       |
| `nginx`                       | `direct`, `systemd`                 | `nginx_prefix`, `nginx_conf`, optional `systemd_unit`        | `/opt/nginx`, `/var/lib/nginx`, `/var/log/nginx`    |
| `apache` (`httpd`)            | `direct`, `systemd`                 | `apache_server_root`, `apache_conf`, optional `systemd_unit` | `/opt/apache`, `/var/lib/apache`, `/var/log/apache` |

Cross-target/runner-mode mismatches (such as `apache` with `catalina` or
`tomcat` with `direct`) are rejected during manifest validation. All targets
use the same `stop -> swap -> start` contract rather than in-place `reload`
or `graceful` restarts, so the running master binary is replaced cleanly.

## Safety Model

- **Zero shell**: no `sh -c`, `bash -c`, dynamic shell strings, or
  `apachectl` wrapper calls anywhere. Subprocesses run via
  `exec.CommandContext` with fixed argv slices against typed manifests only.
  Apache invokes the real `httpd` binary directly.
- **Signed, bounded artifacts**: every manifest is verified for Ed25519
  signature, `expires_at`, and artifact SHA-256 before staging or switching
  symlinks.
- **TOCTOU-safe manifest read**: the manifest is read once into memory and all
  subsequent decisions operate on that single in-memory copy.
- **Fail-closed preflight before side effects**: after acquiring `flock` and
  passing the no-op/same-target check — and strictly before snapshot creation,
  `in_progress` recording, `stop`, or `swap` — `repin` runs `nginx -t -p
<prefix> -c <conf>` or `httpd -d <server_root> -f <conf> -t` (15-second
  timeout cap). Config-dump flags (`-T`, `-S`, `-DDUMP_*`) are prohibited.
  Preflight failure exits `1` without touching the running process.
- **Hardened, same-filesystem tar extraction**: artifacts are extracted with
  path-traversal and symlink-escape checks, staged on the same filesystem as
  the target (`EXDEV`-safe) so the final swap is a same-FS rename.
- **Atomic swap & unified PID handling**: a temp symlink plus `os.Rename`
  swaps the runtime pointer; a non-blocking `flock` is held for the duration
  of `apply` / `rollback` and is never explicitly unlinked. For `nginx` and
  `apache` `direct` mode, `pidAlive` treats `EPERM` as still alive (only
  `ESRCH` as exited) and `waitForPIDExit` polls up to 10s (100ms interval)
  before proceeding.
- **Automatic rollback**: on healthcheck timeout or a fatal log pattern
  (`UnsupportedClassVersionError`, `NoSuchMethodError`,
  `ClassNotFoundException`, `Address already in use`), `repin` rolls back to
  the previous symlink target without waiting for external control. On
  `nginx` and `apache`, the newly started master is stopped before reverting
  the symlink, and a missing pidfile or already-exited PID is treated as
  already stopped so rollback finishes with exit `2` rather than escalating
  to exit `3`.
- **Secret masking**: secrets in `server.xml`, `context.xml`, `setenv.sh`,
  `*.properties`, `.htpasswd`, and `.htdigest` — plus sensitive Nginx/Apache
  directives (`ssl_certificate_key`, `ssl_password_file`,
  `SSLCertificateKeyFile`, `AuthUserFile`, `AuthDigestFile`, and
  `proxy_set_header` / `RequestHeader` `Authorization`) — are masked
  (`[REDACTED]`) before being logged or printed. Public certificate directives
  (`ssl_certificate`, `SSLCertificateFile`) are left unredacted. Multi-line
  preflight `stderr` is redacted line-by-line via `masker.MaskText`.
- **UNMANAGED is report-only**: layouts that fail managed separation checks
  (for example, `CATALINA_HOME == CATALINA_BASE` on Tomcat) are classified
  `UNMANAGED`; `apply` and `rollback` refuse immediately with no partial
  action taken.

## Build from Source

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/repin-agent
```

Prebuilt static `linux/amd64` and `linux/arm64` binaries with `SHA256SUMS` are
attached to each GitHub Release.

## CLI Reference

| Command    | Key flags                                                                                                                            |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `scan`     | `--proc-root`, `--state-dir`, `--allow-path` (repeatable)                                                                            |
| `verify`   | `--manifest`, `--pubkey` (required), `--allow-local-artifact`, `--allow-path`                                                        |
| `apply`    | `--manifest`, `--pubkey` (required), `--allow-local-artifact`, `--state-dir`, `--allow-path` (required), `--java-home` (Tomcat only) |
| `rollback` | `--snapshot-id`, `--state-dir`, `--allow-path` (required), `--java-home` (Tomcat only)                                               |

`--pubkey` points to a file containing the standard base64 (`encoding/base64`,
`StdEncoding`) encoding of a raw 32-byte Ed25519 public key. A signed
manifest's `signature` field uses the same encoding of the raw 64-byte
Ed25519 signature.

### Exit Codes

| Code | Meaning                                                                                                                                                                                                                                                                |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | Success — `scan`/`verify`/`apply`/`rollback` completed with no issue.                                                                                                                                                                                                  |
| `1`  | Validation failure, refused action (`UNMANAGED` instance, expired manifest, blocked by an `in_progress` marker), preflight failure (`nginx -t` / `httpd -t`), or lock contention — always before `in_progress` is written or `stop` is attempted; nothing was mutated. |
| `2`  | `apply` swapped and restarted, the healthcheck (or restart itself) failed, and auto-rollback — including its own healthcheck — completed successfully.                                                                                                                 |
| `3`  | Critical failure: a `stop`/`swap` failure after `in_progress` was written (`stop_failed`/`swap_failed`), or a failed auto-rollback/explicit `rollback` (`rollback_failed`). Manual intervention required; state is left as-is for operator diagnosis.                  |

## Quick Start: Docker Demo

```sh
make demo-up
```

The demo compose stack includes managed/unmanaged container pairs for Tomcat,
Nginx, and Apache (`httpd`) — for example:

- `tomcat-managed` (port `127.0.0.1:8081`) — `CATALINA_HOME` is a symlink
  distinct from `CATALINA_BASE`, both inside the allowlist (`MANAGED`).
- `tomcat-unmanaged` (port `127.0.0.1:8082`) — `CATALINA_HOME ==
CATALINA_BASE` (`UNMANAGED`, report-only).
- Nginx and Apache managed/unmanaged containers — see
  [`deploy/demo/README.md`](deploy/demo/README.md) and
  [`deploy/demo/docker-compose.yml`](deploy/demo/docker-compose.yml) for port
  mappings and layouts.

Generate a demo signing key and sign a manifest with the standalone helper
(`//go:build ignore`, never compiled into `repin-agent`):

```sh
go run deploy/demo/sign.go keygen demo.key demo.pub
go run deploy/demo/sign.go sign demo.key payload.json manifest.json
```

**Never copy the private key (`demo.key`) onto a target host.** Only the
public key (`demo.pub`) and the signed manifest should reach a target.

End-to-end walkthrough scripts (also run in GitHub Actions via
`.github/workflows/e2e-docker.yml`):

```sh
bash deploy/demo/walkthrough.sh          # Tomcat (--through-auto-rollback for CI step isolation)
make demo-walkthrough-nginx              # Nginx (6 scenarios: exit 0, 1, 1, 0, 2, 0)
make demo-walkthrough-apache             # Apache (6 scenarios: exit 0, 1, 1, 0, 2, 0)
```

Tear down the lab when finished:

```sh
make demo-down
```

## Architecture and E2E Flow

### Docker E2E Topology

```mermaid
flowchart LR
    subgraph workstation["Operator Workstation"]
        signer["deploy/demo/sign.go"]
        key[("demo.key (private)")]
        pub[("demo.pub (public)")]
        manifest["manifest.json"]
    end

    subgraph host["Target Host"]
        agent["repin-agent CLI"]
        state[("/var/lib/repin state dir")]
        subgraph managed["Managed Targets"]
            mt["tomcat-managed : 8081"]
            mn["nginx-managed"]
            ma["apache-managed"]
        end
        subgraph unmanaged["Unmanaged Targets"]
            ut["tomcat-unmanaged : 8082"]
            un["nginx-unmanaged"]
            ua["apache-unmanaged"]
        end
    end

    key --> signer
    signer --> manifest
    pub -.->|"ships to"| agent
    manifest -.->|"ships to"| agent
    agent -->|"scan / verify / apply / rollback"| managed
    agent -->|"scan only, report UNMANAGED"| unmanaged
    agent --> state
```

### Preflight, Patch Swap, and Rollback Flow

```mermaid
flowchart TD
    scan["scan: classify MANAGED vs UNMANAGED"] --> verify["verify: Ed25519 signature, expires_at, SHA-256"]
    verify -->|"invalid"| fail1["exit 1: nothing mutated"]
    verify -->|"valid"| lock["flock state dir + no-op check"]
    lock --> preflight["preflight: nginx -t / httpd -t, 15s cap"]
    preflight -->|"failed"| fail1
    preflight -->|"ok"| snap["record snapshot + in_progress"]
    snap --> stop["stop runtime + PID-exit poll"]
    stop -->|"stop_failed"| critical["exit 3: manual intervention"]
    stop -->|"ok"| swap["temp symlink + os.Rename atomic swap"]
    swap -->|"swap_failed"| critical
    swap -->|"ok"| start["start runtime on new target"]
    start --> health["healthcheck: loopback probe + log scan"]
    health -->|"healthy"| ok_exit["exit 0: success"]
    health -->|"timeout or fatal pattern"| rollback["stop new master if web + revert symlink"]
    rollback -->|"healthy"| degraded["exit 2: rolled back successfully"]
    rollback -->|"rollback_failed"| critical
```

## Further Reading

- [Architecture](docs/architecture.md)
- [Manifest Schema](docs/manifest-schema.md)
- [Docker E2E Guide](docs/e2e-docker.md)
- [Demo Lab](deploy/demo/README.md)
- [LICENSE](LICENSE) (Apache-2.0)
