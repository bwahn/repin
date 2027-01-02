# repin telemetry & backoff schema (v0.3.0 PR2)

This document covers three things added in v0.3.0 PR2, all built strictly on top of PR1's `--json` CLI contract (`docs/manifest-schema.md` and `pkg/spec/cli_output.go`):

- The `cli_result` envelope (PR1, unchanged here — included for reference).
- Two new fleet-telemetry document shapes (`pkg/telemetry`): `heartbeat` and `snapshot`.
- The jitter/backoff/HTTP-retry library (`internal/backoff`) a future telemetry sender will use.
- The optional `platform`/`artifact_origin` manifest fields and their fail-closed compatibility check (`internal/platform`).

`repin-agent` itself remains strictly one-shot in this PR: none of the above sends anything over the network, runs a daemon, or polls. `pkg/telemetry` only defines types, strict decoders, masking, and a canonical digest.

## `cli_result` (PR1, unchanged)

One JSON document on stdout per `scan`/`verify`/`apply`/`rollback` invocation when `--json` is passed: `schema_version`, `kind: "cli_result"`, `command`, `agent_version`, `started_at`/`finished_at` (RFC 3339 UTC), `duration_ms`, `exit_code` (`0`/`1`/`2`/`3`), `status` (`ok`/`refused`/`error`/`rolled_back`/`critical`), an optional `error` (`code`/`stage`/`message`, message always masked+bounded), and a command-specific `result`. See `pkg/spec/cli_output.go` for the exact shapes.

## Fleet telemetry documents (`pkg/telemetry`)

These are documents a future control-plane sender would emit; this PR only defines and validates their shape. Both carry `schema_version: 1` and a `kind` discriminator.

**`snapshot` here is fleet telemetry** (`pkg/telemetry.FleetSnapshot`, `kind: "snapshot"`) — a point-in-time description of a host's repin-managed instances, destined for a dashboard. It is **strictly distinct** from the on-disk rollback snapshot addressed by `rollback --snapshot-id` (`spec.SnapshotMetadata`, under `<state-dir>/snapshots/<id>/`): the two share a name by coincidence of English, not by schema or storage.

### `heartbeat`

A small, frequent liveness/status document. `schema_version`, `kind: "heartbeat"`, `emitted_at` (RFC 3339 UTC), optional `seq` (`uint64`), `host` (`HostInfo`), `summary` (instance/managed/unmanaged/in-progress counts plus the last command run, its exit code, and when), `targets[]` (one entry per discovered instance: id, target, runner_mode, management_state, active_version, in-progress state, optional manifest expiry), and `jitter_meta` (the backoff/jitter parameters used to schedule this heartbeat's emission — see below). `targets` always encodes as `[]`, never `null`, when empty.

- Byte cap: `16 KiB`, enforced **before** any JSON parsing.
- `targets`/`instances` cap: 64 entries.

### `snapshot`

A fuller, less frequent document. `schema_version`, `kind: "snapshot"`, `snapshot_id`, `emitted_at` (RFC 3339 UTC), `host`, `allow_path_count`, `instances[]` (per-instance: id, target, runner_mode, management_state, masked `unmanaged_reason`, symlink/active target/version, pid_alive, in-progress state, last local (on-disk) rollback snapshot id, last preflight outcome, last apply outcome), and `digest_sha256`.

- Byte cap: `128 KiB`, enforced before parsing.
- `instances` cap: 64 entries.
- `digest_sha256` is computed by `ComputeDigestSHA256`: clear the field, marshal the struct via stdlib `encoding/json.Marshal` (field order fixed by struct declaration, exactly as the manifest canonicalization rule does), SHA-256 the bytes, lowercase hex. Deterministic for identical content.

### `HostInfo` (shared by both)

`host_id` (`^[a-zA-Z0-9._:-]{1,64}$`), `arch`, optional `os`, `agent_version`, `env`, `region`, and optional `distro`/`distro_major`/`libc`/`libc_version` sourced from `internal/platform.Detect` (for future OS/libc distribution dashboard views). `distro` matches `^[a-z0-9._-]{1,32}$`; `libc` is `glibc` or `musl`.

### Validation (both `DecodeHeartbeat` and `DecodeFleetSnapshot`)

1. Byte cap enforced first, before any parsing.
2. The same duplicate-key / excess-nesting (max depth 64) / trailing-token checks `internal/manifest` uses, via the shared `internal/strictjson` walker, plus `DisallowUnknownFields()`.
3. Typed field checks: `schema_version == 1`, exact `kind`, `host_id` regex, target/instance count `<= 64`, `target`/`runner_mode` pairing matching the manifest schema's own rule (tomcat/jdk: systemd|catalina; nginx/apache: systemd|direct), `management_state` in `MANAGED`/`UNMANAGED`, `exit_code` in `0..3`, every timestamp RFC 3339 UTC, optional `distro`/`libc` format.

### Masking

Every free-text field is passed through `internal/masker.MaskAndTruncate` — the exact same masking regexes PR1 uses, never duplicated: `stderr_redacted` bounded to 4096 bytes, `unmanaged_reason` to 512 bytes. `Sanitize()` on both types applies this and normalizes `nil` slices to `[]` before marshaling.

## Backoff & jitter (`internal/backoff`)

Pure stdlib; no network calls, no goroutines, no daemon.

- `HostPhaseOffset(hostID, baseInterval)`: SHA-256(hostID)'s first 8 bytes, big-endian `uint64 % baseInterval`. Spreads a fleet sharing one `baseInterval` across the full period instead of waking in lockstep. `0` if `baseInterval <= 0`.
- `ApplyScheduleJitter(d, ratio, rngFloat)`: `d * (1 + ratio*(2u-1))`, `u` clamped to `[0,1)`. `ratio <= 0` disables jitter. Result floors at `1s`, except `d <= 0` which always yields `0`.
- `NextDelay(base, cap, attempt, rngFloat)`: overflow-safe doubling (`if cur > cap/2 { cur = cap }`) capped at `cap`, then Full Jitter (`Uniform[0, cur)`). Degenerates to `cap` (or `0` if `cap <= 0`) when `base <= 0`, `cap <= 0`, or `base >= cap`. `attempt < 0` is treated as `0`; arbitrarily large `attempt` (e.g. 1000) never exceeds `cap`.
- `ParseRetryAfter(headerValue, now, maxCap)`: delta-seconds (rejects negative/overflow) or HTTP-date (`net/http.ParseTime`), result clamped to `[0, maxCap]`.
- `IsRetryableHTTPStatus(code)`: true only for `429`, `502`, `503`, `504`.
- `DefaultCryptoRandFloat()`: 8 bytes from `crypto/rand`, top 53 bits, `/2^53` — uniform `[0,1)`.
- `SleepWithContext(ctx, d)`: checks `ctx.Err()` first; `d <= 0` returns immediately; otherwise a `time.NewTimer` raced against `ctx.Done()`, timer always stopped.

### HTTP retry matrix

| Status | Retryable |
|---|---|
| `429` | yes |
| `502` | yes |
| `503` | yes |
| `504` | yes |
| everything else (`2xx`/`3xx`/other `4xx`/`5xx`) | no |

## Optional `platform` / `artifact_origin` manifest fields

See `docs/manifest-schema.md` for the field table. Both are optional and backwards-compatible: every manifest that omits them (all pre-v0.3.0 manifests, and every existing Docker E2E fixture) continues to validate and apply unchanged.

- `artifact_origin`: `"binary"` or `"source_build"` when present; any other value is rejected at `verify` time.
- `platform`: `os`/`arch`/`distro`/`distro_major`/`libc`/`libc_min`, each optional. `internal/manifest` validates format (`^[a-z0-9._-]{1,32}$` for `os`/`arch`/`distro`, `^\d+$` for `distro_major`, `glibc`|`musl` for `libc`, `^\d+(\.\d+){1,2}$` for `libc_min`); `libc_min` set without `libc` is rejected (fail-closed).

### Host detection (`internal/platform`)

`Detect()` reads `/etc/os-release` (bounded to 64 KiB, quoted/unquoted values, lowercased `ID`, major segment of `VERSION_ID`) and identifies `libc` without a shell: a `musl` dynamic linker at `/lib/ld-musl-*.so.1` is checked first; otherwise a known `glibc` linker path is checked. When `glibc` is identified, its exact version comes from running the fixed `/usr/bin/getconf GNU_LIBC_VERSION` binary directly (2s timeout, bounded stdout) — never `ldd`, which is a shell script on many distros. `repin-agent` itself stays statically linked (`CGO_ENABLED=0`) regardless of what it detects on the host.

### Compatibility check and fail-closed rules

`CheckCompatibility(req, host)`: a `nil` `req` always passes. Every non-empty field of `req` is compared against `host`; any mismatch (or a host field `req` needs but cannot be determined) produces a descriptive error and the task is refused. `libc_min` is compared by dot-separated integer segments (`2.9 < 2.34`, `2.34 == 2.34`, `2.34.1 > 2.34`). If `libc_min` is required but the host's glibc version cannot be determined safely — a minimal/container image without `/usr/bin/getconf`, or a musl host — the check **fails closed** rather than guessing.

`cmd/repin-agent` runs this check in both `verify` and `apply`, immediately after manifest signature/schema validation (and, for `apply`, after `MANAGED`/`UNMANAGED` classification) and strictly before staging, preflight, stop, or swap. On mismatch: exit `1`, `status: "refused"`, `error.stage: "verify"`, message masked and bounded exactly like every other CLI error.

This intentionally supports a future world where OS-specific source builds (e.g. Nginx/Apache on Rocky/Ubuntu) and prebuilt binaries (Tomcat/JDK/Docker images) share one manifest contract — `platform`/`artifact_origin` only *describe* that provenance and requirement; building the actual VM/PM source-build artifacts stays out of `repin-agent`'s scope (a future `repin-builder`, out of scope for this PR).
