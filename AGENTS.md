# Project Rules: repin (v0.1)

## Goal & Scope

- Zero-SSH, pull-based runtime upgrader focused ONLY on Apache Tomcat & JDK.
- Binary name: `repin-agent` (local CLI subcommands: `scan`, `verify`, `apply`, `rollback`).
- v0.1 scope: `repin-agent` CLI + Docker demo lab.
- OUT OF SCOPE for v0.1 (DO NOT add): `repin-server` (Control Plane), Web UI, DB, OS package patching, Web SSH, arbitrary shell execution, LLM SDKs inside the Go agent.

## Non-Negotiable Architecture & Security Rules

- Build target: Go static binary (`CGO_ENABLED=0`), minimal external dependencies (prefer stdlib).
- NO `sh -c`, NO `bash -c`, NO dynamic shell command strings from manifests. Use `exec.Command` with fixed arg slices and typed manifests only.
- Enforce explicit allowed base paths (`/opt/tomcat`, `/opt/java`, `/var/lib/tomcat` in prod; configurable strictly via explicit allowlist flag for demo/tests). Reject path traversal and symlink escapes.
- Store agent runtime lock and rollback snapshots under `/var/lib/repin/` (configurable strictly via explicit state-dir flag for demo/tests).
- Treat instances where `CATALINA_HOME` and `CATALINA_BASE` are not cleanly separated as `UNMANAGED` (report only, refuse `apply`).
- Always verify Ed25519 signature, `expires_at`, and artifact SHA-256 before staging or switching symlinks.
- Use temp symlink + `os.Rename` for atomic swaps; hold a local file lock (`flock`) during `apply`/`rollback`.
- Mask secrets locally in `server.xml`, `context.xml`, `setenv.sh`, and `*.properties` before outputting or logging. Never read private keys or certificate contents.
- On healthcheck timeout or fatal log pattern (`UnsupportedClassVersionError`, `NoSuchMethodError`, `ClassNotFoundException`, `Address already in use`), automatically roll back to the previous symlink target without waiting for external control.

## Repo Hygiene & Verification

- Apache-2.0 clean-room code: use synthetic hostnames, sample configs, and generated test keys only.
- Every behavior change must include Go table-driven unit tests (`go test -race ./...`).
- Before finishing any task, run `go vet ./...`, `go test ./...`, and report exact results (or note what could not be run).
- Keep diffs small: implement only the requested package/task.
