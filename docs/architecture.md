# repin-agent Architecture (v0.1)

## Scope boundary

v0.1 is `repin-agent`: a local CLI with four subcommands — `scan`, `verify`, `apply`, `rollback` — plus a Docker demo lab. It manages exactly two runtimes: Apache Tomcat and the JDK.

`repin-agent` is invoked one-shot, either by a human or by an external scheduler (cron, systemd timer). There is no daemon or background polling loop inside the binary in v0.1; "pull-based" means the agent pulls a manifest/artifact when *invoked*, not that it runs continuously.

Out of scope for v0.1 (do not add):

- `repin-server` / control plane
- Web UI
- Database
- OS package patching
- Web SSH
- Arbitrary shell execution
- LLM SDKs inside the Go agent

## State machine

Six steps: `scan -> verify -> stage -> snapshot -> swap -> healthcheck/rollback`.

### scan (read-only)

Resolves `CATALINA_HOME`, `CATALINA_BASE`, and `JAVA_HOME`, classifies the instance as MANAGED or UNMANAGED (see below), and reports results with secrets masked (see "Secret masking"). If `state.json` shows an interrupted in-progress task, `scan` reports it as a warning only. `scan` never mutates symlinks and never rolls back.

### verify (read-only)

Reads the manifest file, parses it as strict JSON (`DisallowUnknownFields`), validates the Ed25519 signature over the canonical payload, checks `expires_at`, and validates every path field against the allowlist. `verify` does **not** download or touch any artifact — no network calls happen in this step. Like `scan`, `verify` never mutates state and never rolls back, even if it observes an interrupted in-progress marker; it only reports it.

### stage (apply only)

Reachable only from `apply`, after `verify` succeeds. Streams the artifact — over HTTPS (redirect-limited, see manifest schema) or from a local path if `--allow-local-artifact` was passed — into a scratch directory under `/var/lib/repin/staging/<task-id>/`, computing its SHA-256 on the fly during staging, before promotion/swap. On a hash mismatch the partial download is deleted immediately and the task aborts. Before downloading, `stage` checks free disk space against roughly twice the expected artifact size.

Extraction applies tar-slip protections: entries containing `..`, absolute paths, symlinks/hardlinks that resolve outside the extraction root, and device/FIFO/socket entries are all rejected; a maximum file count and maximum total extracted byte size are enforced.

On success, the validated extraction is promoted into an **immutable version directory** under the target's allowlisted root — e.g. `/opt/tomcat/versions/<version>/` or `/opt/java/versions/<version>/` — never left under `/var/lib/repin/`. Live symlinks are only ever pointed at these version directories, never at `staging/`.

Because `/var/lib/repin/staging/` and `/opt/{tomcat,java}/versions/` may be different filesystems, a plain `os.Rename` of the staged extraction into the version directory can fail with `EXDEV`. To avoid this, `stage` extracts the artifact directly into a temporary directory already under the target allowlisted root — `/opt/tomcat/versions/.tmp-<task-id>/` or `/opt/java/versions/.tmp-<task-id>/` — rather than under `/var/lib/repin/staging/`; only the downloaded, hash-verified archive itself (not yet extracted) is briefly held under `/var/lib/repin/staging/<task-id>/`. Promotion is then a same-filesystem `os.Rename` of `.tmp-<task-id>/` to `<version>/`, which is atomic and cannot `EXDEV`. If a target allowlisted root and `/var/lib/repin` are ever configured on genuinely different filesystems such that even the archive-to-extraction-root copy would cross devices, the documented fallback is: copy the archive into a temp file on the target filesystem, `fsync` it, extract from there, then `fsync` the containing directory before the rename.

### snapshot (apply only)

Before swapping, records the current symlink target, a copy of the applied manifest, and `metadata.json` (task id, timestamp, previous target) into `/var/lib/repin/snapshots/<timestamp>-<task-id>/`. This is a path *reference* to the previous immutable version directory, not a copy of its contents — the old version directory stays on disk, untouched, as the rollback target.

### swap (apply only)

1. Acquire `flock(LOCK_EX | LOCK_NB)` on `/var/lib/repin/lock`. Non-blocking: if already held, fail fast (exit code 1), no waiting/retrying.
2. Write `state.json` atomically (temp file -> `fsync` -> `rename` -> `fsync` containing directory) marking the task in-progress, before touching any symlink.
3. If `runner_mode == "catalina"`, stop the service now, against the old (still-current) `CATALINA_HOME`/`JAVA_HOME` — the old JVM must be fully stopped before the symlink underneath it moves. (`runner_mode == "systemd"` has no separate stop step; `systemctl restart` after swap handles both.)
4. Strip any trailing slash from both the current and new target paths.
5. Create the new symlink at a temporary path in the *same directory* as the real symlink (i.e. inside `/opt/tomcat` or `/opt/java`, never crossing into `/var/lib/repin`, which avoids cross-device `EXDEV` rename failures), then `os.Rename` it over `CATALINA_HOME` or `JAVA_HOME`.
6. Immediately before restarting the service (`catalina.sh start` against the newly-swapped target, or `systemctl restart` for `systemd` mode), record the current byte offset (end of file) of `catalina.out`. Healthcheck log scanning below only examines bytes written after this offset. If the file is later found to have been truncated or rotated, the offset resets to 0.

### healthcheck / rollback (apply only)

After swap and service restart, poll the configured HTTP healthcheck (loopback-only URL) and/or tail `catalina.out` from the recorded offset for `fatal_log_patterns`, until either the check passes or the configured timeout elapses.

On timeout, on an unreachable/non-matching-status HTTP result past the timeout, or on any fatal log pattern match, the agent automatically rolls back to the snapshot's previous symlink target (same atomic rename mechanism as swap, reversed), updates `state.json`, and exits with code `2`. No external confirmation is required or waited for.

The `state.json` in-progress marker is cleared only once swap (success path) or rollback (failure path) has fully completed — never left dangling mid-transition.

## `/var/lib/repin/` directory layout

Configurable via `--state-dir` (prod default `/var/lib/repin/`; demo/tests must pass this flag explicitly, never rely on an environment variable alone).

```
/var/lib/repin/
  lock                                  # flock(2) target only; holds no meaningful content
  state.json                            # current pointer + in-progress marker
  snapshots/
    <timestamp>-<task-id>/
      metadata.json                     # previous target path, task id, timestamp
      manifest.json                     # copy of the applied manifest
  staging/
    <task-id>/                          # scratch download/extract area, transient
```

- `lock` — target of the non-blocking exclusive `flock` held during `apply`/`rollback`.
- `snapshots/<timestamp>-<task-id>/` — one directory per applied task; never duplicates a version directory's contents, only references its path.
- `staging/<task-id>/` — deleted after successful promotion to an immutable version directory, or on failure. Never a live symlink target.
- `state.json` — current active snapshot id, last successful task id, and an in-progress marker (task id + phase) used for crash recovery. Always written atomically: tmp file -> `fsync` -> `rename` -> `fsync` on the containing directory.

## Crash-recovery behavior

If the process is killed mid-swap, or a service restart hangs:

- The OS releases the `flock` automatically when the process dies. A later invocation's non-blocking lock attempt succeeds regardless of any stale PID recorded in the lock file — the PID is informational only and is never trusted over the lock itself.
- On startup, every subcommand reads `state.json`.
  - `scan` and `verify` only **report** an interrupted/in-progress marker as a warning. They never touch symlinks and never roll back.
  - `apply` refuses to start a new task while an in-progress marker exists, and tells the operator to run `rollback` explicitly.
  - `rollback` is the only command that acts on an interrupted marker: it re-resolves the current symlink target, compares it against the snapshot's recorded previous target, restores it atomically if they differ, and then clears the marker.
- A restart that hangs post-swap (the service never becomes healthy) is handled by the ordinary healthcheck-timeout path described above — there is no separate "hung restart" code path; rollback logic is single-sourced.

## Allowed path rules & MANAGED vs UNMANAGED classification

- Explicit allowlist, prod default: `/opt/tomcat`, `/opt/java`, `/var/lib/tomcat`. Demo/tests may add paths only via an explicit `--allow-path` flag — never via an environment variable alone.
- Every path is resolved with `filepath.EvalSymlinks` before being checked for containment in the allowlist. Paths that resolve outside the allowlist, that contain `..` traversal, or whose resolution reveals a symlink escape are rejected.

**MANAGED**: the runtime path that repin owns and swaps (`CATALINA_HOME` for Tomcat, `JAVA_HOME` for JDK) is itself a symlink, and it resolves inside the allowlist; **and**, for Tomcat, `CATALINA_BASE` is a distinct, ordinary (non-symlink) directory, also inside the allowlist, containing the expected `conf/`, `webapps/`, `logs/`, `bin/setenv.sh` layout.

**UNMANAGED**: `CATALINA_HOME` is not a symlink, or `CATALINA_HOME == CATALINA_BASE`, or either path resolves outside the allowlist, or `CATALINA_BASE` is itself a symlink (ownership is ambiguous). `scan` reports UNMANAGED instances for visibility; `apply` and `rollback` refuse immediately on an UNMANAGED instance, with no partial action taken.

For `target == "jdk"`, there is no `CATALINA_BASE` concept at all: `catalina_base` is omitted from the manifest, and MANAGED/UNMANAGED classification for a JDK task depends only on `JAVA_HOME` being a symlink that resolves inside the allowlist. A JDK task's healthcheck log path (`healthcheck.log_pattern.path`), when present, is resolved and allowlist-checked independently of any `CATALINA_BASE` layout — it is simply a fixed file path that must itself pass `filepath.EvalSymlinks` plus allowlist containment, exactly as for a Tomcat task's `catalina.out` path.

## Secret masking

A dedicated `internal/masker` package is applied to any locally-read `server.xml`, `context.xml`, `setenv.sh`, or `*.properties` content before it can appear in `scan` output, diffs, error messages, or healthcheck log tails. Credential-shaped values (passwords, connection-string secrets, tokens) are replaced with `[REDACTED]`.

`.key`, `.pem`, `.jks`, `.p12`, and `.pfx` files are never read at all — their contents are skipped entirely, not masked.

## Edge cases

### Symlink swap

- Target already points at the correct version: detected and skipped before snapshot/swap (no-op).
- Target exists but is not a symlink: rejected as UNMANAGED; `apply` refuses.
- Cross-device rename (`EXDEV`): avoided by construction — the temporary symlink is always created in the same directory/filesystem as the real target, never under `/var/lib/repin`.
- Trailing slashes: stripped from both the old and new target paths before `os.Rename`, since a trailing slash on a symlink path can cause `os.Rename` to fail or behave unexpectedly.
- Concurrent `apply`/`rollback` attempts: the second invocation fails fast on `flock` contention (exit code 1); there is no retry or wait loop.

### Healthcheck

- Endpoint unreachable, reachable-but-unhealthy, or simple timeout: all three trigger rollback.
- Log file does not exist yet at the first check: treated as not-yet-healthy and polling continues until the overall timeout, not treated as an immediate fatal condition.
- Log rotated or truncated during the healthcheck window: the recorded offset resets to 0 and scanning continues from the start of the new file.
- A fatal pattern match racing with a healthy HTTP response: the fatal pattern always wins; rollback proceeds regardless of a concurrent healthy signal.
- Pre-existing fatal log lines from before the restart: guaranteed not to trigger a false rollback, because log scanning only examines bytes written after the pre-restart offset recorded during swap.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success — `scan`/`verify`/`apply`/`rollback` completed with no issue. |
| `1` | Validation failure or refused action (e.g. UNMANAGED instance, expired manifest, blocked by an in-progress marker) or lock contention. |
| `2` | `apply` swapped and restarted, the healthcheck failed, and auto-rollback completed successfully. |
| `3` | Critical failure — rollback itself failed; manual intervention required. State is left as-is in `state.json` for operator diagnosis. |

## TOCTOU note

`apply` reads the manifest file into memory exactly once, at the start of the run. Those same in-memory bytes are used for Ed25519 signature verification and for every subsequent field read during `stage`/`snapshot`/`swap` — the file on disk cannot be swapped out between verification and use.

## Demo lab

Two Docker containers:

- `tomcat-managed` — clean `CATALINA_HOME`/`CATALINA_BASE` separation, classified MANAGED.
- `tomcat-unmanaged` — `CATALINA_HOME` and `CATALINA_BASE` conflated, classified UNMANAGED, used to exercise the apply-refusal path.

Two upgrade manifest fixtures:

- A healthy upgrade: the new version boots cleanly, the healthcheck passes, `apply` exits `0`.
- A deterministic failing upgrade: the new version logs `UnsupportedClassVersionError` and/or fails its `/health` endpoint, triggering automatic rollback, `apply` exits `2`.
