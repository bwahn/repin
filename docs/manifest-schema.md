# repin manifest schema (v0.1)

A manifest is a single typed JSON document describing one upgrade task for one runtime (Tomcat, JDK, nginx, *or* apache — never more than one in one manifest). It contains no shell strings anywhere; every field is a typed value consumed through fixed `exec.Command` argv slices.

## Fields

| Field | Type | Notes |
|---|---|---|
| `task_id` | string | Opaque identifier for this task. |
| `target` | enum: `"tomcat"` \| `"jdk"` \| `"nginx"` \| `"apache"` | One runtime per manifest (v0.1). A combined upgrade (e.g. Tomcat+JDK) is multiple manifests applied in a documented sequence, per operator intent — never a joint schema. |
| `symlink_path` | string (path) | The repin-owned symlink that gets swapped: `CATALINA_HOME` for `tomcat`, `JAVA_HOME` for `jdk`, the nginx install root (standard layout `/opt/nginx/versions/<version>/`, holding `sbin/nginx`) for `nginx`, the apache install root (standard layout `/opt/apache/versions/<version>/`, holding `bin/httpd`) for `apache`. Must resolve inside the allowlist. |
| `catalina_base` | string (path) | Tomcat only; omitted/ignored for `target: "jdk"`, `"nginx"`, and `"apache"`. The static instance directory. Must be distinct from `symlink_path`, inside the allowlist, and must not itself be a symlink. |
| `nginx_prefix` | string (path) | nginx only; omitted/ignored otherwise. The external, unversioned `-p` prefix directory (e.g. under `/var/lib/nginx/`) — never inside `symlink_path`'s version directory. Required for both `runner_mode` values. Must not start with `-`, must be inside the allowlist. |
| `nginx_conf` | string (path) | nginx only; omitted/ignored otherwise. The external, unversioned `-c` config file. Required for both `runner_mode` values (`direct`'s stop/start and `systemd`'s preflight both need it). Must not start with `-`, must be inside the allowlist. |
| `apache_server_root` | string (path) | apache only; omitted/ignored otherwise. The external, unversioned `-d` server-root directory (e.g. under `/var/lib/apache/`) — never inside `symlink_path`'s version directory. Required for both `runner_mode` values. Must not start with `-`, must be inside the allowlist. |
| `apache_conf` | string (path) | apache only; omitted/ignored otherwise. The external, unversioned `-f` config file. Required for both `runner_mode` values (`direct`'s stop/start and `systemd`'s preflight both need it). Must not start with `-`, must be inside the allowlist. |
| `systemd_unit` | string | nginx/apache only, and only for `runner_mode: "systemd"`; omitted/ignored otherwise (must be omitted for `runner_mode: "direct"`). Validated against `^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$`, must not start with `-`. |
| `service_name` | string | Validated against `^[a-zA-Z0-9@_.-]+$`, must not start with `-`. |
| `runner_mode` | enum: `"systemd"` \| `"catalina"` \| `"direct"` | Fixed enum, restricted per target: `tomcat`/`jdk` allow `"systemd"` or `"catalina"`; `nginx`/`apache` allow `"systemd"` or `"direct"` (never `"catalina"`, never `tomcat`/`jdk` + `"direct"`). `systemd` for `tomcat`/`jdk` maps to the hardcoded argv `["systemctl", "restart", service_name]`, run once, after swap. `catalina` maps to two hardcoded argv invocations run on either side of the symlink swap: `["catalina.sh", "stop"]` is run *before* swap, against the old (still-current) `CATALINA_HOME`, to stop the old JVM cleanly; `["catalina.sh", "start"]` is run *after* swap, against the newly-swapped `CATALINA_HOME`, to start the new JVM. For `nginx`, `direct` maps to two hardcoded `nginx` binary invocations run on either side of the symlink swap — `["-p", nginx_prefix, "-c", nginx_conf, "-s", "stop"]` before, `["-p", nginx_prefix, "-c", nginx_conf]` after (never `-s reload`, which would keep the old master binary running). For `apache`, `direct` maps to two hardcoded `httpd` binary invocations run on either side of the symlink swap — `["-d", apache_server_root, "-f", apache_conf, "-k", "stop"]` before, `["-d", apache_server_root, "-f", apache_conf, "-k", "start"]` after (never `apachectl`, a shell wrapper on many distros, and never `-k graceful`/`-k restart`, which would keep the old master binary running). `systemd` for `nginx`/`apache` maps to two separate `["systemctl", "stop"/"start", systemd_unit]` invocations (never a single `restart`, since the binary must change between them). The new version's binary is never used to stop the old instance. No free-form command field exists anywhere in this schema. |
| `artifact` | object | Exactly one of `url` or `local_path` must be set (XOR), plus `version` and `sha256`. See "Artifact rules" below. |
| `healthcheck` | object | At least one of `http` or `log_pattern`. See "Healthcheck rules" below. |
| `fatal_log_patterns` | array of string | Bounded literal substrings (not regexes). Max count and max length per pattern are enforced at verify time. Default set (always active): `UnsupportedClassVersionError`, `NoSuchMethodError`, `ClassNotFoundException`, `Address already in use`. A manifest may add more within the bound. |
| `expires_at` | string (RFC3339, UTC) | Manifest is rejected if the current time is at or past this timestamp. |
| `artifact_origin` | optional enum: `"binary"` \| `"source_build"` | Declares the artifact's build provenance. Omitted/absent on every v0.1–v0.2.x manifest; existing manifests keep validating unchanged. Any other non-empty value is rejected at `verify` time. |
| `platform` | optional object | Declares the host platform this manifest's artifact requires. See "Platform compatibility" below. Omitted entirely on every existing manifest (including the Docker E2E fixtures), which keep passing unchanged. |
| `signature` | string (base64) | Ed25519 signature over the canonical payload. Excluded from the payload it signs. |

### nginx preflight

Before `apply` ever calls `stop`/swap, the newly-staged version's `nginx -t -p <nginx_prefix> -c <nginx_conf>` (never `-T`, which dumps full config contents/paths) is run against the new binary, bounded to a short timeout; any non-zero exit refuses the task (exit `1`) with the running instance left untouched, and stderr is masked line-by-line before being surfaced.

### Non-goals (nginx, same as tomcat/jdk)

No OS package (`apt`/`dnf`) upgrade path, and no `nginx -s reload`-based binary upgrade — `reload` keeps the old master process running on the old binary, so repin always does `stop` -> swap -> `start` instead.

### apache preflight

Before `apply` ever calls `stop`/swap, the newly-staged version's `httpd -d <apache_server_root> -f <apache_conf> -t` (never `-S` or `-D DUMP_*`, which dump vhost/module/define details) is run against the new binary, bounded to a short timeout (15s, capped by any tighter parent deadline); any non-zero exit refuses the task (exit `1`) with the running instance left untouched, and stderr is masked line-by-line before being surfaced. `apachectl` — a shell wrapper on many distros — is never invoked; only the real `httpd` binary, directly.

### Non-goals (apache, same as tomcat/jdk/nginx)

No OS package (`apt`/`dnf`) upgrade path, and no `httpd -k graceful`/`-k restart`-based binary upgrade — both keep the old master process running on the old binary, so repin always does `stop` -> swap -> `start` instead.

### Artifact rules

```json
"artifact": {
  "url": "https://example.test/artifacts/tomcat-10.1.30.tar.gz",
  "version": "10.1.30",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

or, only when the CLI is invoked with `--allow-local-artifact`:

```json
"artifact": {
  "local_path": "/var/lib/repin/incoming/tomcat-10.1.30.tar.gz",
  "version": "10.1.30",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

- `version` is required, validated against `^[a-zA-Z0-9._-]+$`, and must not contain `..`. It is used verbatim as the name of the immutable version directory (e.g. `/opt/tomcat/versions/<version>/`), so it must be a safe, single path segment.
- `url` must be `https://`; `http://` is rejected outright at verify time, before any network call.
- Up to 5 redirects are followed; every hop must stay `https://` (an HTTPS -> HTTP downgrade on any hop aborts the task). Sensitive request headers (e.g. `Authorization`) are not forwarded across a cross-origin redirect.
- `local_path` is honored only when `--allow-local-artifact` was passed on the command line; otherwise a manifest containing `local_path` is rejected at `verify` time.
- `sha256` is checked during staging, before promotion/swap — computed incrementally as the artifact is streamed; on mismatch the partial file is deleted immediately and the task aborts.

### Healthcheck rules

```json
"healthcheck": {
  "http": {
    "url": "http://127.0.0.1:8080/health",
    "expected_status": 200,
    "timeout_seconds": 60
  },
  "log_pattern": {
    "path": "/opt/tomcat/versions/10.1.30/logs/catalina.out"
  }
}
```

- `http.url` host must be a loopback address (`127.0.0.1`, `::1`, or `localhost`) — this is enforced to prevent SSRF. Scheme may be `http` or `https` since it targets the local instance.
- `log_pattern.path` is a fixed, literal file path (no globbing, no shell expansion). At verify time it is resolved with `filepath.EvalSymlinks` and checked for containment in the allowlist, exactly like `symlink_path` and `catalina_base` — a path that resolves outside the allowlist, or escapes it via a symlink, is rejected. For `target == "jdk"`, where no `catalina_base` exists, `log_pattern.path` is still just an ordinary fixed path subject to this same check — it is not derived from or constrained by any Tomcat instance layout.

### Platform compatibility

```json
"platform": {
  "os": "linux",
  "arch": "amd64",
  "distro": "rocky",
  "distro_major": "9",
  "libc": "glibc",
  "libc_min": "2.34"
}
```

Every field is optional; an omitted field is never checked. `os`/`arch`/`distro` match `^[a-z0-9._-]{1,32}$`; `distro_major` matches `^\d+$`; `libc` is `"glibc"` or `"musl"`; `libc_min` is a numeric dot version `^\d+(\.\d+){1,2}$`, comparable by dot-separated integer segments (`2.9 < 2.34`, `2.34 == 2.34`, `2.34.1 > 2.34`). `libc_min` without `libc` is rejected at `verify` time.

At `apply`/`verify` time, `internal/platform.CheckCompatibility` checks every set field against the detected host profile (`internal/platform.Detect`, which reads `/etc/os-release` and identifies glibc/musl without a shell). Any mismatch — or a host field the manifest needs that cannot be determined (e.g. `libc_min` on a minimal image without `/usr/bin/getconf`) — refuses the task (exit `1`, `status: "refused"`, `error.stage: "verify"`) strictly before staging, preflight, stop, or swap. See `docs/telemetry-schema.md` for the full fail-closed rules and rationale (this lets a future OS-specific source build and a prebuilt binary artifact share one manifest contract).

## Canonicalization rule

The signed payload is produced by marshaling a single fixed Go struct — the manifest's fields in their declared struct order — to compact UTF-8 JSON, with the `signature` field entirely omitted from that struct. This is **the only** canonicalization rule; there is no alternative or fallback form.

Rules that make this deterministic:

- No `map[string]interface{}` (or any map type) appears anywhere in the signed payload path — field order is fixed by the struct definition, not sorted at runtime.
- No floating-point fields; numeric values that must be exact use integers or strings.
- All timestamps are UTC RFC3339.
- The marshaled JSON contains no insignificant whitespace (Go's `json.Marshal` on a struct already produces this compactly).
- Marshaling uses `json.NewEncoder` with `SetEscapeHTML(false)` explicitly set, so characters like `&`, `<`, `>` inside string fields (e.g. a query parameter in `artifact.url`) are emitted literally rather than escaped to `\u0026` etc. `json.Encoder.Encode` appends a single trailing newline (`\n`); that trailing newline is trimmed before the bytes are fed to the Ed25519 sign/verify functions, so the exact byte sequence signed is the compact JSON object with no trailing newline.

Both the signer and the verifier marshal through the same struct type with the same `SetEscapeHTML(false)` encoder settings and the same newline trimming, so canonicalization is structural and bit-identical for any external signer that follows this document — not a separately implemented key-sorting or whitespace-normalization algorithm that signer and verifier could implement inconsistently.

## Explicit ban on shell strings

No field in this schema is, or is ever converted into, a shell string. `repin-agent` contains no `sh -c` or `bash -c` invocation anywhere. All process execution uses `exec.Command` with a fixed argv slice built from the `runner_mode` enum and the validated `service_name` (tomcat/jdk), `nginx_prefix`/`nginx_conf`/`systemd_unit` (nginx), or `apache_server_root`/`apache_conf`/`systemd_unit` (apache) — never through string concatenation or interpolation of manifest-controlled values into a command line.
