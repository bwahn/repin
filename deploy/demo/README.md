# repin demo lab

A local, two-container Docker Compose lab for exercising `repin-agent` against
a MANAGED and an UNMANAGED Tomcat instance, per [docs/architecture.md](../../docs/architecture.md).

All ports bind to `127.0.0.1` only — nothing here is reachable from outside
the host.

| Container | Host port | `CATALINA_HOME` | `CATALINA_BASE` | Classification |
|---|---|---|---|---|
| `tomcat-managed` | `127.0.0.1:8081` | `/opt/tomcat/current` (symlink) | `/var/lib/tomcat/app-a` (static dir) | MANAGED |
| `tomcat-unmanaged` | `127.0.0.1:8082` | `/opt/tomcat/current` (static dir) | `/opt/tomcat/current` (same dir) | UNMANAGED |

Both containers also expose `JAVA_HOME=/opt/java/current` as a symlink, and
pre-create an empty `/var/lib/repin` for use with `repin-agent --state-dir`.

## Prerequisites

- Docker with Compose v2 (`docker compose`, not the standalone `docker-compose`).
- For `prepare-fixtures.sh`: `curl`, `tar`, `zip`, `unzip`, `dd`, and either
  `sha256sum`/`sha512sum` (Linux) or `shasum` (macOS).

## Start / check / stop

```sh
make demo-up        # equivalent to: docker compose -f deploy/demo/docker-compose.yml up -d --build
docker compose -f deploy/demo/docker-compose.yml ps
make demo-down       # equivalent to: docker compose -f deploy/demo/docker-compose.yml down
```

First build downloads and checksum-verifies Tomcat 10.1.62 from
`archive.apache.org` — subsequent builds reuse Docker's layer cache.

## Inspect the symlink layout

```sh
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  sh -c 'readlink -f /opt/tomcat/current; readlink -f /opt/java/current; readlink -f /var/lib/tomcat/app-a || true'

docker compose -f deploy/demo/docker-compose.yml exec tomcat-unmanaged \
  sh -c 'readlink -f /opt/tomcat/current; readlink -f /opt/java/current'
```

On `tomcat-unmanaged`, `readlink -f /opt/tomcat/current` resolves to itself
(it is a plain directory, not a symlink) — this is what `repin-agent scan`
should classify as `UNMANAGED`.

## Check health

```sh
curl -fsS http://127.0.0.1:8081/health   # tomcat-managed
curl -fsS http://127.0.0.1:8082/health   # tomcat-unmanaged
```

Both return `200 OK` with the running Java version and the container's
`CATALINA_HOME`/`CATALINA_BASE` values.

## View logs

```sh
docker compose -f deploy/demo/docker-compose.yml logs -f tomcat-managed
# or, from inside the container:
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  tail -f /var/lib/tomcat/app-a/logs/catalina.out
```

## Secret-masker fixtures

Each container ships synthetic, placeholder-only credentials for exercising
`internal/masker` and inventory scanning — never real secrets:

- `conf/server.xml` — a fake JDBC `Resource` password, inside an XML comment.
- `conf/context.xml` — a fake API token as a `<Parameter>`, plus a harmless
  lookalike key (`demo.password.expiry.days`) that masking must not
  false-positive on.
- `conf/setenv.sh` — fake `DEMO_DB_PASSWORD` / `DEMO_API_TOKEN` exports.
- `conf/app.properties` — fake `db.password` / `api.token`, plus harmless
  lookalike keys (`passwordExpiryDays`, `maxThreads`, `tokenTimeoutSec`).
- `conf/demo-dummy.key` / `conf/demo-dummy.pem` — a self-signed test
  certificate generated with `openssl` during `docker build`. These never
  touch the host filesystem and are never committed; `repin-agent` must skip
  their contents entirely rather than mask them.

Inspect them with:

```sh
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  cat /var/lib/tomcat/app-a/conf/app.properties
```

## Local upgrade fixtures

```sh
./deploy/demo/prepare-fixtures.sh
```

Downloads and checksum-verifies Apache Tomcat 10.1.63, then builds two
fixtures into the gitignored `deploy/demo/work/` directory (never committed —
`.gitignore` excludes `*.tar.gz`, `*.key`, and `*.pem` repo-wide):

- `tomcat-10.1.63.tar.gz` — a healthy upgrade; boots cleanly, exercises
  `apply` exit code `0`.
- `tomcat-10.1.63-fail.tar.gz` — a deterministic failing upgrade (a patched
  `bootstrap.jar` that makes the JVM refuse to load Tomcat's own entry point)
  that reliably logs `java.lang.UnsupportedClassVersionError` to
  `catalina.out` on startup, exercising auto-rollback and `apply` exit
  code `2`.

The script prints each fixture's `artifact.version` and `artifact.sha256` for
use in a manifest with `artifact.local_path` and `--allow-local-artifact`,
once the manifest schema and CLI are implemented.

## nginx lab

Two more containers exercise the nginx adapter (`runner_mode: "direct"`),
mirroring the Tomcat managed/unmanaged pair:

| Container | Host port | `/opt/nginx/current` | Classification |
|---|---|---|---|
| `nginx-managed` | `127.0.0.1:8083` | symlink | MANAGED |
| `nginx-unmanaged` | `127.0.0.1:8084` | plain directory | UNMANAGED |

Both ship three `/opt/nginx/versions/<version>/` directories built from this
same image's own `/usr/sbin/nginx` (so shared libs always match): `1.25.3`
and `1.25.4` are healthy (each has a `html/health.html`); `1.25.5-fail`
deliberately omits it, so swapping onto it makes the post-swap `/health`
healthcheck fail without needing a different nginx build. The external,
version-independent prefix/conf live under `/var/lib/nginx/instance/`
(`nginx.conf`, plus a deliberately-broken `broken.conf` for the preflight
scenario) — never inside a version directory.

Run all six scenarios (scan; unmanaged refusal exit 1; preflight invalid-conf
failure exit 1; healthy apply exit 0; failing-health auto-rollback exit 2;
explicit rollback exit 0) in one go:

```sh
./deploy/demo/nginx-walkthrough.sh
```

## apache lab

Two more containers exercise the apache adapter (`runner_mode: "direct"`),
mirroring the nginx managed/unmanaged pair:

| Container | Host port | `/opt/apache/current` | Classification |
|---|---|---|---|
| `apache-managed` | `127.0.0.1:8085` | symlink | MANAGED |
| `apache-unmanaged` | `127.0.0.1:8086` | plain directory | UNMANAGED |

Both ship three `/opt/apache/versions/<version>/` directories built from this
same image's own `/usr/local/apache2/bin/httpd` (so shared libs always
match): `2.4.58` and `2.4.59` are healthy (each has a `htdocs/health.html`);
`2.4.60-fail` deliberately omits it, so swapping onto it makes the post-swap
`/health` healthcheck fail without needing a different httpd build. The
external, version-independent server-root/conf live under
`/var/lib/apache/instance/` (`httpd.conf`, plus a deliberately-broken
`broken.conf` for the preflight scenario) — never inside a version
directory. `apply`/`rollback` call the real `httpd` binary directly
(`-t`/`-k stop`/`-k start`); `apachectl` is never invoked.

Run all six scenarios (scan; unmanaged refusal exit 1; preflight invalid-conf
failure exit 1; healthy apply exit 0; failing-health auto-rollback exit 2;
explicit rollback exit 0) in one go:

```sh
./deploy/demo/apache-walkthrough.sh
```

## Tear down cleanly

```sh
make demo-down
# to also remove the named state volumes:
docker compose -f deploy/demo/docker-compose.yml down -v
rm -rf deploy/demo/work
```
