#!/usr/bin/env bash
# Automated walkthrough of the repin-agent apache E2E flow against the
# Docker demo lab's apache-managed / apache-unmanaged containers. Mirrors
# nginx-walkthrough.sh's flow, covering the six documented apache
# scenarios: scan, unmanaged apply refusal (exit 1), preflight invalid-conf
# failure (exit 1, process untouched), healthy apply (exit 0), failing
# /health apply auto-rollback (exit 2), and explicit rollback (exit 0).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE="${REPO_ROOT}/deploy/demo/docker-compose.yml"
WORK="${REPO_ROOT}/deploy/demo/work-apache"

M=repin-demo-apache-managed
U=repin-demo-apache-unmanaged
SVC_M=apache-managed
SVC_U=apache-unmanaged
ALLOW=(--allow-path /opt/apache --allow-path /var/lib/apache --allow-path /var/log/apache)

for tool in docker go curl; do
  command -v "${tool}" >/dev/null 2>&1 || {
    echo "missing required tool: ${tool}" >&2
    exit 1
  }
done

step() { printf '\n=== %s ===\n' "$1"; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

expires_at_tomorrow() {
  date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+1d +%Y-%m-%dT%H:%M:%SZ
}

wait_healthy() {
  local container="$1" deadline=$((SECONDS + 90))
  while (( SECONDS < deadline )); do
    local status
    status="$(docker inspect -f '{{.State.Health.Status}}' "${container}" 2>/dev/null || true)"
    [ "${status}" = "healthy" ] && return 0
    sleep 2
  done
  echo "timed out waiting for ${container} to become healthy" >&2
  return 1
}

rm -rf "${WORK}"
mkdir -p "${WORK}"

step "0) (re)start the apache-managed / apache-unmanaged containers"
docker compose -f "${COMPOSE}" up -d --build "${SVC_M}" "${SVC_U}"
wait_healthy "${M}"
wait_healthy "${U}"

step "1) build repin-agent for the container's architecture and copy it in"
DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "${DOCKER_ARCH}" in
  aarch64|arm64) GOARCH=arm64 ;;
  *) GOARCH=amd64 ;;
esac
BIN="$(mktemp -t repin-agent.XXXXXX)"
( cd "${REPO_ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${BIN}" ./cmd/repin-agent )
docker compose -f "${COMPOSE}" cp "${BIN}" "${SVC_M}:/usr/local/bin/repin-agent"
docker compose -f "${COMPOSE}" cp "${BIN}" "${SVC_U}:/usr/local/bin/repin-agent"
rm -f "${BIN}"

step "2) package the healthy (2.4.59) and failing-health (2.4.60-fail) version dirs as artifact tarballs"
docker exec "${M}" mkdir -p /var/lib/repin/incoming
docker exec "${M}" sh -c 'cd /opt/apache/versions/2.4.59 && tar czf /var/lib/repin/incoming/httpd-2.4.59.tar.gz bin htdocs'
docker exec "${M}" sh -c 'cd /opt/apache/versions/2.4.60-fail && tar czf /var/lib/repin/incoming/httpd-2.4.60-fail.tar.gz bin htdocs'
docker compose -f "${COMPOSE}" cp "${SVC_M}:/var/lib/repin/incoming/httpd-2.4.59.tar.gz" "${WORK}/httpd-2.4.59.tar.gz"
docker compose -f "${COMPOSE}" cp "${SVC_M}:/var/lib/repin/incoming/httpd-2.4.60-fail.tar.gz" "${WORK}/httpd-2.4.60-fail.tar.gz"
HEALTHY_SHA256="$(sha256_of "${WORK}/httpd-2.4.59.tar.gz")"
FAIL_SHA256="$(sha256_of "${WORK}/httpd-2.4.60-fail.tar.gz")"

step "3) generate a demo signing keypair and distribute the public key"
( cd "${REPO_ROOT}" && go run deploy/demo/sign.go keygen "${WORK}/demo.key" "${WORK}/demo.pub" )
docker compose -f "${COMPOSE}" cp "${WORK}/demo.pub" "${SVC_M}:/var/lib/repin/demo.pub"
docker compose -f "${COMPOSE}" cp "${WORK}/demo.pub" "${SVC_U}:/var/lib/repin/demo.pub"

step "4) write and sign four manifests (healthy / failing-health / broken-conf / unmanaged)"
EXPIRES="$(expires_at_tomorrow)"

write_payload() {
  local out="$1" version="$2" sha="$3" conf="$4" timeout="$5"
  cat > "${out}" <<EOF
{
  "task_id": "apache-walkthrough-$(basename "${out}" .json)",
  "target": "apache",
  "symlink_path": "/opt/apache/current",
  "service_name": "repin-demo-apache",
  "runner_mode": "direct",
  "apache_server_root": "/var/lib/apache/instance",
  "apache_conf": "${conf}",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/httpd-${version}.tar.gz",
    "version": "${version}",
    "sha256": "${sha}"
  },
  "healthcheck": {
    "http": {"url": "http://127.0.0.1:8080/health", "expected_status": 200, "timeout_seconds": ${timeout}}
  },
  "fatal_log_patterns": [],
  "expires_at": "${EXPIRES}"
}
EOF
}

write_payload "${WORK}/payload-healthy.json" 2.4.59 "${HEALTHY_SHA256}" /var/lib/apache/instance/httpd.conf 30
write_payload "${WORK}/payload-fail.json" 2.4.60-fail "${FAIL_SHA256}" /var/lib/apache/instance/httpd.conf 10
write_payload "${WORK}/payload-brokenconf.json" 2.4.59 "${HEALTHY_SHA256}" /var/lib/apache/instance/broken.conf 10
write_payload "${WORK}/payload-unmanaged.json" 2.4.59 "${HEALTHY_SHA256}" /var/lib/apache/instance/httpd.conf 10

( cd "${REPO_ROOT}" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-healthy.json" "${WORK}/manifest-healthy.json" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-fail.json" "${WORK}/manifest-fail.json" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-brokenconf.json" "${WORK}/manifest-brokenconf.json" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-unmanaged.json" "${WORK}/manifest-unmanaged.json" )

docker compose -f "${COMPOSE}" cp "${WORK}/manifest-healthy.json" "${SVC_M}:/var/lib/repin/manifest-healthy.json"
docker compose -f "${COMPOSE}" cp "${WORK}/manifest-fail.json" "${SVC_M}:/var/lib/repin/manifest-fail.json"
docker compose -f "${COMPOSE}" cp "${WORK}/manifest-brokenconf.json" "${SVC_M}:/var/lib/repin/manifest-brokenconf.json"
docker compose -f "${COMPOSE}" cp "${WORK}/manifest-unmanaged.json" "${SVC_U}:/var/lib/repin/manifest-unmanaged.json"

run_agent() {
  local container="$1"; shift
  docker exec "${container}" /usr/local/bin/repin-agent "$@"
}

step "[A] scan (read-only inventory, apache-managed)"
run_agent "${M}" scan "${ALLOW[@]}"
echo "exit=$?"

step "[B] apply against apache-unmanaged (current symlink == a plain dir): refuse, exit=1"
set +e
run_agent "${U}" apply --manifest /var/lib/repin/manifest-unmanaged.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e

step "[C] apply with a deliberately broken apache_conf: httpd -t fails, exit=1, process untouched"
set +e
run_agent "${M}" apply --manifest /var/lib/repin/manifest-brokenconf.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e
curl -fsS "http://127.0.0.1:8085/health"; echo "  <- still serving the untouched version"

step "[D] apply a healthy upgrade (2.4.59): verify -> stage -> swap -> health, exit=0"
run_agent "${M}" apply --manifest /var/lib/repin/manifest-healthy.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
curl -fsS "http://127.0.0.1:8085/health"; echo

step "[E] apply a version whose webroot has no health.html: healthcheck times out, auto-rollback, exit=2"
set +e
run_agent "${M}" apply --manifest /var/lib/repin/manifest-fail.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e
curl -fsS "http://127.0.0.1:8085/health"; echo "  <- auto-rolled-back, healthy again"

step "[F] explicit rollback: exit=0"
run_agent "${M}" rollback "${ALLOW[@]}"
echo "exit=$?"
curl -fsS "http://127.0.0.1:8085/health"; echo

echo
echo "apache walkthrough complete."
