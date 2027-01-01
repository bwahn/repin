#!/usr/bin/env bash
# Automated walkthrough of the repin-agent nginx E2E flow against the
# Docker demo lab's nginx-managed / nginx-unmanaged containers. Mirrors
# walkthrough.sh's tomcat flow, covering the six documented nginx
# scenarios: scan, unmanaged apply refusal (exit 1), preflight invalid-conf
# failure (exit 1, process untouched), healthy apply (exit 0), failing
# /health apply auto-rollback (exit 2), and explicit rollback (exit 0).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE="${REPO_ROOT}/deploy/demo/docker-compose.yml"
WORK="${REPO_ROOT}/deploy/demo/work-nginx"

M=repin-demo-nginx-managed
U=repin-demo-nginx-unmanaged
SVC_M=nginx-managed
SVC_U=nginx-unmanaged
ALLOW=(--allow-path /opt/nginx --allow-path /var/lib/nginx --allow-path /var/log/nginx)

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

step "0) (re)start the nginx-managed / nginx-unmanaged containers"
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

step "2) package the healthy (1.25.4) and failing-health (1.25.5-fail) version dirs as artifact tarballs"
docker exec "${M}" mkdir -p /var/lib/repin/incoming
docker exec "${M}" sh -c 'cd /opt/nginx/versions/1.25.4 && tar czf /var/lib/repin/incoming/nginx-1.25.4.tar.gz sbin html'
docker exec "${M}" sh -c 'cd /opt/nginx/versions/1.25.5-fail && tar czf /var/lib/repin/incoming/nginx-1.25.5-fail.tar.gz sbin html'
docker compose -f "${COMPOSE}" cp "${SVC_M}:/var/lib/repin/incoming/nginx-1.25.4.tar.gz" "${WORK}/nginx-1.25.4.tar.gz"
docker compose -f "${COMPOSE}" cp "${SVC_M}:/var/lib/repin/incoming/nginx-1.25.5-fail.tar.gz" "${WORK}/nginx-1.25.5-fail.tar.gz"
HEALTHY_SHA256="$(sha256_of "${WORK}/nginx-1.25.4.tar.gz")"
FAIL_SHA256="$(sha256_of "${WORK}/nginx-1.25.5-fail.tar.gz")"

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
  "task_id": "nginx-walkthrough-$(basename "${out}" .json)",
  "target": "nginx",
  "symlink_path": "/opt/nginx/current",
  "service_name": "repin-demo-nginx",
  "runner_mode": "direct",
  "nginx_prefix": "/var/lib/nginx/instance",
  "nginx_conf": "${conf}",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/nginx-${version}.tar.gz",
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

write_payload "${WORK}/payload-healthy.json" 1.25.4 "${HEALTHY_SHA256}" /var/lib/nginx/instance/nginx.conf 30
write_payload "${WORK}/payload-fail.json" 1.25.5-fail "${FAIL_SHA256}" /var/lib/nginx/instance/nginx.conf 10
write_payload "${WORK}/payload-brokenconf.json" 1.25.4 "${HEALTHY_SHA256}" /var/lib/nginx/instance/broken.conf 10
write_payload "${WORK}/payload-unmanaged.json" 1.25.4 "${HEALTHY_SHA256}" /var/lib/nginx/instance/nginx.conf 10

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

step "[A] scan (read-only inventory, nginx-managed)"
run_agent "${M}" scan "${ALLOW[@]}"
echo "exit=$?"

step "[B] apply against nginx-unmanaged (current symlink == a plain dir): refuse, exit=1"
set +e
run_agent "${U}" apply --manifest /var/lib/repin/manifest-unmanaged.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e

step "[C] apply with a deliberately broken nginx_conf: nginx -t fails, exit=1, process untouched"
set +e
run_agent "${M}" apply --manifest /var/lib/repin/manifest-brokenconf.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e
curl -fsS "http://127.0.0.1:8083/health"; echo "  <- still serving the untouched version"

step "[D] apply a healthy upgrade (1.25.4): verify -> stage -> swap -> health, exit=0"
run_agent "${M}" apply --manifest /var/lib/repin/manifest-healthy.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
curl -fsS "http://127.0.0.1:8083/health"; echo

step "[E] apply a version whose webroot has no health.html: healthcheck times out, auto-rollback, exit=2"
set +e
run_agent "${M}" apply --manifest /var/lib/repin/manifest-fail.json --pubkey /var/lib/repin/demo.pub --allow-local-artifact "${ALLOW[@]}"
echo "exit=$?"
set -e
curl -fsS "http://127.0.0.1:8083/health"; echo "  <- auto-rolled-back, healthy again"

step "[F] explicit rollback: exit=0"
run_agent "${M}" rollback "${ALLOW[@]}"
echo "exit=$?"
curl -fsS "http://127.0.0.1:8083/health"; echo

echo
echo "nginx walkthrough complete."
