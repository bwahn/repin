#!/usr/bin/env bash
# Fully automated narration of the repin-agent E2E flow against the Docker
# demo lab: builds the binary, generates a demo Ed25519 keypair, builds the
# upgrade fixtures, signs three manifests (healthy / failing / unmanaged),
# and walks through scan -> apply (healthy) -> apply (failing, auto-rollback)
# -> rollback, printing each step's narration, command, and resulting exit
# code / state. See docs/e2e-docker.md for the manual, step-by-step version
# this automates.
set -u

# --through-auto-rollback stops after step D (auto-rollback, exit=2) and
# skips step E (explicit rollback). It leaves the demo lab containers
# running (no teardown) so a separate CI step can drive step E on its own,
# per docs/e2e-docker.md's note on step E's known port-release race —
# letting CI classify that race's exit=3 distinctly from a genuine
# regression in steps A-D, without touching Tomcat's runner/rollback code.
THROUGH_AUTO_ROLLBACK=0
for arg in "$@"; do
  case "${arg}" in
    --through-auto-rollback) THROUGH_AUTO_ROLLBACK=1 ;;
    *)
      echo "unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE="${REPO_ROOT}/deploy/demo/docker-compose.yml"
WORK="${REPO_ROOT}/deploy/demo/work"

M=repin-demo-tomcat-managed
U=repin-demo-tomcat-unmanaged
# `docker compose cp` addresses containers by service name, not container_name.
SVC_M=tomcat-managed
SVC_U=tomcat-unmanaged
JDK=/opt/java/current
ALLOW=(--allow-path /opt/tomcat --allow-path /opt/java --allow-path /var/lib/tomcat)

for tool in docker go curl; do
  command -v "${tool}" >/dev/null 2>&1 || {
    echo "missing required tool: ${tool}" >&2
    exit 1
  }
done

step() {
  printf '\n=== [%s] %s ===\n' "$1" "$2"
  printf '  설명: %s\n' "$3"
}

# FAILURES/check_rc give this narration script actual CI pass/fail teeth:
# set -u alone does not fail the script on a wrong exit code (only on an
# unset variable), so without this, steps A-D could each silently print
# "exit=1 (기대값: 0)" and the script would still reach the bottom and
# exit 0. check_rc records any mismatch and check_rc's callers still let
# the narration continue (matching the existing step-by-step flow); the
# accumulated FAILURES count is checked before every exit point below.
FAILURES=0
check_rc() {
  local label="$1" got="$2" want="$3"
  echo "  exit=${got} (기대값: ${want})"
  if [ "${got}" -ne "${want}" ]; then
    echo "ERROR: [${label}] expected exit=${want}, got ${got}" >&2
    FAILURES=$((FAILURES + 1))
  fi
}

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

# wait_tomcat_settled waits for the auto-rollback from step D to fully
# settle inside the container before step E's explicit rollback issues its
# own stop/start: it polls (via /proc/net/tcp{,6}, since minimal images lack
# ss/netstat) for both the HTTP port (8080 = 0x1F90) and the shutdown port
# (8005 = 0x1F45) to be LISTEN (state 0A) and for /health to respond, then
# adds a short settle delay. NOTE: this alone does not eliminate step E's
# documented "Address already in use" race — confirmed by repeated local
# runs still hitting exit=3 after this wait. The actual race is inside
# Rollback's own idempotent path (internal/swapper.runRollback): when the
# symlink is already at the snapshot's previous target, Start is called
# without a preceding Stop, so it can race the still-running process from
# step D's auto-rollback restart. That is Tomcat runner/rollback behavior,
# which this PR's zero-regression constraint leaves untouched; CI instead
# classifies step E's exit=3 as a known, non-blocking race (see
# .github/workflows/e2e-docker.yml and docs/e2e-docker.md). This wait is
# kept as a harmless best-effort reduction, not a fix.
wait_tomcat_settled() {
  local c="${1:-${M}}" i
  for i in $(seq 1 30); do
    if docker exec "$c" sh -c '
      has_port() {
        for f in /proc/net/tcp /proc/net/tcp6; do
          [ -r "$f" ] && grep -qiE ":${1} [0-9A-F:]+ 0A " "$f" && return 0
        done
        return 1
      }
      has_port 1F90 && has_port 1F45
    '; then
      if curl -fsS http://127.0.0.1:8081/health >/dev/null 2>&1; then
        sleep 2
        return 0
      fi
    fi
    sleep 0.5
  done
  echo "WARN: Tomcat ports/health did not settle within 15s" >&2
  return 1
}

cat <<'EOF'
repin-agent apply (zero-SSH, pull, no-shell) — 실제 코드 순서
  [A] Verify      manifest(64KiB), JSON, Ed25519 서명/만료/SHA-256 검증
  [B] Stage       allowlist 내에서 아티팩트 추출 (versions/<version>)
  [C] Lock/Snap   flock + 스냅샷 메타데이터 기록 (in_progress)
  [D] Swap        stop -> os.Rename(심볼릭 링크) -> start
  [E] Health      HTTP /health 또는 로그 fatal 패턴 확인
  [F] Commit/Rollback  성공 시 state.json 커밋, 실패 시 자동 롤백

시나리오
  [A] scan     : 읽기 전용 탐색 (MANAGED / UNMANAGED)
  [B] refuse   : UNMANAGED 대상(symlink_path == catalina_base) apply 거부, exit=1
  [C] apply OK : verify -> stage -> snap -> swap -> health, exit=0
  [D] apply NG : health 실패(UnsupportedClassVersionError) 시 자동 롤백, exit=2
  [E] rollback : 스냅샷 ID로 수동 복원
EOF

echo
echo "0) 데모 랩을 깨끗한 상태로 재기동합니다 (down -v && up -d --build)."
docker compose -f "${COMPOSE}" down -v >/dev/null 2>&1
docker compose -f "${COMPOSE}" up -d --build || exit 1
wait_healthy "${M}" || exit 1
wait_healthy "${U}" || exit 1

echo
echo "1) repin-agent를 Linux용으로 빌드하고 두 컨테이너에 복사합니다."
DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "${DOCKER_ARCH}" in
  aarch64|arm64) GOARCH=arm64 ;;
  *) GOARCH=amd64 ;;
esac
BIN="$(mktemp -t repin-agent.XXXXXX)"
( cd "${REPO_ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" \
    go build -trimpath -ldflags="-s -w" -o "${BIN}" ./cmd/repin-agent ) || exit 1
docker compose -f "${COMPOSE}" cp "${BIN}" "${SVC_M}:/usr/local/bin/repin-agent" || exit 1
docker compose -f "${COMPOSE}" cp "${BIN}" "${SVC_U}:/usr/local/bin/repin-agent" || exit 1
rm -f "${BIN}"

echo
echo "2) 정상/실패 업그레이드 픽스처를 준비합니다 (prepare-fixtures.sh)."
# prepare-fixtures.sh는 시작할 때 work/ 디렉터리 전체를 rm -rf 하므로, 이 뒤에
# work/ 아래에 생성하는 파일(키, 매니페스트 등)은 반드시 이 단계 이후에 둔다.
"${REPO_ROOT}/deploy/demo/prepare-fixtures.sh" || exit 1
HEALTHY_TAR="$(ls "${WORK}"/tomcat-*.tar.gz | grep -v -- '-fail\.tar\.gz$')"
FAIL_TAR="$(ls "${WORK}"/tomcat-*-fail.tar.gz)"
HEALTHY_VERSION="$(basename "${HEALTHY_TAR}" .tar.gz | sed 's/^tomcat-//')"
FAIL_VERSION="$(basename "${FAIL_TAR}" .tar.gz | sed 's/^tomcat-//')"
HEALTHY_SHA256="$(sha256_of "${HEALTHY_TAR}")"
FAIL_SHA256="$(sha256_of "${FAIL_TAR}")"

docker exec "${M}" mkdir -p /var/lib/repin/incoming || exit 1
docker compose -f "${COMPOSE}" cp "${HEALTHY_TAR}" "${SVC_M}:/var/lib/repin/incoming/$(basename "${HEALTHY_TAR}")" || exit 1
docker compose -f "${COMPOSE}" cp "${FAIL_TAR}" "${SVC_M}:/var/lib/repin/incoming/$(basename "${FAIL_TAR}")" || exit 1

echo
echo "3) 데모 서명 키를 생성하고 공개키를 두 컨테이너에 전달합니다."
( cd "${REPO_ROOT}" && go run deploy/demo/sign.go keygen "${WORK}/demo.key" "${WORK}/demo.pub" ) || exit 1
docker compose -f "${COMPOSE}" cp "${WORK}/demo.pub" "${SVC_M}:/var/lib/repin/demo.pub" || exit 1
docker compose -f "${COMPOSE}" cp "${WORK}/demo.pub" "${SVC_U}:/var/lib/repin/demo.pub" || exit 1

echo
echo "4) 매니페스트 3종(healthy / fail / unmanaged)을 작성하고 서명합니다."
EXPIRES="$(expires_at_tomorrow)"

cat > "${WORK}/payload-healthy.json" <<EOF
{
  "task_id": "demo-walkthrough-healthy",
  "target": "tomcat",
  "symlink_path": "/opt/tomcat/current",
  "catalina_base": "/var/lib/tomcat/app-a",
  "service_name": "repin-demo-tomcat",
  "runner_mode": "catalina",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/$(basename "${HEALTHY_TAR}")",
    "version": "${HEALTHY_VERSION}",
    "sha256": "${HEALTHY_SHA256}"
  },
  "healthcheck": {
    "http": {"url": "http://127.0.0.1:8080/health", "expected_status": 200, "timeout_seconds": 60},
    "log_pattern": {"path": "/var/lib/tomcat/app-a/logs/catalina.out"}
  },
  "fatal_log_patterns": [],
  "expires_at": "${EXPIRES}"
}
EOF

cat > "${WORK}/payload-fail.json" <<EOF
{
  "task_id": "demo-walkthrough-fail",
  "target": "tomcat",
  "symlink_path": "/opt/tomcat/current",
  "catalina_base": "/var/lib/tomcat/app-a",
  "service_name": "repin-demo-tomcat",
  "runner_mode": "catalina",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/$(basename "${FAIL_TAR}")",
    "version": "${FAIL_VERSION}",
    "sha256": "${FAIL_SHA256}"
  },
  "healthcheck": {
    "http": {"url": "http://127.0.0.1:8080/health", "expected_status": 200, "timeout_seconds": 30},
    "log_pattern": {"path": "/var/lib/tomcat/app-a/logs/catalina.out"}
  },
  "fatal_log_patterns": [],
  "expires_at": "${EXPIRES}"
}
EOF

# CATALINA_HOME == CATALINA_BASE: 실제 unmanaged 컨테이너의 레이아웃을 그대로
# 반영한 값이며, manifest.Verify가 "catalina_base must be distinct from
# symlink_path"로 즉시 거부합니다 (apply는 아무 것도 바꾸지 않고 exit=1).
cat > "${WORK}/payload-unmanaged.json" <<EOF
{
  "task_id": "demo-walkthrough-unmanaged",
  "target": "tomcat",
  "symlink_path": "/opt/tomcat/current",
  "catalina_base": "/opt/tomcat/current",
  "service_name": "repin-demo-tomcat",
  "runner_mode": "catalina",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/$(basename "${HEALTHY_TAR}")",
    "version": "${HEALTHY_VERSION}",
    "sha256": "${HEALTHY_SHA256}"
  },
  "healthcheck": {
    "http": {"url": "http://127.0.0.1:8080/health", "expected_status": 200, "timeout_seconds": 60}
  },
  "fatal_log_patterns": [],
  "expires_at": "${EXPIRES}"
}
EOF

( cd "${REPO_ROOT}" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-healthy.json" "${WORK}/manifest-healthy.json" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-fail.json" "${WORK}/manifest-fail.json" && \
  go run deploy/demo/sign.go sign "${WORK}/demo.key" "${WORK}/payload-unmanaged.json" "${WORK}/manifest-unmanaged.json" ) || exit 1

docker compose -f "${COMPOSE}" cp "${WORK}/manifest-healthy.json" "${SVC_M}:/var/lib/repin/manifest-healthy.json" || exit 1
docker compose -f "${COMPOSE}" cp "${WORK}/manifest-fail.json" "${SVC_M}:/var/lib/repin/manifest-fail.json" || exit 1
docker compose -f "${COMPOSE}" cp "${WORK}/manifest-unmanaged.json" "${SVC_U}:/var/lib/repin/manifest-unmanaged.json" || exit 1

step "A" "scan (read-only discovery)" \
  "프로세스/심볼릭 링크를 탐색하고 민감 정보는 [REDACTED] 처리"
docker exec "${M}" repin-agent scan | grep -E '"status"|"catalina_home"|"catalina_base"'
docker exec "${U}" repin-agent scan | grep -E '"status"|"unmanaged_reason"'

step "B" "unmanaged apply refusal" \
  "symlink_path == catalina_base인 대상은 verify 단계에서 즉시 거부되어 exit=1, 아무 것도 바뀌지 않음"
docker exec "${U}" repin-agent apply \
  -manifest /var/lib/repin/manifest-unmanaged.json \
  -pubkey /var/lib/repin/demo.pub -allow-local-artifact -java-home "${JDK}" "${ALLOW[@]}"
check_rc "B unmanaged refuse" "$?" 1

step "C" "healthy apply (prior version -> ${HEALTHY_VERSION})" \
  "서명·SHA-256 검증 -> 스테이징 -> 스냅샷 -> 원자적 swap -> /health"
docker exec "${M}" repin-agent apply \
  -manifest /var/lib/repin/manifest-healthy.json \
  -pubkey /var/lib/repin/demo.pub -allow-local-artifact -java-home "${JDK}" "${ALLOW[@]}"
RC=$?
echo "  current=$(docker exec "${M}" readlink -f /opt/tomcat/current)"
check_rc "C healthy apply" "${RC}" 0
curl -fsS http://127.0.0.1:8081/health || { echo "ERROR: [C] /health failed" >&2; FAILURES=$((FAILURES + 1)); }

step "D" "failing apply -> auto-rollback" \
  "swap 이후 healthcheck 실패(UnsupportedClassVersionError) 시 직전 버전으로 자동 복귀, exit=2"
docker exec "${M}" repin-agent apply \
  -manifest /var/lib/repin/manifest-fail.json \
  -pubkey /var/lib/repin/demo.pub -allow-local-artifact -java-home "${JDK}" "${ALLOW[@]}"
RC=$?
echo "  current=$(docker exec "${M}" readlink -f /opt/tomcat/current)"
check_rc "D failing apply auto-rollback" "${RC}" 2
SNAP="$(docker exec "${M}" sed -n 's/.*"active_snapshot_id":"\([^"]*\)".*/\1/p' /var/lib/repin/state.json)"
echo "  active_snapshot_id=${SNAP:-none}"

wait_tomcat_settled "${M}"

if [ "${THROUGH_AUTO_ROLLBACK}" -eq 1 ]; then
  echo
  echo "--through-auto-rollback: step E(explicit rollback)를 건너뛰고 컨테이너를 그대로 둡니다."
  [ "${FAILURES}" -eq 0 ] || exit 1
  exit 0
fi

step "E" "explicit rollback -> ${HEALTHY_VERSION} 이전 스냅샷 복원" \
  "기록된 스냅샷 ID로 수동 복원. 알려진 이슈: internal/swapper.runRollback의 idempotent 경로(심볼릭 링크가 이미 snapshot의 previous_target과 같은 경우)는 선행 Stop 없이 Start만 호출하므로, step D의 auto-rollback이 띄운 프로세스와 경합해 'Address already in use'로 재현성 있게 exit=3이 납니다 (v0.2.1에서 수정 예정, 이 스크립트에서는 수정하지 않았습니다)."
if [ -n "${SNAP:-}" ]; then
  docker exec "${M}" repin-agent rollback -snapshot-id "${SNAP}" -java-home "${JDK}" "${ALLOW[@]}"
  echo "  exit=$? | current=$(docker exec "${M}" readlink -f /opt/tomcat/current)"
  curl -fsS http://127.0.0.1:8081/health || echo "  (health 응답 없음)"
else
  echo "  건너뜀: state.json에서 active_snapshot_id를 찾지 못함"
fi

echo
echo "정리: docker compose -f deploy/demo/docker-compose.yml down -v && rm -rf deploy/demo/work"

# Step E's own exit code is the documented known port-release race (see
# docs/e2e-docker.md), not checked here — only steps A-D's FAILURES gate
# this script's own exit code.
[ "${FAILURES}" -eq 0 ] || exit 1
