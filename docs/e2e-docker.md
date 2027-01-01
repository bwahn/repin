# Docker E2E Verification Guide

`repin-demo-tomcat-managed` (`:8081`, health endpoint `/health`)와 `repin-demo-tomcat-unmanaged` (`:8082`)를 사용해 `repin-agent`의 스캔, 검증, 원자적 스왑, 롤백 시나리오를 로컬에서 재현하는 가이드입니다.

아래 수동 단계를 그대로 자동화한 스크립트도 있습니다: `make demo-walkthrough`
(`deploy/demo/walkthrough.sh`). 랩 재기동부터 빌드/키생성/픽스처/매니페스트
작성, scan/apply/rollback 시나리오까지 한 번에 실행하고 각 단계의 exit code를
narrate합니다.

nginx(`make demo-walkthrough-nginx`, `deploy/demo/nginx-walkthrough.sh`)와
apache(`make demo-walkthrough-apache`, `deploy/demo/apache-walkthrough.sh`)도
동일한 구조의 자동화 스크립트를 제공하며, 세 타깃(Tomcat/nginx/apache) 모두
`.github/workflows/e2e-docker.yml` CI 워크플로우에서 push/PR마다 실행됩니다.

## Prerequisites

- Docker / Docker Compose
- Go (빌드 및 `repin-agent` 실행용)
- `curl`, `jq` (상태·응답 확인용)

---

## 1. Fixture 준비 및 Docker Compose 기동

```bash
# 데모 픽스처(임시 키, 매니페스트, 테스트 아티팩트 등) 준비
./deploy/demo/prepare-fixtures.sh

# Compose 스택 기동 (경로는 실제 파일 위치에 맞춰 조정)
docker compose -f deploy/demo/docker-compose.yml up -d --build

# 컨테이너 상태 확인
docker compose -f deploy/demo/docker-compose.yml ps
```

두 컨테이너 모두 `127.0.0.1`에만 바인딩되며, `/var/lib/repin`은 각각 `repin-state-managed`/
`repin-state-unmanaged` 볼륨에 영속화됩니다. `tomcat-managed`는 `CATALINA_HOME`
(`/opt/tomcat/current`, 심볼릭 링크)과 `CATALINA_BASE`(`/var/lib/tomcat/app-a`, 정적
디렉터리)가 분리된 MANAGED 레이아웃이고, `tomcat-unmanaged`는 둘이 같은 디렉터리를
가리키는 UNMANAGED 레이아웃입니다. 둘 다 production 기본 allowlist(`/opt/tomcat`,
`/opt/java`, `/var/lib/tomcat`) 안에 있습니다.

`scan`/`verify`는 `--allow-path`를 생략하면 `internal/manifest`가 위 allowlist를
기본값으로 적용하지만, `apply`/`verify`가 호출하는 `internal/artifact.Stage`는
호출자가 넘긴 allowlist 외엔 기본값이 없어 그냥 두면 스테이징이 거부됩니다.
따라서 이 가이드의 `apply`/`rollback` 예제는 모두 `--allow-path`를 세 번
명시적으로 넘깁니다.

---

## 2. `repin-agent` 바이너리 빌드 및 컨테이너 배포

`repin-agent`는 각 컨테이너 안에서 실행되어야 `/proc`, `CATALINA_HOME` 등 컨테이너
로컬 상태를 볼 수 있습니다. 데모 이미지에는 Go 툴체인이 없으므로, 정적 바이너리를
호스트에서 빌드해 `docker compose cp`로 넣어줍니다.

데모 이미지는 Linux 컨테이너이므로, macOS/다른 OS에서 빌드할 때는 반드시
`GOOS=linux`로 크로스 컴파일해야 합니다(그렇지 않으면 `exec format error`).
`GOARCH`는 Docker 엔진이 실제로 실행 중인 아키텍처에 맞춥니다(Apple Silicon +
Docker Desktop이면 `arm64`, 그 외 대부분은 `amd64`):

```bash
DOCKER_ARCH="$(docker info --format '{{.Architecture}}')"
case "${DOCKER_ARCH}" in
  aarch64|arm64) GOARCH=arm64 ;;
  *) GOARCH=amd64 ;;
esac

CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" \
  go build -trimpath -ldflags="-s -w" -o repin-agent ./cmd/repin-agent

docker compose -f deploy/demo/docker-compose.yml cp repin-agent tomcat-managed:/usr/local/bin/repin-agent
docker compose -f deploy/demo/docker-compose.yml cp repin-agent tomcat-unmanaged:/usr/local/bin/repin-agent
```

---

## 3. 데모 서명 키 생성

```bash
go run deploy/demo/sign.go keygen demo.key demo.pub
```

`demo.key`(개인키)는 절대 컨테이너/타깃 호스트로 복사하지 않습니다. 매니페스트
서명은 워크스테이션에서만 수행하고, 컨테이너에는 공개키(`demo.pub`)와 서명된
매니페스트만 전달합니다:

```bash
docker compose -f deploy/demo/docker-compose.yml cp demo.pub tomcat-managed:/var/lib/repin/demo.pub
docker compose -f deploy/demo/docker-compose.yml cp demo.pub tomcat-unmanaged:/var/lib/repin/demo.pub
```

---

## 4. `scan` — MANAGED / UNMANAGED 분류 확인

```bash
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  repin-agent scan

docker compose -f deploy/demo/docker-compose.yml exec tomcat-unmanaged \
  repin-agent scan
```

`tomcat-managed`는 `CATALINA_HOME != CATALINA_BASE`이므로 `MANAGED`로, `tomcat-unmanaged`는
`CATALINA_HOME == CATALINA_BASE`이므로 `UNMANAGED`(report-only, `apply`/`rollback` 거부
대상)로 분류되어야 합니다.

---

## 5. 정상 업그레이드 픽스처 준비 및 매니페스트 작성

```bash
./deploy/demo/prepare-fixtures.sh
```

출력된 `artifact.version`/`artifact.sha256`를 그대로 사용해 `payload.json`을 작성합니다
(`docs/manifest-schema.md` 참고). 픽스처 tar.gz는 `--allow-local-artifact` 전제로
`local_path`에 넣을 것이므로, 먼저 state 볼륨 안의 `incoming/` 디렉터리로 복사합니다:

```bash
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  mkdir -p /var/lib/repin/incoming
docker compose -f deploy/demo/docker-compose.yml cp \
  deploy/demo/work/tomcat-10.1.63.tar.gz \
  tomcat-managed:/var/lib/repin/incoming/tomcat-10.1.63.tar.gz
```

저장소 루트에 `payload.json`을 작성합니다 (healthy fixture, `runner_mode: "catalina"`).
`artifact.sha256`은 `prepare-fixtures.sh` 출력의 healthy fixture 값으로, `expires_at`은
미래 시각으로 바꿔 넣습니다:

```bash
cat > payload.json <<'EOF'
{
  "task_id": "demo-healthy-upgrade",
  "target": "tomcat",
  "symlink_path": "/opt/tomcat/current",
  "catalina_base": "/var/lib/tomcat/app-a",
  "service_name": "repin-demo-tomcat",
  "runner_mode": "catalina",
  "artifact": {
    "local_path": "/var/lib/repin/incoming/tomcat-10.1.63.tar.gz",
    "version": "10.1.63",
    "sha256": "<prepare-fixtures.sh 출력값으로 교체>"
  },
  "healthcheck": {
    "http": {
      "url": "http://127.0.0.1:8080/health",
      "expected_status": 200,
      "timeout_seconds": 60
    }
  },
  "expires_at": "<미래 RFC3339 UTC 시각으로 교체, 예: 2027-01-01T00:00:00Z>"
}
EOF
```

서명 (`demo.key`/`payload.json`/`manifest.json` 모두 현재 작업 디렉터리 기준 경로):

```bash
go run deploy/demo/sign.go sign demo.key payload.json manifest.json
docker compose -f deploy/demo/docker-compose.yml cp \
  manifest.json tomcat-managed:/var/lib/repin/manifest.json
```

---

## 6. `verify` — 서명 / 만료 / SHA-256 검증

```bash
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  repin-agent verify \
    --manifest /var/lib/repin/manifest.json \
    --pubkey /var/lib/repin/demo.pub \
    --allow-local-artifact
```

종료 코드 `0`이면 서명·만료 시각·SHA-256이 모두 유효한 것입니다. `demo.pub`를 바꾸거나
`expires_at`를 과거로 설정해 실패 케이스(exit `1`, 아무 것도 변경되지 않음)도 확인해
볼 수 있습니다.

---

## 7. `apply` — 정상 업그레이드 (exit 0)

```bash
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  repin-agent apply \
    --manifest /var/lib/repin/manifest.json \
    --pubkey /var/lib/repin/demo.pub \
    --allow-local-artifact \
    --java-home /opt/java/current \
    --allow-path /opt/tomcat --allow-path /opt/java --allow-path /var/lib/tomcat
```

내부적으로 `catalina.sh stop`(스왑 전, 구 버전) → 심볼릭 링크 원자적 swap
(`os.Rename`) → `catalina.sh start`(스왑 후, 신 버전) → `/health` 헬스체크 순으로
진행됩니다. 성공하면 exit `0`이고, 확인:

```bash
curl -fsS http://127.0.0.1:8081/health
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  readlink -f /opt/tomcat/current   # .../versions/10.1.63 를 가리켜야 함
```

---

## 8. `apply` — 실패 픽스처와 자동 롤백 (exit 2)

같은 방식으로 `tomcat-10.1.63-fail.tar.gz`(패치된 `bootstrap.jar`, 기동 시
`UnsupportedClassVersionError`를 결정적으로 발생시킴)를 복사하고, `artifact.version`/
`artifact.sha256`만 바꾼 두 번째 매니페스트를 서명해 `apply`를 실행합니다. 헬스체크
타임아웃 또는 `fatal_log_patterns` 매칭 시 repin-agent는 외부 제어를 기다리지 않고
즉시 이전 심볼릭 링크 타깃으로 자동 롤백합니다. 자동 롤백까지 성공하면 exit `2`이고,
롤백 자체가 실패하면 exit `3`(수동 개입 필요)입니다.

---

## 9. 수동 `rollback`

```bash
docker compose -f deploy/demo/docker-compose.yml exec tomcat-managed \
  repin-agent rollback --java-home /opt/java/current \
    --allow-path /opt/tomcat --allow-path /opt/java --allow-path /var/lib/tomcat
```

`--snapshot-id`를 생략하면 `state.json`에 기록된 활성 스냅샷으로 롤백합니다.

**Known issue**: 이 데모 환경에서는 auto-rollback(`apply`의 exit=2) 직후
명시적 `rollback`을 실행하면 재현성 있게 `exit=3`(`rollback_failed`)이 납니다.
`catalina.out`을 보면 이전 JVM이 포트(8080/8005)를 아직 내리기 전에 새
프로세스가 같은 포트에 바인드를 시도해 `Address already in use`가 발생합니다.
원인은 `internal/swapper.runRollback`의 idempotent 경로입니다: 심볼릭 링크가
이미 스냅샷의 `previous_target`과 같으면(이 데모처럼 auto-rollback이 이미
복원해 둔 경우) swap을 건너뛰면서 Stop도 호출하지 않고 바로 Start만
호출하므로, step D의 auto-rollback이 띄운 프로세스와 경쟁합니다. 이는
Tomcat 러너/롤백 코드 동작이며, 이 저장소의 "Tomcat zero-regression" 제약상
의도적으로 건드리지 않았습니다. `.github/workflows/e2e-docker.yml`은 이
경쟁 상태를 별도 스텝으로 분리해 — 앞단 시나리오(scan/refuse/apply/
auto-rollback)는 계속 hard fail로 지키고, 이 step E의 `exit=3`(+해당 에러
시그니처)만 `::warning`과 Job Summary로 표면화한 뒤 통과시킵니다. 다른
exit 코드나 시그니처가 일치하지 않는 `exit=3`은 여전히 CI 실패로 처리됩니다.
**v0.2.1에서는** Tomcat의 rollback stop도 nginx/apache 어댑터가 이미 쓰는
것과 같은 PID 소멸 폴링(`internal/swapper`의 공유 `pidAlive`/
`waitForPIDExit`)으로 통합해, idempotent 경로에서도 이전 프로세스가 실제로
내려간 뒤에만 `Start`를 호출하도록 고칠 계획입니다.

---

## 10. 정리

```bash
docker compose -f deploy/demo/docker-compose.yml down -v
rm -rf deploy/demo/work repin-agent demo.key demo.pub payload.json manifest.json
```
