#!/usr/bin/env bash
set -euo pipefail

: "${CATALINA_HOME:?CATALINA_HOME must be set}"
: "${CATALINA_BASE:?CATALINA_BASE must be set}"
: "${JAVA_HOME:?JAVA_HOME must be set}"

export CATALINA_PID="${CATALINA_BASE}/temp/catalina.pid"
export CATALINA_OUT="${CATALINA_BASE}/logs/catalina.out"

mkdir -p "${CATALINA_BASE}/logs" "${CATALINA_BASE}/temp" "${CATALINA_BASE}/work"
touch "${CATALINA_OUT}"

term() {
  echo "[entrypoint] received termination signal, stopping Tomcat..." >>"${CATALINA_OUT}"
  "${CATALINA_HOME}/bin/catalina.sh" stop 20 -force >>"${CATALINA_OUT}" 2>&1 || true
  exit 0
}
trap term SIGTERM SIGINT

# catalina.sh start backgrounds the JVM itself and redirects its own
# stdout/stderr to $CATALINA_OUT; it must never be run as PID 1 directly,
# since "catalina.sh stop" during a repin swap must be able to signal the
# running JVM without killing this container's init process.
echo "[entrypoint] starting Tomcat: CATALINA_HOME=${CATALINA_HOME} CATALINA_BASE=${CATALINA_BASE} JAVA_HOME=${JAVA_HOME}" >>"${CATALINA_OUT}"
"${CATALINA_HOME}/bin/catalina.sh" start

# Keep PID 1 alive and forward catalina.out to the container's own stdout
# so `docker logs` / `docker compose logs` show Tomcat's log lines.
tail -n +1 -F "${CATALINA_OUT}" &
TAIL_PID=$!
wait "${TAIL_PID}"
