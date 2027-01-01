#!/usr/bin/env bash
set -euo pipefail

: "${APACHE_HOME:?APACHE_HOME must be set}"
: "${APACHE_SERVER_ROOT:?APACHE_SERVER_ROOT must be set}"
: "${APACHE_CONF:?APACHE_CONF must be set}"

mkdir -p "${APACHE_SERVER_ROOT}/logs" /var/log/apache/repin-demo

term() {
  echo "[entrypoint] received termination signal, stopping httpd..." >&2
  "${APACHE_HOME}/bin/httpd" -d "${APACHE_SERVER_ROOT}" -f "${APACHE_CONF}" -k stop || true
  exit 0
}
trap term SIGTERM SIGINT

# httpd -k start daemonizes itself (forks a background master); this
# entrypoint then tails the error log as PID 1 so `docker logs` shows
# httpd's own output and the container keeps running independently of a
# later `httpd -k stop` during a repin swap (the master process is not
# PID 1).
echo "[entrypoint] starting httpd: home=${APACHE_HOME} server_root=${APACHE_SERVER_ROOT} conf=${APACHE_CONF}" >&2
"${APACHE_HOME}/bin/httpd" -d "${APACHE_SERVER_ROOT}" -f "${APACHE_CONF}" -k start

touch /var/log/apache/repin-demo/error.log
tail -n +1 -F /var/log/apache/repin-demo/error.log &
TAIL_PID=$!
wait "${TAIL_PID}"
