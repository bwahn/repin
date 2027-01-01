#!/usr/bin/env bash
set -euo pipefail

: "${NGINX_HOME:?NGINX_HOME must be set}"
: "${NGINX_PREFIX:?NGINX_PREFIX must be set}"
: "${NGINX_CONF:?NGINX_CONF must be set}"

mkdir -p "${NGINX_PREFIX}/logs" /var/log/nginx/repin-demo

term() {
  echo "[entrypoint] received termination signal, stopping nginx..." >&2
  "${NGINX_HOME}/sbin/nginx" -p "${NGINX_PREFIX}" -c "${NGINX_CONF}" -s stop || true
  exit 0
}
trap term SIGTERM SIGINT

# nginx daemonizes itself (forks a background master); this entrypoint then
# tails the error log as PID 1 so `docker logs` shows nginx's own output and
# the container keeps running independently of a later `nginx -s stop`
# during a repin swap (the master process is not PID 1).
echo "[entrypoint] starting nginx: home=${NGINX_HOME} prefix=${NGINX_PREFIX} conf=${NGINX_CONF}" >&2
"${NGINX_HOME}/sbin/nginx" -p "${NGINX_PREFIX}" -c "${NGINX_CONF}"

touch /var/log/nginx/repin-demo/error.log
tail -n +1 -F /var/log/nginx/repin-demo/error.log &
TAIL_PID=$!
wait "${TAIL_PID}"
