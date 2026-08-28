#!/bin/sh
set -eu

# The optional argument is kept for compatibility with the original helper
# (`check_proxy.sh 8100`). Compose calls this script without an argument and
# derives the port from the same VPROXY_BIND value used by the entrypoint.
endpoint="${VPROXY_BIND:-127.0.0.1:${VPROXY_PORT:-8100}}"
argument="${1:-}"
port=""

if [ -n "$argument" ]; then
  case "$argument" in
    *[!0-9]*) endpoint="$argument" ;;
    *) port="$argument" ;;
  esac
fi

if [ -z "$port" ]; then
  case "$endpoint" in
    \[*\]:*) port="${endpoint##*:}" ;;
    *:*) port="${endpoint##*:}" ;;
    *)
      echo "healthcheck: VPROXY_BIND must include a port: $endpoint" >&2
      exit 2
      ;;
  esac
fi

case "$port" in
  ''|*[!0-9]*)
    echo "healthcheck: invalid proxy port: $port" >&2
    exit 2
    ;;
esac
if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
  echo "healthcheck: proxy port out of range: $port" >&2
  exit 2
fi

url="${HEALTHCHECK_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
max_time="${HEALTHCHECK_TIMEOUT:-5}"
connect_time="${HEALTHCHECK_CONNECT_TIMEOUT:-2}"
health_host="${HEALTHCHECK_HOST:-127.0.0.1}"
username="${VPROXY_USERNAME:-}"
password="${VPROXY_PASSWORD:-}"

if [ -n "$username" ] || [ -n "$password" ]; then
  if [ -z "$username" ] || [ -z "$password" ]; then
    echo "healthcheck: VPROXY_USERNAME and VPROXY_PASSWORD must be set together" >&2
    exit 2
  fi
fi

case "$health_host" in
  \[*\]) proxy_host="$health_host" ;;
  *:*) proxy_host="[$health_host]" ;;
  *) proxy_host="$health_host" ;;
esac

set -- curl \
  --silent \
  --show-error \
  --fail \
  --proxy "socks5h://${proxy_host}:${port}" \
  --connect-timeout "$connect_time" \
  --max-time "$max_time"

if [ -n "$username" ]; then
  set -- "$@" --proxy-user "$username:$password"
fi

# Use socks5h so the target hostname is resolved through the proxy too.
set -- "$@" "$url"
exec "$@" >/dev/null
