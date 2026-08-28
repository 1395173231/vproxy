#!/bin/sh
set -eu

# Preserve the normal Docker UX: explicit arguments are passed straight to
# vproxy (for example: `docker run image run http`).
if [ "$#" -gt 0 ]; then
  exec /bin/vproxy "$@"
fi

port="${VPROXY_PORT:-8100}"
bind="${VPROXY_BIND:-0.0.0.0:${port}}"

# Validate the port actually present in VPROXY_BIND. VPROXY_PORT is only the
# fallback used when VPROXY_BIND is omitted.
case "$bind" in
  *:*) listen_port="${bind##*:}" ;;
  *)
    echo "vproxy: VPROXY_BIND must include a port (got '$bind')" >&2
    exit 2
    ;;
esac
case "$listen_port" in
  ''|*[!0-9]*)
    echo "vproxy: invalid listener port in VPROXY_BIND '$bind'" >&2
    exit 2
    ;;
esac
if [ "$listen_port" -lt 1 ] || [ "$listen_port" -gt 65535 ]; then
  echo "vproxy: listener port out of range in VPROXY_BIND '$bind'" >&2
  exit 2
fi

set -- run --bind "$bind"

if [ -n "${SUBNET:-}" ]; then
  set -- "$@" --cidr "$SUBNET"
fi
if [ -n "${VPROXY_CIDR_RANGE:-}" ]; then
  set -- "$@" --cidr-range "$VPROXY_CIDR_RANGE"
fi
if [ -n "${VPROXY_FALLBACK:-}" ]; then
  set -- "$@" --fallback "$VPROXY_FALLBACK"
fi

# An optional second listener can provide sticky leases. The username grammar
# and lease limits are implemented by vproxy itself; this wrapper only
# translates environment variables into CLI options.
sticky_bind="${VPROXY_STICKY_BIND:-}"
if [ -n "$sticky_bind" ]; then
  sticky_secret="${VPROXY_STICKY_SECRET:-}"
  if [ -z "$sticky_secret" ]; then
    echo "vproxy: VPROXY_STICKY_SECRET is required when VPROXY_STICKY_BIND is set" >&2
    exit 2
  fi

  set -- "$@" --sticky-bind "$sticky_bind"
  if [ -n "${VPROXY_STICKY_LIFETIME:-}" ]; then
    set -- "$@" --sticky-lifetime "$VPROXY_STICKY_LIFETIME"
  fi
  if [ -n "${VPROXY_STICKY_MAX_IPS:-}" ]; then
    set -- "$@" --sticky-max-ips "$VPROXY_STICKY_MAX_IPS"
  fi
  if [ -n "${VPROXY_STICKY_SEED:-}" ]; then
    set -- "$@" --sticky-seed "$VPROXY_STICKY_SEED"
  fi

  sticky_cert="${VPROXY_STICKY_TLS_CERT:-}"
  sticky_key="${VPROXY_STICKY_TLS_KEY:-}"
  if [ -n "$sticky_cert" ] || [ -n "$sticky_key" ]; then
    if [ -z "$sticky_cert" ] || [ -z "$sticky_key" ]; then
      echo "vproxy: VPROXY_STICKY_TLS_CERT and VPROXY_STICKY_TLS_KEY must be set together" >&2
      exit 2
    fi
    set -- "$@" --sticky-tls-cert "$sticky_cert" --sticky-tls-key "$sticky_key"
  fi
fi

set -- "$@" socks5

username="${VPROXY_USERNAME:-}"
password="${VPROXY_PASSWORD:-}"
if [ -n "$username" ] || [ -n "$password" ]; then
  if [ -z "$username" ] || [ -z "$password" ]; then
    echo "vproxy: VPROXY_USERNAME and VPROXY_PASSWORD must be set together" >&2
    exit 2
  fi
  set -- "$@" --username "$username" --password "$password"
fi

exec /bin/vproxy "$@"
