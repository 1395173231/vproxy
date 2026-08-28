#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: CIDR route setup is supported on Linux hosts only." >&2
  exit 1
fi
if ! command -v ip >/dev/null 2>&1; then
  echo "error: the ip command (iproute2) is required." >&2
  exit 1
fi
if ! command -v sysctl >/dev/null 2>&1; then
  echo "error: the sysctl command is required." >&2
  exit 1
fi

# Read only SUBNET from .env; do not source the whole file as shell code.
subnet="${SUBNET:-}"
if [[ -z "$subnet" && -f .env ]]; then
  subnet="$(sed -n 's/^[[:space:]]*SUBNET[[:space:]]*=[[:space:]]*//p' .env \
    | sed 's/[[:space:]]*#.*//' \
    | head -n 1)"
  subnet="${subnet%"${subnet##*[![:space:]]}"}"
fi

if [[ -z "$subnet" ]]; then
  echo "error: set SUBNET in .env (or export it) before configuring a route." >&2
  exit 1
fi
if [[ "$subnet" == *[[:space:]]* ]]; then
  echo "error: SUBNET must be a single CIDR without whitespace: $subnet" >&2
  exit 1
fi

if (( EUID == 0 )); then
  SUDO=()
elif command -v sudo >/dev/null 2>&1; then
  SUDO=(sudo)
else
  echo "error: run as root or install sudo to configure host networking." >&2
  exit 1
fi

if [[ "$subnet" == *:* ]]; then
  "${SUDO[@]}" sysctl -w net.ipv6.ip_nonlocal_bind=1
  "${SUDO[@]}" sysctl -w net.ipv6.conf.all.disable_ipv6=0
  "${SUDO[@]}" ip -6 route replace local "$subnet" dev lo
else
  "${SUDO[@]}" ip -4 route replace local "$subnet" dev lo
fi

echo "Configured local route for $subnet. You can now run: bash ./start.sh"
