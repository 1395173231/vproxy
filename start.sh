#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: Docker is required; install Docker Desktop or Docker Engine first." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "error: the Docker Compose v2 plugin is required (try: docker compose version)." >&2
  exit 1
fi

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example. Review VPROXY_BIND and SUBNET, then run this script again."
  exit 0
fi

# Validate interpolation before starting containers. This catches malformed
# values without changing host networking or kernel settings implicitly.
docker compose config --quiet
exec docker compose up -d --build "$@"
