#!/usr/bin/env bash
set -euo pipefail

# Copy the SQLite state from an old Compose volume into the pinned support-data
# volume. Stop the stack first so the database is not changing during the copy.

old="${1:-}"
if [ -z "$old" ]; then
  echo "Usage: $0 <old-volume-name>" >&2
  echo >&2
  echo "Available volumes:" >&2
  docker volume ls --format '  {{.Name}}' >&2
  exit 2
fi

if ! docker volume inspect "$old" >/dev/null 2>&1; then
  echo "Volume not found: $old" >&2
  exit 1
fi

docker volume create support-data >/dev/null
docker run --rm \
  -v "$old":/from:ro \
  -v support-data:/to \
  alpine:3.20 \
  sh -c 'cp -a /from/. /to/'

echo "Copied $old -> support-data"
echo "Start the stack, then confirm the admin login still works:"
echo "  docker compose up -d"
