#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Builds the release image (no WITAN_TEST_SEAM) and proves the test seam is not in it:
# no "__test" string in its JS, no dist/test-seam, and the /__test routes answer 404 at runtime
# even when WITAN_ENV=test is set.
set -euo pipefail
cd "$(dirname "$0")/.."

PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks
IMG=witan-release-check
NET=witan-release-check-net
PG=witan-release-check-db
APP=witan-release-check-app
PORT="${CHECK_PORT:-3101}"

cleanup() {
  docker rm -f "$APP" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker build -q -f packages/server/Dockerfile -t "$IMG" .

# Static check: no seam, no sources and no tests anywhere in the image filesystem (not only /app/dist).
# Third-party packages under node_modules are not ours to police, so they are excluded.
if docker run --rm --entrypoint sh "$IMG" -c 'grep -rIl "__test" /app --exclude-dir=node_modules | grep .'; then
  echo "FAIL: the string __test appears in the release image's own files" >&2
  exit 1
fi
found="$(docker run --rm --user root --entrypoint sh "$IMG" -c \
  'find / -xdev \( -path /proc -o -path /sys -o -path /app/node_modules -o -path /usr/local/lib/node_modules \) -prune -o \
     \( -name "*test-seam*" -o -name "*.test.ts" -o -name "__test*" \) -print')"
if [ -n "$found" ]; then
  echo "FAIL: seam or test files exist in the release image:" >&2
  echo "$found" >&2
  exit 1
fi
if docker run --rm --entrypoint sh "$IMG" -c 'test -e /app/src || test -e /app/test'; then
  echo "FAIL: /app/src or /app/test exists in the release image" >&2
  exit 1
fi

# Runtime check: boot the image and probe the routes.
docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=check -e POSTGRES_DB=witan \
  "$PG_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done

docker run -d --name "$APP" --network "$NET" -p "$PORT:3000" \
  -e DATABASE_URL=postgres://witan:check@"$PG":5432/witan \
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" \
  -e WITAN_ENV=test \
  "$IMG" >/dev/null

up=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/healthz")" = "200" ]; then up=1; break; fi
  sleep 2
done
if [ "$up" != 1 ]; then
  docker logs "$APP" >&2
  echo "FAIL: release image did not become healthy" >&2
  exit 1
fi

for route in seed-directory clock; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "http://localhost:$PORT/__test/$route")"
  if [ "$code" != "404" ]; then
    echo "FAIL: POST /__test/$route answered $code, expected 404" >&2
    exit 1
  fi
done
echo "release image check: ok"
