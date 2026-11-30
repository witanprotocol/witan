#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Builds the TEST image (WITAN_TEST_SEAM=1), starts it with Postgres, runs the conformance suite against it.
set -euo pipefail
cd "$(dirname "$0")/.."
PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks

IMG=witan-conformance
NET=witan-conformance-net
PG=witan-conformance-db
APP=witan-conformance-app
PORT="${CONFORMANCE_PORT:-3100}"

# The harness host: a name the server container resolves to this machine. The harness listener (started by the
# run) is the one host the test build exempts from the SSRF guard; its CA is per run and trusted only for it.
HARNESS_HOST="${WITAN_TEST_HARNESS_HOST:-host.docker.internal}"
# TC-AUTH-014: a second name for the harness host (c2) and a name that resolves to a private address (c).
ALIAS_NAME="alias.conformance.test"
PRIVATE_NAME="internal.conformance.test"
HARNESS_DIR=""
HOOK_TOKEN="$(openssl rand -hex 24)"

cleanup() {
  docker rm -f "$APP" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  [ -z "$HARNESS_DIR" ] || rm -rf "$HARNESS_DIR"
}
trap cleanup EXIT
cleanup
HARNESS_DIR="$(mktemp -d)"
bash scripts/harness-ca.sh "$HARNESS_HOST" "$HARNESS_DIR" "$ALIAS_NAME"

docker build -q -f packages/server/Dockerfile --build-arg WITAN_TEST_SEAM=1 -t "$IMG" .
docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done

docker run -d --name "$APP" --network "$NET" -p "$PORT:3000" \
  -e DATABASE_URL=postgres://witan:conf@"$PG":5432/witan \
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" \
  -e WITAN_ENV=test \
  --add-host "host.docker.internal:host-gateway" \
  --add-host "$ALIAS_NAME:host-gateway" \
  --add-host "$PRIVATE_NAME:10.255.255.1" \
  -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" \
  -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")" \
  -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  "$IMG" node dist/test-seam/main.js >/dev/null

up=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/healthz")" = "200" ]; then up=1; break; fi
  sleep 2
done
if [ "$up" != 1 ]; then
  docker logs "$APP" >&2
  echo "test image did not become healthy" >&2
  exit 1
fi

WITAN_CONFORMANCE_URL="http://localhost:$PORT" \
  WITAN_CONFORMANCE_DB_CONTAINER="$PG" \
  WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" \
  WITAN_CONFORMANCE_HARNESS_DIR="$HARNESS_DIR" \
  WITAN_CONFORMANCE_REPO_ROOT="$PWD" \
  WITAN_CONFORMANCE_ALIAS_NAME="$ALIAS_NAME" \
  WITAN_CONFORMANCE_PRIVATE_NAME="$PRIVATE_NAME" \
  WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  pnpm --filter conformance run:local
