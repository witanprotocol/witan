#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Builds the TEST image (WITAN_TEST_SEAM=1), starts it with Postgres, runs the conformance suite against it.
set -euo pipefail
cd "$(dirname "$0")/.."
# One run per host: the container, network and port names below are fixed.
source scripts/lib-lock.sh
acquire_lock conformance
PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks

IMG=witan-conformance
NET=witan-conformance-net
# D4 and its database live on their own network: both databases are reached as `db` (TC-AUTH-033).
NET2=witan-conformance-net2
PG=witan-conformance-db
APP=witan-conformance-app
PORT="${CONFORMANCE_PORT:-3100}"
# A second, fresh deployment (its own database), for TC-AUTH-033 (two deployments differ).
PG2=witan-conformance-db2
APP2=witan-conformance-app2
PORT2="$((PORT + 10))"

# The harness host: a name the server container resolves to this machine. The harness listener (started by the
# run) is the one host the test build exempts from the SSRF guard; its CA is per run and trusted only for it.
HARNESS_HOST="${WITAN_TEST_HARNESS_HOST:-host.docker.internal}"
# TC-AUTH-014: a second name for the harness host (c2) and a name that resolves to a private address (c).
ALIAS_NAME="alias.conformance.test"
PRIVATE_NAME="internal.conformance.test"
# TC-AUTH-014 (e): a peer host on an address the SSRF guard permits (TEST-NET-2), counting connections made to it.
# (The release image check uses TEST-NET-3, so the two never share a subnet.)
PEER=witan-conformance-peer
PUBNET=witan-conformance-pub
PEER_IP=198.51.100.10
PEER_NAME="peer.conformance.test"
PEER_PORT=8444
PEER_STATS_PORT="$((PORT + 20))"
HARNESS_DIR=""
HOOK_TOKEN="$(openssl rand -hex 24)"

cleanup() {
  docker rm -f "$APP" "$PG" "$APP2" "$PG2" "$PEER" >/dev/null 2>&1 || true
  docker network rm "$NET" "$NET2" "$PUBNET" >/dev/null 2>&1 || true
  [ -z "$HARNESS_DIR" ] || rm -rf "$HARNESS_DIR"
}
on_exit() {
  cleanup
  release_lock
}
trap on_exit EXIT
cleanup
HARNESS_DIR="$(mktemp -d)"
# The harness leaf also names the peer: the peer serves TLS with it, a certificate signed by the harness CA for a host
# other than the harness host (TC-AUTH-014 (c3)). The server must not trust the CA for that host.
bash scripts/harness-ca.sh "$HARNESS_HOST" "$HARNESS_DIR" "$ALIAS_NAME" "$PEER_NAME"
# The peer container runs as another user; only the leaf (not the CA key) is made readable to it.
chmod a+rx "$HARNESS_DIR"
chmod a+r "$HARNESS_DIR/leaf.pem" "$HARNESS_DIR/leaf.key"

docker build -q -f packages/server/Dockerfile --build-arg WITAN_TEST_SEAM=1 -t "$IMG" .
docker network create "$NET" >/dev/null
docker network create "$NET2" >/dev/null
docker run -d --name "$PG" --network "$NET" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done

docker run -d --name "$PG2" --network "$NET2" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG2" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
# D3 and D4 get the identical DATABASE_URL (same host name, same database name, different containers) and the
# same public origin: nothing in the configuration tells them apart. D4 uses the same configured public origin as D3 (it is reached on another host port); the script is also what the
# TC-AUTH-033 case calls to recreate D4 with one environment value changed.
export NAME="$APP2" IMG DEP_NET="$NET2" DB_HOST=db HOST_PORT="$PORT2" PUBLIC_URL="http://localhost:$PORT" HOOK_TOKEN
bash scripts/conformance-deployment.sh

docker run -d --name "$APP" --network "$NET" -p "$PORT:3000" \
  -e DATABASE_URL=postgres://witan:conf@db:5432/witan \
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" \
  -e WITAN_ENV=test \
  --add-host "host.docker.internal:host-gateway" \
  --add-host "$ALIAS_NAME:host-gateway" \
  --add-host "$PRIVATE_NAME:10.255.255.1" \
  --add-host "$PEER_NAME:$PEER_IP" \
  -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" \
  -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")" \
  -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  "$IMG" node dist/test-seam/main.js >/dev/null

docker network create --subnet 198.51.100.0/24 "$PUBNET" >/dev/null
docker run -d --name "$PEER" --network "$PUBNET" --ip "$PEER_IP" -p "127.0.0.1:$PEER_STATS_PORT:8445" \
  -v "$PWD/scripts/conformance-peer.mjs:/peer.mjs:ro" -v "$HARNESS_DIR/leaf.pem:/peer-cert.pem:ro" -v "$HARNESS_DIR/leaf.key:/peer-key.pem:ro" \
  -e "PEER_PORT=$PEER_PORT" -e PEER_CERT=/peer-cert.pem -e PEER_KEY=/peer-key.pem --entrypoint node "$IMG" /peer.mjs >/dev/null
docker network connect "$PUBNET" "$APP"

up=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/healthz")" = "200" ]; then up=1; break; fi
  sleep 2
done
if [ "$up" != 1 ]; then
  docker logs "$APP" >&2; docker inspect -f "{{json .NetworkSettings.Networks}}" "$APP" "$PG" "$APP2" "$PG2" >&2
  echo "test image did not become healthy" >&2
  exit 1
fi
up2=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT2/healthz")" = "200" ]; then up2=1; break; fi
  sleep 2
done
if [ "$up2" != 1 ]; then
  docker logs "$APP2" >&2
  echo "second deployment did not become healthy" >&2
  exit 1
fi

HARNESS_ADDR="$(docker exec "$APP" getent hosts "$HARNESS_HOST" | awk '{print $1; exit}')"
case "$HARNESS_ADDR" in *[!0-9.]*|"") echo "could not resolve $HARNESS_HOST inside the app container (IPv4 needed): '$HARNESS_ADDR'" >&2; exit 1 ;; esac

WITAN_CONFORMANCE_URL="http://localhost:$PORT" \
  WITAN_CONFORMANCE_HARNESS_ADDR="$HARNESS_ADDR" \
  WITAN_CONFORMANCE_URL_D2="http://localhost:$PORT2" \
  WITAN_CONFORMANCE_APP_CONTAINER="$APP" \
  WITAN_CONFORMANCE_D4_CONTAINER="$APP2" \
  WITAN_CONFORMANCE_DB_CONTAINER="$PG" \
  WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" \
  WITAN_CONFORMANCE_HARNESS_DIR="$HARNESS_DIR" \
  WITAN_CONFORMANCE_REPO_ROOT="$PWD" \
  WITAN_CONFORMANCE_ALIAS_NAME="$ALIAS_NAME" \
  WITAN_CONFORMANCE_PRIVATE_NAME="$PRIVATE_NAME" \
  WITAN_CONFORMANCE_PEER_ADDR="$PEER_NAME:$PEER_PORT" \
  WITAN_CONFORMANCE_PEER_STATS="http://127.0.0.1:$PEER_STATS_PORT" \
  WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  pnpm --filter conformance run:local
