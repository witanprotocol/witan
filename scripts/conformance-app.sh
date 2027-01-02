#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# (Re)creates the main conformance deployment (D3): same image, database, networks, port and public origin every time.
# Extra arguments go to `docker run`, so a case can change one environment value (`-e NAME=value`) to model a
# configuration change (TC-AUTH-033). Reads its settings from the environment set by scripts/conformance-run.sh.
set -euo pipefail
: "${D3_NAME:?}" "${IMG:?}" "${D3_NET:?}" "${PORT:?}" "${ALIAS_NAME:?}" "${PRIVATE_NAME:?}" "${PEER_NAME:?}" "${PEER_IP:?}"
: "${HARNESS_HOST:?}" "${HARNESS_DIR:?}" "${HOOK_TOKEN:?}" "${PUBNET:?}" "${D3_KEY_DIR:?}" "${D3_KEYRING_URL:?}"
docker rm -f "$D3_NAME" >/dev/null 2>&1 || true
docker run -d --name "$D3_NAME" --network "$D3_NET" -p "$PORT:3000" \
  -e DATABASE_URL=postgres://witan:conf@db:5432/witan \
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" \
  -e WITAN_ENV=test -e WITAN_ERASURE_LOG_DIR=/tmp \
  -e WITAN_TRUSTED_PROXIES="${WITAN_TRUSTED_PROXIES:-172.16.0.0/12,192.168.0.0/16,127.0.0.0/8}" \
  -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" \
  -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
  -v "$D3_KEY_DIR:/run/secrets:ro" \
  -v "$HARNESS_DIR/operator-blocklist.txt:/run/operator-blocklist.txt:ro" -e WITAN_PASSWORD_BLOCKLIST_FILE=/run/operator-blocklist.txt \
  -e WITAN_KEYRING_DATABASE_URL="$D3_KEYRING_URL" \
  -e WITAN_LABELS='[{"name":"Internal","rank":1},{"name":"Confidential","rank":2}]' \
  --add-host "host.docker.internal:host-gateway" \
  --add-host "$ALIAS_NAME:host-gateway" \
  --add-host "$PRIVATE_NAME:10.255.255.1" \
  --add-host "$PEER_NAME:$PEER_IP" \
  -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" \
  -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")" \
  -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  "$@" \
  "$IMG" node dist/test-seam/main.js >/dev/null
# The peer network (a public address range the SSRF guard permits) is joined after start, as before.
docker network connect "$PUBNET" "$D3_NAME"
