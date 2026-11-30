#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# (Re)creates the second conformance deployment (D4): same image, database, network, port and public origin every
# time. Extra arguments go to `docker run`, so a case can change one environment value (`-e NAME=value`) to model a
# configuration change. Reads NAME, IMG, DEP_NET (the network), DB_HOST, HOST_PORT, PUBLIC_URL and HOOK_TOKEN from the environment.
set -euo pipefail
: "${NAME:?}" "${IMG:?}" "${DEP_NET:?}" "${DB_HOST:?}" "${HOST_PORT:?}" "${PUBLIC_URL:?}" "${HOOK_TOKEN:?}"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --network "$DEP_NET" -p "$HOST_PORT:3000" \
  -e DATABASE_URL=postgres://witan:conf@"$DB_HOST":5432/witan \
  -e WITAN_PUBLIC_BASE_URL="$PUBLIC_URL" \
  -e WITAN_ENV=test \
  -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  "$@" \
  "$IMG" node dist/test-seam/main.js >/dev/null
