#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Proves the compose database survives `down` and `up`: set up an admin, take the stack down
# (keeping volumes), bring it up again, and check the admin is still there. The directory is sealed (the name is no
# column any more), so the check counts the account row and its sealed record, and reads no name.
# Uses its own project name and port so it never touches a developer's real stack.
set -euo pipefail
cd "$(dirname "$0")/../deploy/compose"

# Never a name from the environment: the operator docs have people export COMPOSE_PROJECT_NAME, and this script ends with `down -v`.
export COMPOSE_PROJECT_NAME="witan-persist-check"
# Its own secrets folder, so the check never reads or replaces the key file of a real stack.
WITAN_SECRETS_DIR="$(mktemp -d)"
WITAN_ERASURE_LOG_DIR_HOST="$(mktemp -d)"
export WITAN_SECRETS_DIR WITAN_ERASURE_LOG_DIR_HOST
export WITAN_PORT="${CHECK_PORT:-3102}"
export WITAN_PUBLIC_BASE_URL="http://localhost:${WITAN_PORT}"
DC="docker compose"

cleanup() { $DC down -v >/dev/null 2>&1 || true; rm -rf "$WITAN_SECRETS_DIR"; rm -rf "$WITAN_ERASURE_LOG_DIR_HOST" 2>/dev/null || true; } # on Linux the last one belongs to the service user by now
trap cleanup EXIT
$DC down -v >/dev/null 2>&1 || true

$DC up -d --build --wait db witan
printf 'correct horse battery staple' | $DC exec -T witan node dist/cli/setup.js --admin persist-admin
$DC down
$DC up -d --wait db witan
n=$($DC exec -T db psql -U witan -d witan -tA -c "select (select count(*) from users) || ':' || (select count(*) from account_records)")
if [ "$n" != "1:1" ]; then
  echo "FAIL: admin missing after down and up (users:records=$n); the database volume is not persisting" >&2
  exit 1
fi
echo "compose persistence check: ok"
