#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# The key file and the compose safety settings (ruling #133, REQ-CRYPT-119 item 5, REQ-CRYPT-118 item 2):
#  - a clean `up` creates the key file once, as a regular file, and a second `up` reuses it;
#  - deleting the file after setup makes `kek-init` refuse instead of creating a new one;
#  - `kek-init` with the database unreachable stops with an error and creates nothing;
#  - a volume from before slice 2a (an org row, no org key, no key file) is not upgraded: the server refuses to start, names `witan restore`, and writes no org key or key log row;
#  - Postgres logs no statement text and archives no write-ahead log.
# Uses its own project name, port and secrets folder, so it never touches a developer's real stack or key file.
set -euo pipefail
cd "$(dirname "$0")/../deploy/compose"

# Never a name from the environment: the operator docs have people export COMPOSE_PROJECT_NAME, and this script ends with `down -v`.
export COMPOSE_PROJECT_NAME="witan-keys-check"
export WITAN_PORT="${CHECK_PORT:-3103}"
export WITAN_PUBLIC_BASE_URL="http://localhost:${WITAN_PORT}"
WITAN_SECRETS_DIR="$(mktemp -d)"
WITAN_ERASURE_LOG_DIR_HOST="$(mktemp -d)"
export WITAN_SECRETS_DIR WITAN_ERASURE_LOG_DIR_HOST
KEY="$WITAN_SECRETS_DIR/witan-kek"
DC="docker compose"

fail() { echo "FAIL: $*" >&2; exit 1; }
# Removes the key file through the container's own view of the folder. On macOS file sharing a host-side removal can leave a stale
# directory entry that `lstat` still answers inside the container, which would make this script test the cache and not kek-init.
in_secrets() { $DC run --rm --no-deps --entrypoint sh kek-init -c "$1" >/dev/null 2>&1; }
remove_key() { in_secrets 'rm -f /secrets/witan-kek'; }
# The key file is 0400 and owned by the service uid, so on Linux the host user cannot read it (the documented backup needs sudo). Every read, copy
# and comparison of it therefore happens inside the kek-init container (root with CHOWN, DAC_OVERRIDE and FOWNER), which also keeps the owner and
# the mode when the backup is put back.
backup_key() { in_secrets 'cp -p /secrets/witan-kek /secrets/backup' || fail "could not copy the key file"; }
restore_key() { in_secrets 'cp -p /secrets/backup /secrets/witan-kek' || fail "could not put the key file back"; }
cleanup() { $DC down -v >/dev/null 2>&1 || true; rm -rf "$WITAN_SECRETS_DIR"; rm -rf "$WITAN_ERASURE_LOG_DIR_HOST" 2>/dev/null || true; } # on Linux the last one belongs to the service user by now
trap cleanup EXIT
$DC down -v >/dev/null 2>&1 || true

# 1. A clean checkout: the first `up` creates the key file; it is a regular file, not a directory.
$DC up -d --build --wait db witan
[ -f "$KEY" ] || fail "the key path is not a regular file"
[ ! -d "$KEY" ] || fail "the key path is a directory"
inode_before=$(ls -i "$KEY" | awk '{print $1}')
backup_key

# 2. Setup, then a second `up` reuses the file.
printf 'correct horse battery staple' | $DC exec -T witan node dist/cli/setup.js --admin keys-admin >/dev/null
$DC down
$DC up -d --wait db witan
[ "$(ls -i "$KEY" | awk '{print $1}')" = "$inode_before" ] || fail "the second up replaced the key file"
in_secrets 'cmp -s /secrets/witan-kek /secrets/backup' || fail "the key file changed between starts"

# 3. The Postgres settings: no statement text in the log, no write-ahead log archive.
[ "$($DC exec -T db psql -U witan -d witan -tA -c 'show archive_mode')" = "off" ] || fail "archive_mode is not off"
[ "$($DC exec -T db psql -U witan -d witan -tA -c 'show log_statement')" = "none" ] || fail "log_statement is not none"
[ "$($DC exec -T db psql -U witan -d witan -tA -c 'show log_error_verbosity')" = "terse" ] || fail "log_error_verbosity is not terse"

# 4. Deleting the file after setup: kek-init refuses and creates nothing.
$DC down
remove_key
$DC up -d --wait db
if out=$($DC run --rm --no-deps kek-init 2>&1); then fail "kek-init created a key for a brain that already has one"; fi
[[ "$out" == *"this brain already has a key"* ]] || fail "kek-init did not say to restore the key file"
[ ! -e "$KEY" ] || fail "kek-init created a file although the keyring holds an org key"
restore_key

# 5. The database unreachable: kek-init stops with an error and creates nothing.
remove_key
if out=$($DC run --rm --no-deps -e WITAN_KEYRING_DATABASE_URL=postgres://witan:x@db:1/witan_keyring kek-init 2>&1); then fail "kek-init created a key with the database unreachable"; fi
[[ "$out" == *"created nothing"* ]] || fail "kek-init did not say it created nothing"
[ ! -e "$KEY" ] || fail "kek-init created a file with the database unreachable"
restore_key

# 6. A volume from before slice 2a (item store migrated and an org row, but no org key and no key file) is not upgraded: the start refuses, names
#    `witan restore`, and writes nothing. The server cannot tell a volume that never had a keyring from one whose keyring was removed.
$DC down -v
remove_key
$DC up -d --wait db
$DC run --rm --no-deps --entrypoint node \
  -e DATABASE_URL="postgres://witan:${POSTGRES_PASSWORD:-witan-local-dev}@db:5432/witan" \
  -e WITAN_KEYRING_DATABASE_URL="postgres://witan:${POSTGRES_PASSWORD:-witan-local-dev}@db:5432/witan_keyring" \
  -e WITAN_PUBLIC_BASE_URL="$WITAN_PUBLIC_BASE_URL" kek-init \
  --input-type=module -e "import { runItemMigrations } from './dist/db/migrate.js'; import { loadConfig } from './dist/config.js'; await runItemMigrations(loadConfig(process.env));"
$DC exec -T db psql -U witan -d witan -c "insert into org (singleton, org_id) values (true, 'org_upgrade')" >/dev/null
if out=$($DC up -d --wait witan 2>&1); then fail "the start went on over a volume from before slice 2a"; fi
logs="$out $($DC logs kek-init witan 2>&1 || true)"
[[ "$logs" == *"witan restore"* ]] || fail "the refusal does not name witan restore"
if [ "$($DC exec -T db psql -U witan -d postgres -tA -c "select count(*) from pg_database where datname = 'witan_keyring'")" = "1" ]; then
  [ "$($DC exec -T db psql -U witan -d witan_keyring -tA -c 'select count(*) from org_keys')" = "0" ] || fail "the refusal wrote an org key"
  [ "$($DC exec -T db psql -U witan -d witan_keyring -tA -c "select count(*) from key_log where event = 'created'")" = "0" ] || fail "the refusal wrote a creation to the key log"
fi
# Not asserted: the key file. `kek-init` runs first and creates one when the keyring holds no org key; it does not look at the item store, so the file
# exists after this refusal (open question, see the BP-27 report). The refusal itself wrote no org key and no key log row (above).

echo "compose key check: ok"
