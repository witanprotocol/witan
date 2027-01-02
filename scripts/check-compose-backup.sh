#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# The backup and the way back of docs/operators.md ("Backups"), with the real image and the shipped compose file: set up an admin, `witan backup`, throw
# the database volume away, start only a new empty database, `witan load`, start the server, and check that the account and an intact audit log are back. Then the same
# with a damaged erasure log in the folder of the server.
# That a note opens again is tested in packages/server/test/cli/backup.test.ts; this check is about the image's tools, the folder and the commands.
# Uses its own project name, port and folders, so it never touches a developer's real stack.
set -euo pipefail
cd "$(dirname "$0")/../deploy/compose"

# Never a name from the environment: the operator docs have people export COMPOSE_PROJECT_NAME, and this script ends with `down -v`.
export COMPOSE_PROJECT_NAME="witan-backup-check"
WITAN_SECRETS_DIR="$(mktemp -d)"
WITAN_BACKUPS_DIR="$(mktemp -d)"
WITAN_ERASURE_LOG_DIR_HOST="$(mktemp -d)" # left as it is made: kek-init has to give it to the service user
chmod 0777 "$WITAN_BACKUPS_DIR" # on Linux the service user is not the user who runs this script
export WITAN_SECRETS_DIR WITAN_BACKUPS_DIR WITAN_ERASURE_LOG_DIR_HOST
export WITAN_PORT="${CHECK_PORT:-3104}"
export WITAN_PUBLIC_BASE_URL="http://localhost:${WITAN_PORT}"
DC="docker compose"

fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  $DC run --rm --no-deps -T --entrypoint sh backup -c 'rm -f /backups/*' >/dev/null 2>&1 || true
  $DC --profile '*' down -v >/dev/null 2>&1 || true
  rm -rf "$WITAN_SECRETS_DIR" "$WITAN_BACKUPS_DIR"
  rm -rf "$WITAN_ERASURE_LOG_DIR_HOST" 2>/dev/null || true # on Linux it belongs to the service user by now
}
trap cleanup EXIT
$DC --profile '*' down -v >/dev/null 2>&1 || true

$DC build witan kek-init
backup() { $DC run --rm --no-deps -T backup "$@"; }
# The operator's key pair, made with the library in the image so that the check needs no `age` on the host. The private key stays in a shell variable.
IDENTITY="$(backup node --input-type=module -e 'console.log(await (await import("/app/node_modules/age-encryption/dist/index.js")).generateIdentity())')"
WITAN_BACKUP_RECIPIENT="$(printf '%s' "$IDENTITY" | backup node --input-type=module -e 'import { readFileSync } from "node:fs"; console.log(await (await import("/app/node_modules/age-encryption/dist/index.js")).identityToRecipient(readFileSync(0, "utf8")))')"
export WITAN_BACKUP_RECIPIENT

$DC up -d --wait db witan
if $DC exec -T witan sh -c 'ls /backups || printenv WITAN_BACKUP_RECIPIENT' 2>/dev/null; then fail "the server has the backup folder or the backup key"; fi
printf 'correct horse battery staple' | $DC exec -T witan witan setup --admin backup-admin >/dev/null
backup || fail "witan backup failed"
items="$(backup sh -c 'ls /backups/witan-items-*.age')"
keyring="$(backup sh -c 'ls /backups/witan-keyring-*.age')"
backup sh -c 'test -f /backups/witan-erasure-log.jsonl' || fail "the erasure log is not in the backup folder"
if backup sh -c 'touch /erasure-log/x' 2>/dev/null; then fail "the backup service can write to the folder of the erasure log"; fi
if backup sh -c 'grep -l -e backup-admin -e PGDMP /backups/*'; then fail "a backup file is not sealed"; fi
# The clean-up runs in the same service, beside the running server.
backup witan maintain || fail "witan maintain failed"

# With the server and the database down, a run fails but still deletes a keyring file past its bound.
$DC stop witan db
expired="witan-keyring-20200101T000000Z-30d-00.age"
backup sh -c "touch /backups/$expired"
if backup; then fail "a backup without a database did not fail"; fi
if backup sh -c "ls /backups/$expired" 2>/dev/null; then fail "an expired keyring file outlived a run with the server down"; fi

$DC down -v
$DC up -d --wait db # the database only: a started server would set up a new deployment on the empty volume
if printf '%s\n' "$IDENTITY" | backup witan load --items "$items" --keyring "$keyring"; then fail "witan load did not ask for the erasure log"; fi
printf '%s\n' "$IDENTITY" | backup witan load --items "$items" --keyring "$keyring" --erasure-log /backups/witan-erasure-log.jsonl || fail "witan load failed"
$DC up -d --wait db witan
n=$($DC exec -T db psql -U witan -d witan -tA -c "select (select count(*) from users) || ':' || (select count(*) from account_records)")
[ "$n" = "1:1" ] || fail "the account is not back (users:records=$n)"
verdict="$($DC exec -T witan witan audit verify --json)" || fail "witan audit verify failed on the loaded backup"
[[ "$verdict" == *'"result":"intact"'* ]] || fail "the audit log of the loaded backup is not intact"

# The server's own erasure log is damaged, and there is no better copy. Nobody renames anything on the host: the server does it when the loss is on record.
own=/erasure-log/witan-erasure-log.jsonl
$DC down -v
$DC run --rm --no-deps -T witan sh -c "echo '{\"entry\":1' > $own"
$DC up -d --wait db
damaged() { printf '%s\n' "$IDENTITY" | backup witan load --items "$items" --keyring "$keyring" --erasure-log "$own" "$@"; }
if damaged; then fail "witan load took a damaged erasure log without a word about the loss"; fi
damaged --erasure-log-lost || fail "witan load with a stated loss failed"
$DC up -d --wait db witan
$DC exec -T witan sh -c 'grep -q "^{\"entry\":1$" /erasure-log/witan-erasure-log-replaced-*.jsonl' || fail "the server did not keep the damaged erasure log under another name"
$DC exec -T witan sh -c "grep -q '\"kind\":\"lost\"' $own" || fail "the server did not write a new erasure log"
echo "compose backup check: ok"
