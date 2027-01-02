#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Process control for the conformance adapter (TC-CRYPT-026 and the TC-CRYPT-017 crash run). Prints one JSON object
# {"listening": bool, "exitCode"?: number, "output": string} on stdout.
#   conformance-restart.sh start <keyfile> <keyring>   recreate the main deployment (D3) in the given state
#   conformance-restart.sh prepare-other                load a copy of D2's keyring into witan_keyring_other
#   conformance-restart.sh kill                        SIGKILL the server and its database at once, start both again
#   conformance-restart.sh stop                        stop the server only (storage access with the server stopped, TC-CRYPT-033); `start correct correct` brings it back
# <keyfile>: correct | removed | foreign | wrong-first-word | short-secret | second-line | bad-character | group-writable
# <keyring>: correct | empty | other-deployment
# Reads the environment scripts/conformance-run.sh exports (D3_NAME, WITAN_CONFORMANCE_KEY_DIR, ...).
set -uo pipefail
cd "$(dirname "$0")/.."
: "${D3_NAME:?}" "${WITAN_CONFORMANCE_KEY_DIR:?}" "${WITAN_CONFORMANCE_DB_CONTAINER:?}" "${PORT:?}"
APP="$D3_NAME"
PG="$WITAN_CONFORMANCE_DB_CONTAINER"
# WITAN_RESTART_TARGET=d7: act on D7 (TC-LEAK-080 b). Only `start correct correct` is supported there.
if [ "${WITAN_RESTART_TARGET:-}" = d7 ]; then
  : "${D7_NAME:?}" "${D7_NET:?}" "${D7_PORT:?}" "${D7_KEY_FILE:?}" "${WITAN_CONFORMANCE_D7_DB_CONTAINER:?}"
  APP="$D7_NAME"
  PG="$WITAN_CONFORMANCE_D7_DB_CONTAINER"
  PORT="$D7_PORT"
  if [ "${1:-}" != start ] || [ "${2:-correct}" != correct ] || [ "${3:-correct}" != correct ]; then
    emit() { python3 -c 'import json,sys; print(json.dumps({"listening":False,"exitCode":2,"output":sys.argv[1]}))' "$1"; }
    emit "D7 supports only: start correct correct"
    exit 0
  fi
fi
# WITAN_RESTART_TARGET=d8: the audit log deployment (TC-AUD, TC-CRYPT-013). Its own commands, all printing one JSON object like the rest:
#   stop                         stop the server container (storage can then be changed)
#   start                        recreate the server container and wait for it
#   kill                         SIGKILL the server container and start it again
#   snapshot <name>              dump the item store and the keyring (the "copy of the intact log", and the backup of TC-AUD-005)
#   rollback <name>              stop the server, put the snapshot back into both databases, start the server
#   reset <name>                 the same, and leave the server stopped
#   oneshot <command...>         run a command of the image against the storage and key file (raw output and exit code), for a stopped server
#   restore <name> <backup-time> stop the server, put the snapshot back, run `restore.js --backup-time <time>` on it (the server stays stopped), print its
#                                exit code and output; the caller starts the server
#   load-split <item snap> <keyring snap>   load the item store from one snapshot and the keyring from another (server stays stopped)
#   start-logged                 as start, with the folder of TC-CRYPT-044 in the container: the server keeps its erasure log in $D8_ERASURE_DIR/log
#   oneshot-logged <command...>  as oneshot, with that folder, and $D8_ERASURE_DIR/backups as the backup folder; WITAN_BACKUP_RECIPIENT is passed on
if [ "${WITAN_RESTART_TARGET:-}" = d8 ]; then
  : "${D8_NAME:?}" "${D8_NET:?}" "${D8_PORT:?}" "${D8_KEY_FILE:?}" "${WITAN_CONFORMANCE_D8_DB_CONTAINER:?}" "${IMG:?}" "${D8_ERASURE_DIR:?}"
  APP="$D8_NAME"
  PG="$WITAN_CONFORMANCE_D8_DB_CONTAINER"
  PORT="$D8_PORT"
  emit8() { python3 -c 'import json,sys; l=sys.argv[1]=="true"; c=sys.argv[2]; o={"listening":l,"output":sys.argv[3]}; o.update({"exitCode":int(c)} if c else {}); print(json.dumps(o))' "$1" "$2" "$3"; }
  wait8() {
    for _ in $(seq 1 45); do
      state="$(docker inspect -f '{{.State.Status}}' "$APP" 2>/dev/null || echo gone)"
      if [ "$state" = exited ] || [ "$state" = gone ]; then return 1; fi
      if curl -s -o /dev/null --max-time 2 "http://localhost:$PORT/healthz"; then return 0; fi
      sleep 1
    done
    return 2
  }
  report8() {
    wait8
    rc=$?
    out="$(docker logs "$APP" 2>&1 | tail -c 20000)"
    if [ "$rc" = 0 ]; then emit8 true "" "$out"; else emit8 false "$(docker inspect -f '{{.State.ExitCode}}' "$APP" 2>/dev/null || true)" "$out"; fi
  }
  start8() { NAME="$APP" DEP_NET="$D8_NET" HOST_PORT="$PORT" PUBLIC_URL="http://localhost:$PORT" KEY_FILE_HOST="$D8_KEY_FILE" bash scripts/conformance-deployment.sh "$@" >/dev/null 2>&1; }
  LOGGED=(-v "$D8_ERASURE_DIR:/conf-erasure" -e WITAN_ERASURE_LOG_DIR=/conf-erasure/log)
  # Puts a snapshot back ($1 for the item store, $2 for the keyring when it is another one): the server is stopped, both databases are dropped (no connection
  # can be left) and loaded from the dumps.
  load8() {
    docker stop -t 5 "$APP" >/dev/null 2>&1 || true
    for pair in "witan:$1" "witan_keyring:${2:-$1}"; do
      db="${pair%%:*}"; dump="/tmp/snap-${pair#*:}-$db.dump"
      docker exec "$PG" test -f "$dump" || return 1
      docker exec "$PG" dropdb -U witan --force --if-exists "$db" || return 1
      docker exec "$PG" createdb -U witan "$db" || return 1
      docker exec "$PG" pg_restore -U witan -d "$db" --no-owner "$dump" >/dev/null 2>&1 || return 1
    done
  }
  case "${1:-}" in
  stop) docker stop -t 5 "$APP" >/dev/null 2>&1; emit8 false "" "stopped" ;;
  start) start8; report8 ;;
  start-logged) start8 "${LOGGED[@]}"; report8 ;;
  load-split) load8 "$2" "$3" || { emit8 false 2 "loading the backups failed"; exit 0; }; emit8 false "" "loaded $2 and $3" ;;
  kill) docker kill "$APP" >/dev/null 2>&1; start8; report8 ;;
  snapshot)
    for db in witan witan_keyring; do docker exec "$PG" pg_dump -U witan -Fc -d "$db" -f "/tmp/snap-$2-$db.dump" || { emit8 false 2 "snapshot failed"; exit 0; }; done
    emit8 true "" "snapshot $2" ;;
  rollback)
    load8 "$2" || { emit8 false 2 "rollback failed"; exit 0; }
    start8; report8 ;;
  reset) # like rollback, but the server stays stopped: the caller changes storage and then starts it
    load8 "$2" || { emit8 false 2 "reset failed"; exit 0; }
    emit8 false "" "reset to $2" ;;
  restore)
    load8 "$2" || { emit8 false 2 "restore: loading the backup failed"; exit 0; }
    out="$(docker run --rm --network "$D8_NET" --user node \
      -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
      -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
      -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" -e WITAN_ENV=test -v "$D8_KEY_FILE:/run/secrets/witan_kek:ro" \
      "$IMG" node dist/cli/restore.js --backup-time "$3" --erasure-log-lost 2>&1)"
    code=$?
    emit8 false "$code" "$out" ;;
  oneshot | oneshot-logged) # a command of the image run once against the deployment's storage and key file, for when the server container is stopped; raw output, its exit code
    more=()
    [ "$1" = oneshot ] || more=("${LOGGED[@]}" -e WITAN_BACKUP_DIR=/conf-erasure/backups -e WITAN_BACKUP_RECIPIENT="${WITAN_BACKUP_RECIPIENT:-}")
    shift
    docker run --rm -i --network "$D8_NET" --user node \
      -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
      -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
      -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" -e WITAN_ENV=test -v "$D8_KEY_FILE:/run/secrets/witan_kek:ro" \
      ${more[@]+"${more[@]}"} "$IMG" "$@"
    exit $? ;;
  *) emit8 false 2 "usage (d8): stop | start | kill | snapshot <name> | rollback <name> | reset <name> | restore <name> <backup-time> | load-split <item> <keyring> | start-logged | oneshot <command...> | oneshot-logged <command...>" ;;
  esac
  exit 0
fi
# WITAN_RESTART_TARGET=d10: the passkey upgrade deployment (TC-CRYPT-040), D9's twin. Its own containers, network, port, key file and snapshots are put in
# D9's names and the d9 commands below act on them; `start2b` starts D10's earlier image, the slice 2c release (IMG_2C).
if [ "${WITAN_RESTART_TARGET:-}" = d10 ]; then
  D9_NAME="${D10_NAME:?}"
  D9_NET="${D10_NET:?}"
  D9_PORT="${D10_PORT:?}"
  D9_KEY_FILE="${D10_KEY_FILE:?}"
  D9_SNAP_DIR="${D10_SNAP_DIR:?}"
  WITAN_CONFORMANCE_D9_DB_CONTAINER="${WITAN_CONFORMANCE_D10_DB_CONTAINER:?}"
  IMG_2B="${IMG_2C:?}"
  WITAN_RESTART_TARGET=d9
fi
# WITAN_RESTART_TARGET=d9: the upgrade deployment (TC-CRYPT-035). Its store is set up and used with the image of the earlier release (IMG_2B, built from the merge
# commit of slice 2b) and then started with this release's image (IMG). Same JSON output as d8. Commands:
#   stop | kill | snapshot <name> | rollback <name> | reset <name>   as for d8, except that a snapshot is a FILE-LEVEL copy of the stopped cluster (planner statistics, dead tuples and free
#                                space survive, as in a used earlier-release volume; Cass B2, decision D2 option A), plus a logical dump of each database for `load-split`; reset leaves the server stopped
#   start [<fault> [removed]]    start this release's image; <fault> is `point` or `point:k` (the test-mode start-up fault point, exit mode) or `-`; `removed` mounts no key file
#   start-nowait                 create this release's container and return at once (the caller watches whether a listener answers before the upgrade has finished)
#   start2b                      start the image of the earlier release on the same storage
#   load-split <item snap> <keyring snap>   load the item store from one snapshot and the keyring from another (server stays stopped)
#   restore-run <backup-time>    run the restore command on the storage as it is
#   oneshot <command...>         a command of this release's image against the storage, for a stopped server
if [ "${WITAN_RESTART_TARGET:-}" = d9 ]; then
  : "${D9_NAME:?}" "${D9_NET:?}" "${D9_PORT:?}" "${D9_KEY_FILE:?}" "${WITAN_CONFORMANCE_D9_DB_CONTAINER:?}" "${IMG:?}" "${IMG_2B:?}" "${HOOK_TOKEN:?}" "${D9_SNAP_DIR:?}" "${PG_IMAGE:?}"
  APP="$D9_NAME"
  PG="$WITAN_CONFORMANCE_D9_DB_CONTAINER"
  PORT="$D9_PORT"
  emit9() { python3 -c 'import json,sys; l=sys.argv[1]=="true"; c=sys.argv[2]; o={"listening":l,"output":sys.argv[3]}; o.update({"exitCode":int(c)} if c else {}); print(json.dumps(o))' "$1" "$2" "$3"; }
  wait9() {
    for _ in $(seq 1 90); do
      state="$(docker inspect -f '{{.State.Status}}' "$APP" 2>/dev/null || echo gone)"
      if [ "$state" = exited ] || [ "$state" = gone ]; then return 1; fi
      if curl -s -o /dev/null --max-time 2 "http://localhost:$PORT/healthz"; then return 0; fi
      sleep 1
    done
    return 2
  }
  report9() {
    wait9
    rc=$?
    out="$(docker logs "$APP" 2>&1 | tail -c 20000)"
    if [ "$rc" = 0 ]; then emit9 true "" "$out"; else emit9 false "$(docker inspect -f '{{.State.ExitCode}}' "$APP" 2>/dev/null || true)" "$out"; fi
  }
  # (Re)creates the server container: $1 image, $2 fault (point[:k] or -), $3 key (mounted or removed).
  run9() {
    docker rm -f "$APP" >/dev/null 2>&1 || true
    local keyarg=(-v "$D9_KEY_FILE:/run/secrets/witan_kek:ro") faultarg=()
    [ "${3:-}" = removed ] && keyarg=()
    [ -n "${2:-}" ] && [ "$2" != - ] && faultarg=(-e "WITAN_TEST_FAULT=$2")
    docker run -d --name "$APP" --network "$D9_NET" -p "$PORT:3000" \
      -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" -e WITAN_ENV=test -e WITAN_ERASURE_LOG_DIR=/tmp \
      -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
      -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
      -e WITAN_TRUSTED_PROXIES="${WITAN_TRUSTED_PROXIES:-172.16.0.0/12,192.168.0.0/16,127.0.0.0/8}" \
      "${keyarg[@]}" "${faultarg[@]}" "$1" node dist/test-seam/main.js >/dev/null
  }
  pgready9() { for _ in $(seq 1 60); do docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d postgres >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
  # A file-level copy of the whole cluster directory of the stopped database container into $D9_SNAP_DIR/<name>, and back.
  copy9() { # $1 "to" or "from", $2 name
    docker stop -t 30 "$PG" >/dev/null 2>&1 || return 1
    if [ "$1" = to ]; then
      docker run --rm --volumes-from "$PG" -v "$D9_SNAP_DIR:/snap" "$PG_IMAGE" sh -c "rm -rf /snap/$2 && mkdir -p /snap/$2 && cp -a /var/lib/postgresql/. /snap/$2/" || { docker start "$PG" >/dev/null; return 1; }
    else
      docker run --rm --volumes-from "$PG" -v "$D9_SNAP_DIR:/snap" "$PG_IMAGE" sh -c "test -d /snap/$2 && find /var/lib/postgresql -mindepth 1 -delete && cp -a /snap/$2/. /var/lib/postgresql/" || { docker start "$PG" >/dev/null; return 1; }
    fi
    docker start "$PG" >/dev/null && pgready9
  }
  load9() { # $1 snapshot: the whole cluster comes back from the file-level copy
    docker stop -t 5 "$APP" >/dev/null 2>&1 || true
    copy9 from "$1"
  }
  loadsplit9() { # $1 item snapshot, $2 keyring snapshot: logical dumps, one database from each
    docker stop -t 5 "$APP" >/dev/null 2>&1 || true
    for pair in "witan:$1" "witan_keyring:$2"; do
      db="${pair%%:*}"; dump="/tmp/snap-${pair#*:}-$db.dump"
      docker exec "$PG" test -f "$dump" || return 1
      docker exec "$PG" dropdb -U witan --force --if-exists "$db" || return 1
      docker exec "$PG" createdb -U witan "$db" || return 1
      docker exec "$PG" pg_restore -U witan -d "$db" --no-owner "$dump" >/dev/null 2>&1 || return 1
    done
  }
  case "${1:-}" in
  stop) docker stop -t 5 "$APP" >/dev/null 2>&1; emit9 false "" "stopped" ;;
  start) run9 "$IMG" "${2:--}" "${3:-}"; report9 ;;
  start-nowait) run9 "$IMG" - ""; emit9 false "" "created" ;;
  start2b) run9 "$IMG_2B" - ""; report9 ;;
  kill) docker kill "$APP" >/dev/null 2>&1; run9 "$IMG" - ""; report9 ;;
  snapshot)
    docker stop -t 5 "$APP" >/dev/null 2>&1 || true
    for db in witan witan_keyring; do docker exec "$PG" pg_dump -U witan -Fc -d "$db" -f "/tmp/snap-$2-$db.dump" || { emit9 false 2 "snapshot failed"; exit 0; }; done
    copy9 to "$2" || { emit9 false 2 "snapshot failed"; exit 0; }
    emit9 true "" "snapshot $2" ;;
  rollback) load9 "$2" || { emit9 false 2 "rollback failed"; exit 0; }; run9 "$IMG" - ""; report9 ;;
  reset) load9 "$2" || { emit9 false 2 "reset failed"; exit 0; }; emit9 false "" "reset to $2" ;;
  load-split) loadsplit9 "$2" "$3" || { emit9 false 2 "loading the backups failed"; exit 0; }; emit9 false "" "loaded $2 and $3" ;;
  restore-run)
    out="$(docker run --rm --network "$D9_NET" --user node \
      -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
      -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
      -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" -e WITAN_ENV=test -v "$D9_KEY_FILE:/run/secrets/witan_kek:ro" \
      "$IMG" node dist/cli/restore.js --backup-time "$2" --erasure-log-lost 2>&1)"
    code=$?
    emit9 false "$code" "$out" ;;
  oneshot)
    shift
    docker run --rm -i --network "$D9_NET" --user node \
      -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
      -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" \
      -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" -e WITAN_ENV=test -v "$D9_KEY_FILE:/run/secrets/witan_kek:ro" \
      "$IMG" "$@"
    exit $? ;;
  *) emit9 false 2 "usage (d9): stop | start [fault [removed]] | start-nowait | start2b | kill | snapshot <name> | rollback <name> | reset <name> | load-split <item> <keyring> | restore-run <time> | oneshot <command...>" ;;
  esac
  exit 0
fi
LIVE="$WITAN_CONFORMANCE_KEY_DIR/live"
KEYS="$WITAN_CONFORMANCE_KEY_DIR"

emit() { # $1 listening, $2 exit code or empty, $3 output text
  python3 -c 'import json,sys; l=sys.argv[1]=="true"; c=sys.argv[2]; o={"listening":l,"output":sys.argv[3]}; o.update({"exitCode":int(c)} if c else {}); print(json.dumps(o))' "$1" "$2" "$3"
}
wait_app() { # 0 when the server answers on its port, 1 when the container exited, 2 on timeout
  for _ in $(seq 1 30); do
    state="$(docker inspect -f '{{.State.Status}}' "$APP" 2>/dev/null || echo gone)"
    if [ "$state" = exited ] || [ "$state" = gone ]; then return 1; fi
    if curl -s -o /dev/null --max-time 2 "http://localhost:$PORT/healthz"; then return 0; fi
    sleep 1
  done
  return 2
}
report() {
  wait_app
  rc=$?
  out="$(docker logs "$APP" 2>&1 | tail -c 20000)"
  if [ "$rc" = 0 ]; then emit true "" "$out"; else emit false "$(docker inspect -f '{{.State.ExitCode}}' "$APP" 2>/dev/null || true)" "$out"; fi
}

case "${1:-}" in
prepare-other)
  # The second deployment's keyring: a copy of D2's, loaded into this Postgres (replaced every time). A separate step so a case
  # can dump it before the server starts against it.
  : "${WITAN_CONFORMANCE_D2_DB_CONTAINER:?}"
  docker exec "$PG" dropdb -U witan --if-exists witan_keyring_other >/dev/null 2>&1
  docker exec "$PG" createdb -U witan witan_keyring_other >/dev/null 2>&1
  docker exec "$WITAN_CONFORMANCE_D2_DB_CONTAINER" pg_dump -U witan -d witan_keyring --inserts | docker exec -i "$PG" psql -q -U witan -d witan_keyring_other >/dev/null 2>&1
  emit true "" "prepared"
  ;;
kill)
  docker kill "$APP" "$PG" >/dev/null 2>&1
  docker start "$PG" >/dev/null
  for _ in $(seq 1 30); do docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1 && break; sleep 1; done
  docker start "$APP" >/dev/null
  report
  ;;
stop)
  docker stop "$APP" >/dev/null 2>&1
  emit false "" "stopped"
  ;;
start)
  keyfile="${2:-correct}"
  keyring="${3:-correct}"
  rm -f "$LIVE/witan_kek"
  case "$keyfile" in
  correct) cp "$KEYS/own.key" "$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  removed) ;;
  foreign) cp "$KEYS/d2.key" "$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  wrong-first-word) sed 's/^witan-local-kek-v1/witan-local-kek-v2/' "$KEYS/own.key" >"$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  short-secret) printf 'witan-local-kek-v1 %s\n' "$(head -c 31 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')" >"$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  second-line) { cat "$KEYS/own.key"; printf 'witan-local-kek-v1 %s\n' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"; } >"$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  bad-character) sed 's/^\(witan-local-kek-v1 .\{10\}\)./\1!/' "$KEYS/own.key" >"$LIVE/witan_kek"; chmod 0444 "$LIVE/witan_kek" ;;
  group-writable) cp "$KEYS/own.key" "$LIVE/witan_kek"; chmod 0664 "$LIVE/witan_kek" ;;
  *) emit false 2 "unknown key file state $keyfile"; exit 0 ;;
  esac
  case "$keyring" in
  correct) db=witan_keyring ;;
  empty) db=witan_keyring_empty ;;
  other-deployment) db=witan_keyring_other ;; # loaded beforehand by `prepare-other`
  *) emit false 2 "unknown keyring state $keyring"; exit 0 ;;
  esac
  if [ "${WITAN_RESTART_TARGET:-}" = d7 ]; then
    NAME="$D7_NAME" DEP_NET="$D7_NET" HOST_PORT="$D7_PORT" PUBLIC_URL="http://localhost:$D7_PORT" KEY_FILE_HOST="$D7_KEY_FILE" bash scripts/conformance-deployment.sh >/dev/null 2>&1
  else
    D3_KEYRING_URL="postgres://witan:conf@db:5432/$db" bash scripts/conformance-app.sh >/dev/null 2>&1
  fi
  report
  ;;
*)
  emit false 2 "usage: conformance-restart.sh start <keyfile> <keyring> | kill | stop"
  ;;
esac
