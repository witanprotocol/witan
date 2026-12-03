#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Process control for the conformance adapter (TC-CRYPT-026 and the TC-CRYPT-017 crash run). Prints one JSON object
# {"listening": bool, "exitCode"?: number, "output": string} on stdout.
#   conformance-restart.sh start <keyfile> <keyring>   recreate the main deployment (D3) in the given state
#   conformance-restart.sh prepare-other                load a copy of D2's keyring into witan_keyring_other
#   conformance-restart.sh kill                        SIGKILL the server and its database at once, start both again
# <keyfile>: correct | removed | foreign | wrong-first-word | short-secret | second-line | bad-character | group-writable
# <keyring>: correct | empty | other-deployment
# Reads the environment scripts/conformance-run.sh exports (D3_NAME, WITAN_CONFORMANCE_KEY_DIR, ...).
set -uo pipefail
cd "$(dirname "$0")/.."
: "${D3_NAME:?}" "${WITAN_CONFORMANCE_KEY_DIR:?}" "${WITAN_CONFORMANCE_DB_CONTAINER:?}" "${PORT:?}"
APP="$D3_NAME"
PG="$WITAN_CONFORMANCE_DB_CONTAINER"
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
  D3_KEYRING_URL="postgres://witan:conf@db:5432/$db" bash scripts/conformance-app.sh >/dev/null 2>&1
  report
  ;;
*)
  emit false 2 "usage: conformance-restart.sh start <keyfile> <keyring> | kill"
  ;;
esac
