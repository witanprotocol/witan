#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Builds the TEST image (WITAN_TEST_SEAM=1), starts it with Postgres, runs the conformance suite against it.
set -euo pipefail
cd "$(dirname "$0")/.."
# One run per host: the container, network and port names below are fixed.
source scripts/lib-lock.sh
acquire_lock conformance
trap release_lock EXIT
PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks

# The same Postgres logging flags as deploy/compose/compose.yaml: TC-CRYPT-011's database-log grep relies on them.
PG_LOG_FLAGS=(postgres -c log_statement=none -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0 -c log_min_duration_statement=-1 -c log_min_error_statement=panic -c log_error_verbosity=terse)
# CONFORMANCE_PREFIX renames every container, network and image (a second checkout can run beside the first only if the host lock allows it).
P="${CONFORMANCE_PREFIX:-witan-conformance}"
IMG="$P"
NET="$P-net"
# D4 and its database live on their own network: both databases are reached as `db` (TC-AUTH-033).
NET2="$P-net2"
PG="$P-db"
APP="$P-app"
PORT="${CONFORMANCE_PORT:-3100}"
# A second, fresh deployment (its own database), for TC-AUTH-033 (two deployments differ).
PG2="$P-db2"
APP2="$P-app2"
PORT2="$((PORT + 10))"
# D5 (its own database and adapter URL): the only deployment the S-nn extension is ever seeded on (TC-LEAK-012, 013, 077; 076 runs on D6).
PG5="$P-db5"
APP5="$P-app5"
NET5="$P-net5"
PORT5="$((PORT + 30))"
# D6: the ranking items of TC-LEAK-076 live alone in S-nn, so they get a deployment of their own (a server may match every visible candidate).
PG6="$P-db6"
APP6="$P-app6"
NET6="$P-net6"
PORT6="$((PORT + 40))"
# D7: a deployment with no versions, for TC-LEAK-080 (d). Nothing but src/run-d7.ts touches it.
PG7="$P-db7"
APP7="$P-app7"
NET7="$P-net7"
PORT7="$((PORT + 50))"
# D8: the audit log deployment. The audit and chain tampering cases (TC-AUD, TC-CRYPT-013) stop it, change its storage, restore it from snapshots and
# kill it; nothing but src/run-d8.ts touches it.
PG8="$P-db8"
APP8="$P-app8"
NET8="$P-net8"
PORT8="$((PORT + 60))"

# D9: the upgrade deployment (TC-CRYPT-035). Its store is set up and used with the image of the earlier release (built from the merge commit of slice 2b, WITAN_CONFORMANCE_2B_REF),
# then started with this release's image; nothing but src/run-d9.ts touches it.
PG9="$P-db9"
APP9="$P-app9"
NET9="$P-net9"
PORT9="$((PORT + 70))"
IMG_2B="$P-2b"
REF_2B="${WITAN_CONFORMANCE_2B_REF:-f41d961}"
# D10: the passkey upgrade deployment (TC-CRYPT-040), D9's twin with the release before passkey sign-in (slice 2c, WITAN_CONFORMANCE_2C_REF) as the earlier
# image; nothing but src/run-d10.ts touches it. Its port is the default of that file.
PG10="$P-db10"
APP10="$P-app10"
NET10="$P-net10"
PORT10="$((PORT + 80))"
IMG_2C="$P-2c"
REF_2C="${WITAN_CONFORMANCE_2C_REF:-f887b18}"

# The harness host: a name the server container resolves to this machine. The harness listener (started by the
# run) is the one host the test build exempts from the SSRF guard; its CA is per run and trusted only for it.
HARNESS_HOST="${WITAN_TEST_HARNESS_HOST:-host.docker.internal}"
# TC-AUTH-014: a second name for the harness host (c2) and a name that resolves to a private address (c).
ALIAS_NAME="alias.conformance.test"
PRIVATE_NAME="internal.conformance.test"
# TC-AUTH-014 (e): a peer host on an address the SSRF guard permits (TEST-NET-2), counting connections made to it.
# (The release image check uses TEST-NET-3, so the two never share a subnet.)
PEER="$P-peer"
PUBNET="$P-pub"
PEER_IP=198.51.100.10
PEER_NAME="peer.conformance.test"
PEER_PORT=8444
PEER_STATS_PORT="$((PORT + 20))"
HARNESS_DIR=""
HOOK_TOKEN="$(openssl rand -hex 24)"
# Key files (REQ-CRYPT-119): one per deployment, so a key file of another deployment is a real foreign file (TC-CRYPT-026).
# `live/` is the directory the main deployment (D3) mounts at /run/secrets; scripts/conformance-restart.sh swaps its content.
mkkey() { printf 'witan-local-kek-v1 %s\n' "$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')" >"$1"; chmod 0444 "$1"; }

# The server waits in "setup pending" (and answers 503) until the setup CLI has made the org key. Each deployment gets its setup run
# once, before its server starts, against its own keyring database and key file. The admin it creates is not a fixture person.
setup_deployment() { # $1 network, $2 key file on the host, $3 public base URL
  printf 'conformance-setup-password' | docker run --rm -i --network "$1" --user node \
    -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
    -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" \
    -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" -e WITAN_PUBLIC_BASE_URL="$3" -e WITAN_ENV=test \
    -v "$2:/run/secrets/witan_kek:ro" "$IMG" node dist/cli/setup.js --admin conformance-setup-admin >/dev/null
}

# D8's setup runs the way TC-CRYPT-013 and TC-AUD-008 need it, without a hook in the image: the item store's audit_records is made to refuse an insert
# for the first run of first-run setup, which then stops right after the keyring write that creates the org key (a real start marker is in the
# keyring and no record exists). The harness keeps a copy of the marker, lifts the refusal, runs the setup CLI command of REQ-AUD-025 and verifies
# (intact, head at seq 1), keeps a snapshot of that state (the floor written, no admin: the stop point of TC-AUD-008), and runs first-run setup again,
# which creates the first admin. What it saw is written to $D8_SETUP_DIR for src/cases/audit.ts.
d8_cli() { # $1 stdin text, then the command
  local input="$1"; shift
  printf '%s' "$input" | docker run --rm -i --network "$NET8" --user node \
    -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
    -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" \
    -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT8" -e WITAN_ENV=test \
    -v "$KEY_DIR/d8.key:/run/secrets/witan_kek:ro" "$IMG" "$@"
}
d8_setup() {
  D8_SETUP_DIR="$HARNESS_DIR/d8-setup"
  mkdir -p "$D8_SETUP_DIR"
  # Migrations only (the setup CLI runs them first too; running them twice is a no-op). `witan audit verify` reads as the owner, so no serving role login is needed.
  d8_cli "" node --input-type=module -e "import {loadConfig} from './dist/config.js'; import {runMigrations} from './dist/db/migrate.js'; await runMigrations(loadConfig(process.env));" >/dev/null
  # The empty, migrated store: TC-CRYPT-034 (a) runs first-run setup on it with a name of its own (src/cases/crypt-034-setup.ts).
  for db in witan witan_keyring; do docker exec "$PG8" pg_dump -U witan -Fc -d "$db" -f "/tmp/snap-migrated-$db.dump"; done
  docker exec "$PG8" psql -U witan -d witan -v ON_ERROR_STOP=1 -q -c \
    "create function conf_block_audit() returns trigger language plpgsql as \$\$ begin raise exception 'conformance: audit insert refused'; end \$\$; create trigger conf_block_audit before insert on audit_records for each row execute function conf_block_audit();" >/dev/null
  if d8_cli 'conformance-setup-password' node dist/cli/setup.js --admin conformance-setup-admin >"$D8_SETUP_DIR/stopped.txt" 2>&1; then
    echo "D8 setup did not stop after the keyring write" >&2; exit 1
  fi
  docker exec "$PG8" psql -U witan -d witan_keyring -At -c "select org_id || ' ' || encode(tag, 'hex') from audit_start_marker" >"$D8_SETUP_DIR/marker.txt"
  [ -s "$D8_SETUP_DIR/marker.txt" ] || { echo "D8 setup left no start marker" >&2; exit 1; }
  docker exec "$PG8" psql -U witan -d witan -v ON_ERROR_STOP=1 -q -c "drop trigger conf_block_audit on audit_records; drop function conf_block_audit();" >/dev/null
  d8_cli "" node dist/cli/audit.js finish-setup >"$D8_SETUP_DIR/finish.txt" 2>&1; echo $? >"$D8_SETUP_DIR/finish.code"
  d8_cli "" node dist/cli/audit.js verify --json >"$D8_SETUP_DIR/verify.json" 2>/dev/null || true
  [ "$(cat "$D8_SETUP_DIR/finish.code")" = 0 ] || { echo "D8: the setup CLI command did not act: $(cat "$D8_SETUP_DIR/finish.txt")" >&2; exit 1; }
  # The state the first-run setup of TC-AUD-008 stops in: the floor written, no admin, no org record.
  for db in witan witan_keyring; do docker exec "$PG8" pg_dump -U witan -Fc -d "$db" -f "/tmp/snap-stopped-after-floor-$db.dump"; done
  d8_cli 'conformance-setup-password' node dist/cli/setup.js --admin conformance-setup-admin >"$D8_SETUP_DIR/setup-again.txt" 2>&1 \
    || { echo "D8: first-run setup run again failed: $(cat "$D8_SETUP_DIR/setup-again.txt")" >&2; exit 1; }
}

cleanup() {
  # Keep the tail of each server's log before the containers go: a failure class (for example a pool timeout) is read from it afterwards.
  if [ -n "${HARNESS_DIR:-}" ]; then
    mkdir -p "${CONFORMANCE_LOG_DIR:-${TMPDIR:-/tmp}/witan-conformance-logs}"
    for c in "$APP" "$APP2" "$APP5" "$APP6" "$APP7" "$APP8" "$APP9" "$APP10"; do
      docker logs --tail 3000 "$c" >"${CONFORMANCE_LOG_DIR:-${TMPDIR:-/tmp}/witan-conformance-logs}/$c.log" 2>&1 || true
    done
    # The search index rebuilds of the main deployment with their times (rebuild_start, rebuild_end and why one was not ready): content-free counts and reasons. `at` is the server's clock, which the test seam moves: read it as ordering, not as wall time.
    docker exec "$PG" psql -U witan -d witan_keyring -At -c "select id, at, event, reason, count, detail from key_log where event like 'rebuild%' order by id" \
      >"${CONFORMANCE_LOG_DIR:-${TMPDIR:-/tmp}/witan-conformance-logs}/$PG-rebuilds.txt" 2>&1 || true
  fi
  docker rm -f "$APP-watch" "$APP" "$PG" "$APP2" "$PG2" "$APP5" "$PG5" "$APP6" "$PG6" "$APP7" "$PG7" "$APP8" "$PG8" "$APP9" "$PG9" "$APP10" "$PG10" "$PEER" >/dev/null 2>&1 || true
  docker network rm "$NET" "$NET2" "$NET5" "$NET6" "$NET7" "$NET8" "$NET9" "$NET10" "$PUBNET" >/dev/null 2>&1 || true
  if [ -n "$HARNESS_DIR" ]; then
    # The D9 and D10 snapshots are copied with `cp -a` inside a container, so they keep the database's uid and modes: on a Linux host the runner's user cannot
    # remove them. Empty those directories through a container first (root there; the chmod covers hosts that map the mount to the host user and keep the
    # modes); the plain `rm` then removes what the runner owns.
    for snaps in d9-snaps d10-snaps; do
      if [ -d "$HARNESS_DIR/keys/$snaps" ]; then
        docker run --rm -v "$HARNESS_DIR/keys/$snaps:/snap" "$PG_IMAGE" sh -c 'chmod -R u+rwX /snap; find /snap -mindepth 1 -delete' >/dev/null 2>&1 || true
      fi
    done
    rm -rf "$HARNESS_DIR" || echo "cleanup: could not remove $HARNESS_DIR" >&2
  fi
}
on_exit() {
  # The gate decides the exit code: cleanup runs under `set -e`, so without this a failed removal would replace a passing run's 0 with 1.
  local rc=$?
  set +e
  cleanup
  release_lock
  exit "$rc"
}
trap on_exit EXIT
cleanup
HARNESS_DIR="$(mktemp -d)"
KEY_DIR="$HARNESS_DIR/keys"
mkdir -p "$KEY_DIR/live"
mkkey "$KEY_DIR/own.key"
mkkey "$KEY_DIR/d2.key"
mkkey "$KEY_DIR/d5.key"
mkkey "$KEY_DIR/d6.key"
mkkey "$KEY_DIR/d7.key"
mkkey "$KEY_DIR/d8.key"
mkkey "$KEY_DIR/d9.key"
mkdir -p "$KEY_DIR/d9-snaps"
mkkey "$KEY_DIR/d10.key"
mkdir -p "$KEY_DIR/d10-snaps"
cp "$KEY_DIR/own.key" "$KEY_DIR/live/witan_kek"
chmod a+rx "$KEY_DIR" "$KEY_DIR/live"
# The harness leaf also names the peer: the peer serves TLS with it, a certificate signed by the harness CA for a host
# other than the harness host (TC-AUTH-014 (c3)). The server must not trust the CA for that host.
bash scripts/harness-ca.sh "$HARNESS_HOST" "$HARNESS_DIR" "$ALIAS_NAME" "$PEER_NAME"
# The peer container runs as another user; only the leaf (not the CA key) is made readable to it.
chmod a+rx "$HARNESS_DIR"
chmod a+r "$HARNESS_DIR/leaf.pem" "$HARNESS_DIR/leaf.key"
# The operator'"'"'s local password list (REQ-SEC-064, WITAN_PASSWORD_BLOCKLIST_FILE): one entry of at least 15 code points that no shipped list holds, mounted into the main deployment (TC-AUTH-048 (i)).
printf '%s\n' "${WITAN_CONFORMANCE_OPERATOR_LIST_ENTRY:-conformance-operator-listed-entry}" > "$HARNESS_DIR/operator-blocklist.txt"
chmod a+r "$HARNESS_DIR/operator-blocklist.txt"

# The packet capture of packages/conformance/src/outbound.ts, the single pin of the egress check. Pulled here, so a slow registry fails the setup and not a case.
CAPTURE_IMAGE="$(sed -n 's/^CAPTURE_IMAGE="\([^"]*\)"$/\1/p' scripts/check-no-egress.sh)"
docker image inspect "$CAPTURE_IMAGE" >/dev/null 2>&1 || docker pull -q "$CAPTURE_IMAGE" >/dev/null
docker build -q -f packages/server/Dockerfile --build-arg WITAN_TEST_SEAM=1 -t "$IMG" .
# The image of the earlier release, from its merge commit (a full clone is needed: `git archive` of a commit the checkout does not hold fails the run).
git cat-file -e "$REF_2B^{commit}" 2>/dev/null || { echo "the earlier release's commit $REF_2B is not in this checkout (fetch full history)" >&2; exit 1; }
git archive "$REF_2B" | docker build -q -f packages/server/Dockerfile --build-arg WITAN_TEST_SEAM=1 -t "$IMG_2B" -
git cat-file -e "$REF_2C^{commit}" 2>/dev/null || { echo "the earlier release's commit $REF_2C is not in this checkout (fetch full history)" >&2; exit 1; }
git archive "$REF_2C" | docker build -q -f packages/server/Dockerfile --build-arg WITAN_TEST_SEAM=1 -t "$IMG_2C" -
docker network create "$NET" >/dev/null
docker network create "$NET2" >/dev/null
docker network create --subnet 198.51.100.0/24 "$PUBNET" >/dev/null
docker run -d --name "$PG" --network "$NET" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done

docker run -d --name "$PG2" --network "$NET2" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG2" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
# D3 and D4 get the identical DATABASE_URL (same host name, same database name, different containers) and the
# same public origin: nothing in the configuration tells them apart. D4 uses the same configured public origin as D3 (it is reached on another host port); the script is also what the
# TC-AUTH-033 case calls to recreate D4 with one environment value changed.
export NAME="$APP2" IMG DEP_NET="$NET2" DB_HOST=db HOST_PORT="$PORT2" PUBLIC_URL="http://localhost:$PORT" HOOK_TOKEN
export KEY_FILE_HOST="$KEY_DIR/d2.key" KEYRING_URL="postgres://witan:conf@db:5432/witan_keyring"
docker exec "$PG2" createdb -U witan witan_keyring
setup_deployment "$NET2" "$KEY_DIR/d2.key" "http://localhost:$PORT"
bash scripts/conformance-deployment.sh

# D5: its own network, database, port and key file; only src/run-d5.ts touches it.
docker network create "$NET5" >/dev/null
docker run -d --name "$PG5" --network "$NET5" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG5" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG5" createdb -U witan witan_keyring
setup_deployment "$NET5" "$KEY_DIR/d5.key" "http://localhost:$PORT5"
# D5 fetches client documents from its own harness listener (src/run-d5.ts), so it trusts the harness CA for that one host like D3.
NAME="$APP5" DEP_NET="$NET5" HOST_PORT="$PORT5" PUBLIC_URL="http://localhost:$PORT5" KEY_FILE_HOST="$KEY_DIR/d5.key" bash scripts/conformance-deployment.sh \
  --add-host "$HARNESS_HOST:host-gateway" -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")"

# D6: its own network, database, port and key file; only src/run-d6.ts touches it.
docker network create "$NET6" >/dev/null
docker run -d --name "$PG6" --network "$NET6" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG6" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG6" createdb -U witan witan_keyring
setup_deployment "$NET6" "$KEY_DIR/d6.key" "http://localhost:$PORT6"
# D6 fetches client documents from its own harness listener (src/run-d6.ts), so it trusts the harness CA for that one host like D3.
NAME="$APP6" DEP_NET="$NET6" HOST_PORT="$PORT6" PUBLIC_URL="http://localhost:$PORT6" KEY_FILE_HOST="$KEY_DIR/d6.key" bash scripts/conformance-deployment.sh \
  --add-host "$HARNESS_HOST:host-gateway" -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")"

# D7: its own network, database, port and key file; only src/run-d7.ts touches it.
docker network create "$NET7" >/dev/null
docker run -d --name "$PG7" --network "$NET7" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG7" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG7" createdb -U witan witan_keyring
setup_deployment "$NET7" "$KEY_DIR/d7.key" "http://localhost:$PORT7"
# D7 runs without a harness listener (src/run-d7.ts signs in with the pre-registered client); the harness arguments below are harmless.
NAME="$APP7" DEP_NET="$NET7" HOST_PORT="$PORT7" PUBLIC_URL="http://localhost:$PORT7" KEY_FILE_HOST="$KEY_DIR/d7.key" bash scripts/conformance-deployment.sh \
  --add-host "$HARNESS_HOST:host-gateway" -e WITAN_TEST_HARNESS_HOST="$HARNESS_HOST" -e WITAN_TEST_HARNESS_CA="$(cat "$HARNESS_DIR/ca.pem")"

# D8: its own network, database, port and key file; only src/run-d8.ts touches it. No harness listener is needed.
docker network create "$NET8" >/dev/null
docker run -d --name "$PG8" --network "$NET8" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG8" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG8" createdb -U witan witan_keyring
d8_setup
# The folders of TC-CRYPT-044 (src/cases/crypt-044.ts): the server's own erasure log, the backups, and the copies that the case keeps elsewhere. The containers
# write there as their own user, so on a Linux host they have to be open to others.
mkdir -p "$HARNESS_DIR/d8-erasure"/{log,backups,kept}
chmod 0777 "$HARNESS_DIR/d8-erasure"/{log,backups,kept}
NAME="$APP8" DEP_NET="$NET8" HOST_PORT="$PORT8" PUBLIC_URL="http://localhost:$PORT8" KEY_FILE_HOST="$KEY_DIR/d8.key" bash scripts/conformance-deployment.sh

# D9: its own network, database, port and key file; only src/run-d9.ts touches it. The earlier release's image sets it up and serves it first; the harness
# seeds it (src/cases/crypt-035.ts), stops it and takes the snapshot "seeded" before any case starts this release's image on it.
docker network create "$NET9" >/dev/null
docker run -d --name "$PG9" --network "$NET9" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG9" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG9" createdb -U witan witan_keyring
printf 'conformance-setup-password' | docker run --rm -i --network "$NET9" --user node \
  -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
  -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" \
  -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT9" -e WITAN_ENV=test \
  -v "$KEY_DIR/d9.key:/run/secrets/witan_kek:ro" "$IMG_2B" node dist/cli/setup.js --admin conformance-setup-admin >/dev/null
IMG="$IMG_2B" NAME="$APP9" DEP_NET="$NET9" HOST_PORT="$PORT9" PUBLIC_URL="http://localhost:$PORT9" KEY_FILE_HOST="$KEY_DIR/d9.key" bash scripts/conformance-deployment.sh -e WITAN_TRUSTED_PROXIES="${WITAN_TRUSTED_PROXIES:-172.16.0.0/12,192.168.0.0/16,127.0.0.0/8}"

# D10: as D9, with the slice 2c image; only src/run-d10.ts touches it. The harness seeds it (src/cases/crypt-040.ts: two passkeys bound, one account
# disabled), stops it and takes the snapshot "seeded" before any case starts this release's image on it.
docker network create "$NET10" >/dev/null
docker run -d --name "$PG10" --network "$NET10" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=conf -e POSTGRES_DB=witan \
  "$PG_IMAGE" "${PG_LOG_FLAGS[@]}" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG10" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$PG10" createdb -U witan witan_keyring
printf 'conformance-setup-password' | docker run --rm -i --network "$NET10" --user node \
  -e DATABASE_URL=postgres://witan:conf@db:5432/witan -e WITAN_KEYRING_DATABASE_URL=postgres://witan:conf@db:5432/witan_keyring \
  -e WITAN_APP_DB_PASSWORD="${WITAN_APP_DB_PASSWORD:-conformance-app-password}" \
  -e WITAN_INDEXER_DB_PASSWORD="${WITAN_INDEXER_DB_PASSWORD:-conformance-indexer-password}" -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT10" -e WITAN_ENV=test \
  -v "$KEY_DIR/d10.key:/run/secrets/witan_kek:ro" "$IMG_2C" node dist/cli/setup.js --admin conformance-setup-admin >/dev/null
IMG="$IMG_2C" NAME="$APP10" DEP_NET="$NET10" HOST_PORT="$PORT10" PUBLIC_URL="http://localhost:$PORT10" KEY_FILE_HOST="$KEY_DIR/d10.key" bash scripts/conformance-deployment.sh -e WITAN_TRUSTED_PROXIES="${WITAN_TRUSTED_PROXIES:-172.16.0.0/12,192.168.0.0/16,127.0.0.0/8}"

docker run -d --name "$PEER" --network "$PUBNET" --ip "$PEER_IP" -p "127.0.0.1:$PEER_STATS_PORT:8445" \
  -v "$PWD/scripts/conformance-peer.mjs:/peer.mjs:ro" -v "$HARNESS_DIR/leaf.pem:/peer-cert.pem:ro" -v "$HARNESS_DIR/leaf.key:/peer-key.pem:ro" \
  -e "PEER_PORT=$PEER_PORT" -e PEER_CERT=/peer-cert.pem -e PEER_KEY=/peer-key.pem --entrypoint node "$IMG" /peer.mjs >/dev/null

# D3 is created by a script so the TC-AUTH-033 case can recreate it with one changed value.
export D3_NAME="$APP" D3_NET="$NET" PORT ALIAS_NAME PRIVATE_NAME PEER_NAME PEER_IP HARNESS_HOST HARNESS_DIR PUBNET
# D3 mounts the live key directory and reads its keyring from `witan_keyring` (scripts/conformance-restart.sh swaps both).
export D3_KEY_DIR="$KEY_DIR/live" D3_KEYRING_URL="postgres://witan:conf@db:5432/witan_keyring"
for db in witan_keyring witan_keyring_empty witan_keyring_other; do docker exec "$PG" createdb -U witan "$db"; done
setup_deployment "$NET" "$KEY_DIR/own.key" "http://localhost:$PORT"
bash scripts/conformance-app.sh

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
up6=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT6/healthz")" = "200" ]; then up6=1; break; fi
  sleep 2
done
if [ "$up6" != 1 ]; then
  docker logs "$APP6" >&2
  echo "the D6 deployment did not become healthy" >&2
  exit 1
fi
up7=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT7/healthz")" = "200" ]; then up7=1; break; fi
  sleep 2
done
if [ "$up7" != 1 ]; then
  docker logs "$APP7" >&2
  echo "the D7 deployment did not become healthy" >&2
  exit 1
fi
up8=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT8/healthz")" = "200" ]; then up8=1; break; fi
  sleep 2
done
if [ "$up8" != 1 ]; then
  docker logs "$APP8" >&2
  echo "the D8 deployment did not become healthy" >&2
  exit 1
fi
up9=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT9/healthz")" = "200" ]; then up9=1; break; fi
  sleep 2
done
if [ "$up9" != 1 ]; then
  docker logs "$APP9" >&2
  echo "the D9 deployment (the earlier release) did not become healthy" >&2
  exit 1
fi
up10=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT10/healthz")" = "200" ]; then up10=1; break; fi
  sleep 2
done
if [ "$up10" != 1 ]; then
  docker logs "$APP10" >&2
  echo "the D10 deployment (the earlier release) did not become healthy" >&2
  exit 1
fi
up5=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT5/healthz")" = "200" ]; then up5=1; break; fi
  sleep 2
done
if [ "$up5" != 1 ]; then
  docker logs "$APP5" >&2
  echo "the D5 deployment did not become healthy" >&2
  exit 1
fi

# TC-POIS-046 renders the pages in a real headless browser: install Chromium from the conformance package's pinned playwright (conformance job only, never in the release image).
pnpm --filter conformance exec playwright install chromium

HARNESS_ADDR="$(docker exec "$APP" getent hosts "$HARNESS_HOST" | awk '{print $1; exit}')"
case "$HARNESS_ADDR" in *[!0-9.]*|"") echo "could not resolve $HARNESS_HOST inside the app container (IPv4 needed): '$HARNESS_ADDR'" >&2; exit 1 ;; esac

WITAN_CONFORMANCE_URL="http://localhost:$PORT" \
  WITAN_CONFORMANCE_HARNESS_ADDR="$HARNESS_ADDR" \
  WITAN_CONFORMANCE_URL_D2="http://localhost:$PORT2" \
  WITAN_CONFORMANCE_URL_D5="http://localhost:$PORT5" \
  WITAN_CONFORMANCE_URL_D6="http://localhost:$PORT6" \
  WITAN_CONFORMANCE_URL_D7="http://localhost:$PORT7" \
  WITAN_CONFORMANCE_D7_DB_CONTAINER="$PG7" \
  WITAN_CONFORMANCE_D7_APP_CONTAINER="$APP7" \
  WITAN_CONFORMANCE_URL_D8="http://localhost:$PORT8" \
  WITAN_CONFORMANCE_D8_DB_CONTAINER="$PG8" \
  WITAN_CONFORMANCE_D8_APP_CONTAINER="$APP8" \
  WITAN_CONFORMANCE_D8_SETUP_DIR="$HARNESS_DIR/d8-setup" \
  WITAN_CONFORMANCE_URL_D9="http://localhost:$PORT9" \
  WITAN_CONFORMANCE_D9_DB_CONTAINER="$PG9" \
  WITAN_CONFORMANCE_D9_APP_CONTAINER="$APP9" \
  D9_NAME="$APP9" D9_NET="$NET9" D9_PORT="$PORT9" D9_KEY_FILE="$KEY_DIR/d9.key" D9_SNAP_DIR="$KEY_DIR/d9-snaps" PG_IMAGE="$PG_IMAGE" IMG="$IMG" IMG_2B="$IMG_2B" HOOK_TOKEN="$HOOK_TOKEN" \
  WITAN_CONFORMANCE_URL_D10="http://localhost:$PORT10" \
  WITAN_CONFORMANCE_D10_DB_CONTAINER="$PG10" \
  WITAN_CONFORMANCE_D10_APP_CONTAINER="$APP10" \
  D10_NAME="$APP10" D10_NET="$NET10" D10_PORT="$PORT10" D10_KEY_FILE="$KEY_DIR/d10.key" D10_SNAP_DIR="$KEY_DIR/d10-snaps" IMG_2C="$IMG_2C" \
  D8_NAME="$APP8" D8_NET="$NET8" D8_PORT="$PORT8" D8_KEY_FILE="$KEY_DIR/d8.key" D8_ERASURE_DIR="$HARNESS_DIR/d8-erasure" \
  D7_NAME="$APP7" D7_NET="$NET7" D7_PORT="$PORT7" D7_KEY_FILE="$KEY_DIR/d7.key" \
  WITAN_CONFORMANCE_KEK_FILE="$KEY_DIR/own.key" \
  WITAN_CONFORMANCE_KEK_FILE_FOREIGN="$KEY_DIR/d2.key" \
  WITAN_CONFORMANCE_KEY_DIR="$KEY_DIR" \
  WITAN_CONFORMANCE_D2_DB_CONTAINER="$PG2" \
  WITAN_CONFORMANCE_APP_CONTAINER="$APP" \
  WITAN_CONFORMANCE_CAPTURE_IMAGE="$CAPTURE_IMAGE" \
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
  pnpm --filter conformance run:local ${CONFORMANCE_GATE_ARGS:-}
