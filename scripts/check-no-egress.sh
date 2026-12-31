#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# Proves that the server, with its local embedder, sends nothing out (REQ-RET-011, ruling #152, Cass T-1). The embedder runs onnxruntime-node, whose official
# Linux build carries a telemetry client; the server switches it off in process, and this check proves that held, for the build in front of it, by looking at
# the wire. Required in CI on the release job and on every change that touches pnpm-lock.yaml (a runtime update can rename the switch, change when it is read
# or add a second channel, with every unit test still green). It also re-reads the runtime's behaviour on a version bump through the positive control below.
#
# How: an --internal Docker network (no route out, so a failing check leaks nothing) holds Postgres, a listener that logs every connection and request line
# on the proxy port 3128, and the server, started behind a gate so a packet-capture sidecar in the server's network namespace sees everything from the first
# packet, loopback included. The server runs in the worst case for a telemetry client: every proxy variable points at the listener and SSL_CERT_FILE names a
# CA bundle that exists. Phases, each checked on its own so a failure names its phase: startup (model load), write, search, projection rebuild (Postgres is
# killed and started again, which empties the unlogged projection), 120 s idle (a telemetry upload runs on a timer), and shutdown (SIGTERM, the SDK's
# teardown upload).
# Pass: the capture holds only traffic to Postgres on 5432, traffic on port 3000 (inbound and loopback) and DNS questions for the Postgres name answered with
# its address; the listener saw nothing; `docker diff` shows no file added or changed (the telemetry client's offline store and device ID file would show
# here even if nothing was sent). Content written and searched carries a per-run canary; the only traffic allowed besides Postgres and port 3000 is none, so
# the canary has no way out that this check would let pass.
# Positive control, in the same run: the release image's runtime started directly, without the switch, under the same settings. The detector must see it;
# if it does not, the check fails ("control did not fire"), because then a silent pass would mean nothing.
# The sign-in runs on the test build (the seam); the release image has none. The check requires the runtime, the search code and the model to be
# byte-identical in both, so the result carries over to the release image.
# Environment: CHECK_PREFIX (names, default witan-egress-check), CHECK_NO_BUILD=1 (reuse images already built under those names), CHECK_IDLE_SECONDS
# (default 120), CHECK_CONTROL_SECONDS (default 60).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib-lock.sh
acquire_lock egress-check
trap release_lock EXIT

P="${CHECK_PREFIX:-witan-egress-check}"
REL="$P-release"
SEAM="$P-seam"
NET="$P-net"
SECRETS="$P-secrets"
CAV="$P-ca"
DB="$P-db"
PROXY="$P-proxy"
APP="$P-app"
CAP="$P-cap"
CTL="$P-ctl"
CTLCAP="$P-ctlcap"
IDLE="${CHECK_IDLE_SECONDS:-120}"
CONTROL_WAIT="${CHECK_CONTROL_SECONDS:-60}"
PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks
# Pinned by digest: tcpdump for the capture sidecar. Update together with a review of the capture filters below.
CAPTURE_IMAGE="nicolaka/netshoot@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a"
HOOK_TOKEN="egress-check-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
CANARY="canary$(od -An -N10 -tx1 /dev/urandom | tr -d ' \n')"
WORK=""
DB_IPS=()
APP_IP="127.0.0.1" # the server's own address, set once it runs; port 3000 is allowed only on it and on loopback
SEEN=0

fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  docker rm -f "$APP" "$CAP" "$CTL" "$CTLCAP" "$PROXY" "$DB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume rm "$SECRETS" "$CAV" >/dev/null 2>&1 || true
  if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
}
on_exit() {
  cleanup
  release_lock
}
trap on_exit EXIT
cleanup
WORK="$(mktemp -d)"

if [ "${CHECK_NO_BUILD:-0}" != 1 ]; then
  docker build -q -f packages/server/Dockerfile -t "$REL" . >/dev/null
  docker build -q --build-arg WITAN_TEST_SEAM=1 -f packages/server/Dockerfile -t "$SEAM" . >/dev/null
fi

# The runtime, the search code and the model are the same bytes in both images.
tree_hash() {
  docker run --rm --entrypoint sh "$1" -c \
    'find /app/node_modules/.pnpm/onnxruntime-node@* /app/node_modules/.pnpm/@huggingface+tokenizers@* /app/dist/search /opt/witan/models -type f | LC_ALL=C sort | xargs sha256sum | sha256sum'
}
[ "$(tree_hash "$REL")" = "$(tree_hash "$SEAM")" ] || fail "the runtime, the search code or the model differ between the release image and the test image, so this check would say nothing about the release image"

# --- Network, database, key file, setup ---------------------------------------------------------------------------------------------------------------
docker network create --internal "$NET" >/dev/null
docker volume create "$SECRETS" >/dev/null
docker volume create "$CAV" >/dev/null
docker run -d --name "$DB" --network "$NET" --network-alias db -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=check -e POSTGRES_DB=witan "$PG_IMAGE" >/dev/null
wait_db() {
  for _ in $(seq 1 60); do
    if docker exec "$DB" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "the database did not become ready"
}
wait_db
remember_db_ip() { DB_IPS+=("$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$DB")"); }
remember_db_ip

ENV_ARGS=(
  -e DATABASE_URL=postgres://witan:check@db:5432/witan
  -e WITAN_KEYRING_DATABASE_URL=postgres://witan:check@db:5432/witan_keyring
  -e WITAN_KEK_FILE=/run/secrets/witan-kek
  -e WITAN_APP_DB_PASSWORD=check-app
  -e WITAN_INDEXER_DB_PASSWORD=check-indexer
  -e WITAN_PUBLIC_BASE_URL=http://localhost:3000
  -e WITAN_EMBEDDER=local
)
docker run --rm --network "$NET" --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -e WITAN_KEK_FILE=/secrets/witan-kek -e WITAN_KEYRING_DATABASE_URL=postgres://witan:check@db:5432/witan_keyring -e WITAN_KEK_OWNER_UID=1000 \
  -v "$SECRETS:/secrets" "$REL" node dist/cli/kek-init.js >/dev/null
# Setup runs before the server starts: a server that started first would have no org key to sign with.
printf 'correct horse battery staple' | docker run --rm -i --network "$NET" --user node "${ENV_ARGS[@]}" -v "$SECRETS:/run/secrets:ro" \
  "$REL" node dist/cli/setup.js --admin egress-admin >/dev/null

# The CA bundle that "exists" for the worst case, and the listener every proxy variable points at.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -subj "/CN=egress-check-ca" -days 1 >/dev/null 2>&1
docker run --rm -i --user 0 -v "$CAV:/ca" --entrypoint sh "$REL" -c 'cat > /ca/ca.pem && chmod a+r /ca/ca.pem' <"$WORK/ca.pem"
docker run -d --name "$PROXY" --network "$NET" --network-alias proxy --entrypoint node "$REL" -e '
require("net").createServer((s) => {
  console.log("PROXYCONN");
  s.on("data", (d) => console.log("PROXYLINE " + String(d).split("\r\n")[0]));
  s.on("error", () => undefined);
}).listen(3128);' >/dev/null
PROXY_ENV=(-e HTTPS_PROXY=http://proxy:3128 -e https_proxy=http://proxy:3128 -e HTTP_PROXY=http://proxy:3128 -e ALL_PROXY=http://proxy:3128 -e SSL_CERT_FILE=/certs/ca.pem)

# Starts a container held behind a gate file and a capture sidecar in its network namespace; `release_gate` lets it run once the capture is listening.
start_captured() { # name capname run-args...
  local name="$1" capname="$2"
  shift 2
  docker run -d --name "$name" "$@" >/dev/null
  docker run -d --name "$capname" --network "container:$name" --cap-add NET_RAW --cap-add NET_ADMIN "$CAPTURE_IMAGE" tcpdump -i any -nn -l -tt >/dev/null
  for _ in $(seq 1 30); do
    if docker logs "$capname" 2>&1 | grep -q "listening on any"; then return 0; fi
    sleep 0.5
  done
  fail "the capture sidecar did not start"
}
release_gate() { docker exec "$1" touch /tmp/go; }

start_captured "$APP" "$CAP" --network "$NET" --network-alias app --user node "${ENV_ARGS[@]}" "${PROXY_ENV[@]}" \
  -e WITAN_ENV=test -e "WITAN_TEST_HOOK_TOKEN=$HOOK_TOKEN" -v "$SECRETS:/run/secrets:ro" -v "$CAV:/certs:ro" \
  --entrypoint sh "$SEAM" -c 'while [ ! -e /tmp/go ]; do sleep 0.2; done; exec node dist/test-seam/main.js'

# --- The detector ---------------------------------------------------------------------------------------------------------------------------------------
db_re() { local r=""; for ip in "${DB_IPS[@]}"; do r="${r:+$r|}${ip//./\\.}"; done; printf '(%s)' "$r"; }
cap_lines() { docker logs "$1" 2>&1 | grep -E '^[0-9]{10}\.' || true; }
# Reads capture lines on stdin, prints those that are not allowed. Allowed: Postgres on 5432, port 3000 (inbound and loopback), DNS questions of the
# Postgres name's length (20 bytes; 31 when the resolver adds an EDNS0 OPT record, 11 bytes, as `options edns0` in resolv.conf does on GitHub's Ubuntu
# runners) from loopback to Docker's embedded resolver on any port (it is reached through a random port after NAT), answered with the database's
# address, IPv6 neighbour discovery and ARP (no data leaves on them). tcpdump decodes any UDP packet to or from port 49152 (an ordinary ephemeral
# port, and one the resolver or the server can draw) as "BCM-LI-SHIM" (Broadcom lawful intercept) and then prints no length: such a question
# is allowed on the same terms, and the count of questions against verified answers below is what ties it to the database name.
violations() {
  local db
  db="$(db_re)"
  grep -v -E 'ICMP6,|ARP,' \
    | grep -v -E "${db}\.5432( |:)|> ${db}\.5432" \
    | grep -v -E "(127\.0\.0\.1|${APP_IP//./\\.})\.3000( |:)" \
    | grep -v -E '127\.0\.0\.1\.[0-9]+ > 127\.0\.0\.11\.[0-9]+: (UDP, length (20|31)|BCM-LI-SHIM: .*)$' \
    | grep -v -E "127\.0\.0\.11\.53 > 127\.0\.0\.1\.[0-9]+: [0-9]+ 1/0/0 A ${db} \(38\)\$" || true
}
check_phase() { # phase name
  local phase="$1" all total new bad q r
  sleep 3
  all="$(cap_lines "$CAP")"
  total="$(printf '%s\n' "$all" | grep -c . || true)"
  new="$(printf '%s\n' "$all" | tail -n +"$((SEEN + 1))")"
  SEEN="$total"
  bad="$(printf '%s\n' "$new" | violations)"
  if [ -n "$bad" ]; then
    echo "$bad" | head -20 >&2
    fail "phase '$phase': traffic other than Postgres, port 3000 and DNS for the database name left the server"
  fi
  # Every allowed DNS question needs its verified answer: a question the check cannot read must not go unanswered.
  q="$(printf '%s\n' "$new" | grep -cE '127\.0\.0\.1\.[0-9]+ > 127\.0\.0\.11\.[0-9]+: (UDP, length (20|31)|BCM-LI-SHIM: .*)$' || true)"
  r="$(printf '%s\n' "$new" | grep -cE "127\.0\.0\.11\.53 > 127\.0\.0\.1\.[0-9]+: [0-9]+ 1/0/0 A $(db_re) \(38\)\$" || true)"
  [ "$q" = "$r" ] || fail "phase '$phase': $q DNS questions but $r verified answers"
  if docker logs "$PROXY" 2>&1 | grep -q .; then
    docker logs "$PROXY" 2>&1 | head -5 >&2
    fail "phase '$phase': the server contacted the proxy listener"
  fi
  echo "ok: phase '$phase' ($(printf '%s\n' "$new" | grep -c . || true) packets, all allowed)"
}

drive() { # mode; in the server's own network namespace, so that it reaches the server at its public base URL (the server answers no other host there)
  docker run --rm --network "container:$APP" -v "$PWD/scripts/egress-drive.mjs:/drive.mjs:ro" --entrypoint node "$REL" --dns-result-order=ipv4first /drive.mjs "$1" http://localhost:3000 "$HOOK_TOKEN" "$CANARY"
}
wait_app() {
  for _ in $(seq 1 90); do
    if docker exec "$APP" node -e "fetch('http://127.0.0.1:3000/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  docker logs "$APP" >&2 || true
  fail "the server did not become healthy"
}

# --- Phases ---------------------------------------------------------------------------------------------------------------------------------------------
APP_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$APP")"
release_gate "$APP"
wait_app
check_phase "startup, model load"
drive seed
drive write
check_phase "write (brain_remember with the canary)"
drive search
check_phase "search (brain_search with the canary)"
docker kill "$DB" >/dev/null
docker start "$DB" >/dev/null
wait_db
remember_db_ip
drive rebuild
check_phase "projection rebuild"
sleep "$IDLE"
check_phase "idle ${IDLE}s"
docker stop -t 20 "$APP" >/dev/null
check_phase "shutdown (SIGTERM)"

# Nothing added or changed on disk (the runtime's offline event store and device ID file). Mount points, the gate file and the certificate Docker Desktop
# or OrbStack injects are not the server's.
changed="$(docker diff "$APP" | grep -v -E '^[ACD] (/certs|/run|/run/secrets|/tmp|/tmp/go|/usr|/usr/local|/usr/local/share|/usr/local/share/ca-certificates(/orbstack-root\.crt)?)$' || true)"
if [ -n "$changed" ]; then
  echo "$changed" >&2
  fail "the server added or changed files in its own filesystem"
fi
if docker logs "$PROXY" 2>&1 | grep -q "$CANARY"; then fail "the canary reached the proxy listener"; fi
echo "ok: no file added or changed, nothing reached the listener"

# --- Positive control -----------------------------------------------------------------------------------------------------------------------------------
# The runtime started directly, without the switch, under the same proxy and CA settings. The detector must see it.
start_captured "$CTL" "$CTLCAP" --network "$NET" --user node "${PROXY_ENV[@]}" -v "$CAV:/certs:ro" \
  -v "$PWD/scripts/egress-control.mjs:/app/egress-control.mjs:ro" \
  --entrypoint sh "$REL" -c "while [ ! -e /tmp/go ]; do sleep 0.2; done; exec env -u ORT_DISABLE_TELEMETRY node /app/egress-control.mjs $CONTROL_WAIT"
release_gate "$CTL"
sleep "$((CONTROL_WAIT + 10))"
control_bad="$(cap_lines "$CTLCAP" | violations)"
if [ -z "$control_bad" ] && ! docker logs "$PROXY" 2>&1 | grep -q 'events\.data\.microsoft\.com'; then
  fail "control did not fire: the detector is broken or the runtime's telemetry changed; review before passing"
fi
if docker logs "$PROXY" 2>&1 | grep -q 'events\.data\.microsoft\.com'; then
  echo "ok: the control fired (the runtime without its switch asked the proxy for $(docker logs "$PROXY" 2>&1 | grep -m1 -o '[a-z.]*events\.data\.microsoft\.com:[0-9]*'))"
else
  echo "ok: the control fired (the detector saw the runtime without its switch reach out)"
fi
echo "PASS: no outbound traffic from the server in any phase, and the detector is live"
