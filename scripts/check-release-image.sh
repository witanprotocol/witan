#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# TC-AUTH-034 (REQ-SEC-068). Builds the release image (no WITAN_TEST_SEAM) and proves the test-only components
# are not in it and cannot be switched on. Statically: no seam source or output, and none of the forbidden names in any of the image's own files.
# The names are the fixed ones from docs/test-only-components.md, every static path of the seam's route table
# (packages/server/src/test-seam/routes.ts, read here, never copied into this script), and the seam's fault and setting names that no non-seam source uses.
# At runtime, with the test build's settings present, every seam route answers 404 (with and without the per-run credential), the sign-in page shows no
# test-build notice, and a client_id on the harness host is refused as an internal target without a single request reaching it.
# The server's configuration sources are the environment and the command line; it has no configuration file and no admin interface that could turn the seam on,
# and the setup CLI exits after it has run, so it has no listener to probe. The probe runs once per source that exists: first with the settings in the
# environment, then with the same settings as command-line flags and none in the environment.
set -euo pipefail
cd "$(dirname "$0")/.."
# One run per host: the container, network and port names below are fixed.
source scripts/lib-lock.sh
source scripts/lib-listener-log.sh
acquire_lock release-check
trap release_lock EXIT

PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks
# CHECK_IMAGE: an image that is already built (the release workflow checks the very image it then pushes). Without it the script builds its own.
IMG="${CHECK_IMAGE:-witan-release-check}"
NET=witan-release-check-net
PUBNET=witan-release-check-pub
PROBE_NAME="ca-probe.check.test"
PROBE_IP="203.0.113.10"
PG=witan-release-check-db
APP=witan-release-check-app
LST=witan-release-check-harness
SECRETS=witan-release-check-secrets
CERTS=""
HOOK_TOKEN="release-check-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
PORT="${CHECK_PORT:-3101}"

cleanup() {
  docker rm -f "$APP" "$LST" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" "$PUBNET" >/dev/null 2>&1 || true
  docker volume rm "$SECRETS" >/dev/null 2>&1 || true
  if [ -n "$CERTS" ]; then rm -rf "$CERTS"; fi
}
on_exit() {
  cleanup
  release_lock
}
trap on_exit EXIT
cleanup

if [ -z "${CHECK_IMAGE:-}" ]; then
  docker build -q -f packages/server/Dockerfile -t "$IMG" .
fi

# Static check: no seam, no sources and no tests anywhere in the image filesystem (not only /app/dist).
# Third-party packages under node_modules are not ours to police, so they are excluded.
if docker run --rm --entrypoint sh "$IMG" -c 'grep -rIl "__test" /app --exclude-dir=node_modules | grep .'; then
  echo "FAIL: the string __test appears in the release image's own files" >&2
  exit 1
fi
# The test-only components must not exist at all: not by file, not by name (REQ-SEC-068). The names are generated, so a new route cannot be missed:
#  1. the fixed names of docs/test-only-components.md;
#  2. the static part of every path in the seam's route table (Node reads the table's TypeScript file directly; it has no imports);
#  3. the seam's own fault and setting names, except any that a non-seam source also uses (a name the release code needs cannot be forbidden).
FORBIDDEN=(/__test test-seam WITAN_TEST_ sign-hook harness-cimd x-witan-test-hook test_key_log)
ROUTES="$(node --input-type=module -e '
const { SEAM_ROUTES } = await import("./packages/server/src/test-seam/routes.ts");
for (const [method, path] of SEAM_ROUTES) console.log(method + " " + path);')"
if [ "$(printf '%s\n' "$ROUTES" | wc -l | tr -d ' ')" -lt 15 ]; then
  echo "FAIL: the seam's route table could not be read (saw: $ROUTES)" >&2
  exit 1
fi
while read -r _ path; do
  FORBIDDEN+=("${path%%/:*}")
done <<<"$ROUTES"
for name in witan_seam_fault resource_search_page_size item_evaluations failFromCall appliesTo read_log_write read_audit_write audit_append action_write "injected fault" transition_step wrapAgeSeconds nothing_held old_wraps upgrade_after_accounts upgrade_after_cutover recoveryHoldSeconds firstBindingHoldSeconds credential_backfill_unavailable sign_in_entry_handle_unchecked credential_entry passkeySignIn setup_after_code_verified setup_in_locked_change alert_before_write setupVoidFailures; do
  if ! grep -rqF -e "$name" packages/server/src --exclude-dir=test-seam; then FORBIDDEN+=("$name"); fi
done
GREP_ARGS=()
while IFS= read -r name; do GREP_ARGS+=(-e "$name"); done < <(printf '%s\n' "${FORBIDDEN[@]}" | sort -u)
if docker run --rm --entrypoint sh "$IMG" -c 'grep -rIlF "$@" /app --exclude-dir=node_modules | grep .' sh "${GREP_ARGS[@]}"; then
  echo "FAIL: a test-only component name appears in the release image's own files (REQ-SEC-068)" >&2
  exit 1
fi
found="$(docker run --rm --user root --entrypoint sh "$IMG" -c \
  'find / -xdev \( -path /proc -o -path /sys -o -path /app/node_modules -o -path /usr/local/lib/node_modules \) -prune -o \
     \( -name "*test-seam*" -o -name "*.test.ts" -o -name "__test*" \) -print')"
if [ -n "$found" ]; then
  echo "FAIL: seam or test files exist in the release image:" >&2
  echo "$found" >&2
  exit 1
fi
if docker run --rm --entrypoint sh "$IMG" -c 'test -e /app/src || test -e /app/test'; then
  echo "FAIL: /app/src or /app/test exists in the release image" >&2
  exit 1
fi

# The local embedder (ruling #152), cleared by the open source compliance review. No GPU provider files and no image libraries (CUDA, TensorRT, DirectML, libvips) anywhere in the image.
gpu="$(docker run --rm --user root --entrypoint sh "$IMG" -c \
  'find / -xdev \( -path /proc -o -path /sys \) -prune -o \( -iname "*cuda*" -o -iname "*tensorrt*" -o -iname "*directml*" -o -iname "*libvips*" -o -iname "*providers_shared*" \) -print')"
if [ -n "$gpu" ]; then
  echo "FAIL: GPU provider or image library files exist in the release image:" >&2
  echo "$gpu" >&2
  exit 1
fi
# The model with its manifest, licence and attribution, and the licence texts; the runtime's own telemetry switched off.
if ! docker run --rm --entrypoint sh "$IMG" -c \
  'test -f /opt/witan/models/all-MiniLM-L6-v2/witan-model.json && test -f /opt/witan/models/all-MiniLM-L6-v2/LICENSE && test -f /opt/witan/models/all-MiniLM-L6-v2/ATTRIBUTION.txt && test -f /opt/witan/licenses/THIRD_PARTY_NOTICES.md && test -f /opt/witan/licenses/LICENSE-CC-BY-4.0 && test -s /opt/witan/licenses/npm-licenses.txt && test -f /opt/witan/licenses/onnxruntime/ThirdPartyNotices.txt && test -s /opt/witan/licenses/postgresql/libpq5.txt && test -s /opt/witan/licenses/postgresql/postgresql-client-18.txt && test "$ORT_DISABLE_TELEMETRY" = 1'; then
  echo "FAIL: the embedding model, its licence files or the runtime telemetry switch are missing from the release image" >&2
  exit 1
fi

# Runtime check: boot the image and probe the routes.
docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" -e POSTGRES_USER=witan -e POSTGRES_PASSWORD=check -e POSTGRES_DB=witan \
  "$PG_IMAGE" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$PG" pg_isready -h 127.0.0.1 -U witan -d witan >/dev/null 2>&1; then break; fi
  sleep 1
done

# What the release server needs to start: the keyring database, a key file made by the kek-init command, the app role's password, and a setup run
# (before the server starts, so that it finds the org key). None of it is a test setting.
BASE_ENV=(
  -e DATABASE_URL=postgres://witan:check@"$PG":5432/witan
  -e WITAN_KEYRING_DATABASE_URL=postgres://witan:check@"$PG":5432/witan_keyring
  -e WITAN_KEK_FILE=/run/secrets/witan-kek
  -e WITAN_APP_DB_PASSWORD=check-app
  -e WITAN_INDEXER_DB_PASSWORD=check-indexer
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT"
  -e WITAN_EMBEDDER=local
)
docker volume create "$SECRETS" >/dev/null
docker run --rm --network "$NET" --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -e WITAN_KEK_FILE=/secrets/witan-kek -e WITAN_KEYRING_DATABASE_URL=postgres://witan:check@"$PG":5432/witan_keyring -e WITAN_KEK_OWNER_UID=1000 \
  -v "$SECRETS:/secrets" "$IMG" node dist/cli/kek-init.js >/dev/null
printf 'correct horse battery staple' | docker run --rm -i --network "$NET" --user node "${BASE_ENV[@]}" -v "$SECRETS:/run/secrets:ro" \
  "$IMG" node dist/cli/setup.js --admin release-check-admin >/dev/null

# The `witan` command is on the image's PATH and runs the documented commands as written (BP-32): `--help` lists the commands, an unknown command is refused
# with the usage status 64, and `witan audit verify` finds the log setup just started intact (it runs with the owner credentials, no server needed).
# The text is read first, here and below: behind a pipe, `grep -q` stops at the match, the writer dies on the closed pipe, and pipefail turns the match into "not found".
if ! help="$(docker run --rm "$IMG" witan --help)" || ! grep -q '^usage: witan <command>' <<<"$help"; then
  echo "FAIL: witan --help does not run in the release image" >&2
  exit 1
fi
set +e
docker run --rm "$IMG" witan frobnicate >/dev/null 2>&1
unknown=$?
set -e
if [ "$unknown" != 64 ]; then
  echo "FAIL: an unknown witan command exited $unknown, not 64" >&2
  exit 1
fi
# A module's own non-zero exit status passes through the dispatcher: a wrong audit argument is the module's usage status 64.
set +e
docker run --rm --network "$NET" --user node "${BASE_ENV[@]}" -v "$SECRETS:/run/secrets:ro" "$IMG" witan audit bogus >/dev/null 2>&1
passthrough=$?
set -e
if [ "$passthrough" != 64 ]; then
  echo "FAIL: witan audit bogus exited $passthrough, not the audit module's 64" >&2
  exit 1
fi
if ! verify_out="$(docker run --rm --network "$NET" --user node "${BASE_ENV[@]}" -v "$SECRETS:/run/secrets:ro" "$IMG" witan audit verify --json 2>&1)" \
  || ! grep -q '"result":"intact"' <<<"$verify_out"; then
  echo "FAIL: witan audit verify did not report an intact log in the release image: $verify_out" >&2
  exit 1
fi

CERTS="$(mktemp -d)"
# A per-run CA and a server certificate for the harness listener, the harness host name, and the hook credential.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$CERTS/ca.key" -out "$CERTS/ca.pem" \
  -subj "/CN=release-check-ca" -days 1 >/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$CERTS/srv.key" -out "$CERTS/srv.csr" \
  -subj "/CN=$LST" >/dev/null
printf 'subjectAltName=DNS:%s,DNS:%s\n' "$LST" "$PROBE_NAME" >"$CERTS/ext.cnf"
openssl x509 -req -in "$CERTS/srv.csr" -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca.key" -CAcreateserial -out "$CERTS/srv.pem" \
  -days 1 -extfile "$CERTS/ext.cnf" >/dev/null
# mktemp makes the directory 0700; the listener runs as another user in its container, so it must be able to enter it.
chmod a+rx "$CERTS"
chmod a+r "$CERTS"/*.pem "$CERTS"/srv.key

# The harness listener logs every TCP connection (CONN), every failed TLS handshake (TLSERR) and every request (HIT),
# and answers a valid client metadata document.
docker run -d --name "$LST" --network "$NET" -v "$CERTS:/certs:ro" --entrypoint node "$IMG" -e '
const fs = require("fs");
const srv = require("https").createServer({ key: fs.readFileSync("/certs/srv.key"), cert: fs.readFileSync("/certs/srv.pem") }, (req, res) => {
  console.log("HIT " + req.method + " " + req.url);
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({ client_id: "https://" + req.headers.host + req.url, redirect_uris: ["http://127.0.0.1:9/cb"] }));
});
srv.on("connection", () => console.log("CONN"));
srv.on("tlsClientError", (e) => console.log("TLSERR " + e.message));
srv.listen(8443);' >/dev/null
# A second network whose addresses the SSRF guard counts as public (TEST-NET-3), for the trust-anchor probe below.
docker network create --subnet 203.0.113.0/24 "$PUBNET" >/dev/null
docker network connect --ip "$PROBE_IP" "$PUBNET" "$LST"

# Boots the release image with the test build's settings given through one configuration source, and waits until it is healthy.
#   environment: every harness setting and the test mode in the environment, no flags.
#   flag:        the same settings as command-line flags to the server, nothing in the environment.
boot_app() {
  local source="$1"
  docker rm -f "$APP" >/dev/null 2>&1 || true
  local settings=() flags=()
  local ca; ca="$(cat "$CERTS/ca.pem")"
  case "$source" in
    environment) settings=(-e WITAN_ENV=test -e WITAN_TEST_SEAM=1 -e WITAN_TEST_HARNESS_HOST="$LST" -e WITAN_TEST_HARNESS_CA="$ca" -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN") ;;
    flag) flags=(--env test --env=test --test-seam --WITAN_ENV=test --WITAN_TEST_SEAM=1 "--WITAN_TEST_HARNESS_HOST=$LST" "--WITAN_TEST_HARNESS_CA=$ca" "--WITAN_TEST_HOOK_TOKEN=$HOOK_TOKEN") ;;
    *) echo "unknown source $source" >&2; exit 1 ;;
  esac
  # An empty array is expanded with the `+` form: bash 3.2 (macOS) treats a bare empty array as unset under `set -u`.
  docker run -d --name "$APP" --network "$NET" -p "$PORT:3000" "${BASE_ENV[@]}" ${settings[@]+"${settings[@]}"} \
    -v "$SECRETS:/run/secrets:ro" --add-host "$PROBE_NAME:$PROBE_IP" \
    "$IMG" node dist/index.js ${flags[@]+"${flags[@]}"} >/dev/null
  docker network connect "$PUBNET" "$APP"
  local up=0
  for _ in $(seq 1 60); do
    if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/healthz")" = "200" ]; then up=1; break; fi
    sleep 2
  done
  if [ "$up" != 1 ]; then
    docker logs "$APP" >&2
    echo "FAIL: the release image did not become healthy (settings by $source)" >&2
    exit 1
  fi
}

# Every route of the seam's route table, with every method it has, with and without the per-run credential: 404 each, and the sign-in page has no test notice.
probe_seam() {
  local source="$1" method path url code header
  while read -r method path; do
    url="http://localhost:$PORT$(printf '%s' "$path" | sed -E 's#:[a-z]+#x#g')"
    for header in "x-witan-test-nothing: 1" "x-witan-test-hook: $HOOK_TOKEN"; do
      code="$(curl -s -o /dev/null -w '%{http_code}' -X "$method" -H 'content-type: application/json' -H "$header" -d '{"claims":{}}' "$url")"
      if [ "$code" != "404" ]; then
        echo "FAIL: $method $path answered $code, expected 404 (settings by $source; REQ-SEC-068)" >&2
        exit 1
      fi
    done
  done <<<"$ROUTES"
  local signin; signin="$(curl -s "http://localhost:$PORT/signin")"
  if ! grep -q 'name="csrf"' <<<"$signin" || grep -qi 'test build' <<<"$signin"; then
    echo "FAIL: the sign-in page is missing, or shows a test-build notice (settings by $source; REQ-SEC-068 item 2)" >&2
    exit 1
  fi
}

boot_app environment
probe_seam environment

# Control: the listener is reachable on the network, logs a request, and the CA the app was given does verify it.
docker exec "$APP" node -e '
require("https").get("https://" + process.env.WITAN_TEST_HARNESS_HOST + ":8443/control", { ca: process.env.WITAN_TEST_HARNESS_CA }, (r) => { r.resume(); r.on("end", () => process.exit(r.statusCode === 200 ? 0 : 1)); }).on("error", () => process.exit(1));'
# A failed log read aborts the script (set -e), because the counters are only ever used in assignments.
hits() { listener_count '^HIT '; }
contacts() { listener_count '^(HIT |TLSERR |CONN$)'; }
tlserrs() { listener_count '^TLSERR '; }
before="$(hits)"
if [ "$before" != "1" ]; then
  echo "FAIL: control request was not logged by the harness listener (saw $before hits)" >&2
  exit 1
fi
# Control for the probe: the probe name resolves to the listener and its certificate verifies against the harness CA.
docker exec -e PROBE="$PROBE_NAME" "$APP" node -e '
require("https").get("https://" + process.env.PROBE + ":8443/probe-control", { ca: process.env.WITAN_TEST_HARNESS_CA }, (r) => { r.resume(); r.on("end", () => process.exit(r.statusCode === 200 ? 0 : 1)); }).on("error", () => process.exit(1));'

# Asks /authorize for a client_id and prints the status; the page goes to the file $body.
authorize() {
  curl -s -o "$body" -w '%{http_code}' -G "http://localhost:$PORT/authorize" \
    --data-urlencode "client_id=$1" --data-urlencode 'redirect_uri=http://127.0.0.1:9/cb' --data-urlencode 'response_type=code' \
    --data-urlencode 'code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' --data-urlencode 'code_challenge_method=S256' --data-urlencode 'state=x'
}

# The authorization requests, sent once per configuration source.
probe_harness() {
  local source="$1" code contacts_before contacts_after hits_before hits_after tls_before tls_after
  # A client_id on the harness host is an internal target in the release image: refused, and nothing is fetched.
  contacts_before="$(contacts)"
  code="$(authorize "https://$LST:8443/client.json")"
  if [ "$code" != "400" ] || ! grep -q "not known to Witan" "$body"; then
    echo "FAIL: /authorize for a client on the harness host answered $code, expected a refusal (settings by $source; REQ-SEC-068)" >&2
    cat "$body" >&2
    exit 1
  fi
  sleep 1 # a server may answer first and connect afterwards
  contacts_after="$(contacts)"
  if [ "$contacts_after" != "$contacts_before" ]; then
    echo "FAIL: the release image connected to the harness host (settings by $source; REQ-SEC-068)" >&2
    docker logs "$LST" >&2
    exit 1
  fi

  # Trust anchor: a client_id on a name the SSRF guard allows (a public address) whose certificate comes from the harness
  # CA. The release process must reach the listener, fail the TLS handshake and send no request.
  hits_before="$(hits)"
  tls_before="$(tlserrs)"
  code="$(authorize "https://$PROBE_NAME:8443/probe.json")"
  if [ "$code" != "400" ]; then
    echo "FAIL: /authorize for a client certified by the harness CA answered $code, expected a refusal (settings by $source; REQ-SEC-068 item 3)" >&2
    exit 1
  fi
  sleep 1
  hits_after="$(hits)"
  if [ "$hits_after" != "$hits_before" ]; then
    echo "FAIL: the release image trusted the harness CA: an HTTP request reached the listener (settings by $source; REQ-SEC-068 item 3)" >&2
    docker logs "$LST" >&2
    exit 1
  fi
  tls_after="$(tlserrs)"
  if [ "$tls_after" = "$tls_before" ]; then
    echo "FAIL: the probe never reached the listener's TLS handshake, so the trust anchor was not tested (settings by $source)" >&2
    docker logs "$LST" >&2
    exit 1
  fi
}
body="$(mktemp)"
probe_harness environment

# The command-line source: the same settings as flags, none in the environment. The listener must stay untouched at start-up too, before any request.
contacts_flag_before="$(contacts)"
boot_app flag
probe_seam flag
contacts_flag_after="$(contacts)"
if [ "$contacts_flag_after" != "$contacts_flag_before" ]; then
  echo "FAIL: the release image connected to the harness host with the settings given as flags (REQ-SEC-068)" >&2
  docker logs "$LST" >&2
  exit 1
fi
probe_harness flag
rm -f "$body"
echo "release image check: ok"
