#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Witan Authors
# TC-AUTH-034 (REQ-SEC-068). Builds the release image (no WITAN_TEST_SEAM) and proves the test-only components
# are not in it and cannot be switched on: no "__test" string in its JS, no dist/test-seam, none of the signing hook,
# harness-host exemption or harness CA names, and at runtime, with WITAN_ENV=test and every harness setting present,
# the /__test routes answer 404 and a client_id on the harness host is refused as an internal target without a
# single request reaching it. Configuration sources the server has: environment variables only (no file, flag,
# admin interface or CLI option exists yet); this script exercises that one source.
set -euo pipefail
cd "$(dirname "$0")/.."
# One run per host: the container, network and port names below are fixed.
source scripts/lib-lock.sh
source scripts/lib-listener-log.sh
acquire_lock release-check
trap release_lock EXIT

PG_IMAGE="$(sed -n 's/^ *image: \(pgvector\/pgvector:[^ ]*\)$/\1/p' deploy/compose/compose.yaml)" # the single pin Dependabot tracks
IMG=witan-release-check
NET=witan-release-check-net
PUBNET=witan-release-check-pub
PROBE_NAME="ca-probe.check.test"
PROBE_IP="203.0.113.10"
PG=witan-release-check-db
APP=witan-release-check-app
LST=witan-release-check-harness
CERTS=""
HOOK_TOKEN="release-check-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
PORT="${CHECK_PORT:-3101}"

cleanup() {
  docker rm -f "$APP" "$LST" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" "$PUBNET" >/dev/null 2>&1 || true
  if [ -n "$CERTS" ]; then rm -rf "$CERTS"; fi
}
on_exit() {
  cleanup
  release_lock
}
trap on_exit EXIT
cleanup

docker build -q -f packages/server/Dockerfile -t "$IMG" .

# Static check: no seam, no sources and no tests anywhere in the image filesystem (not only /app/dist).
# Third-party packages under node_modules are not ours to police, so they are excluded.
if docker run --rm --entrypoint sh "$IMG" -c 'grep -rIl "__test" /app --exclude-dir=node_modules | grep .'; then
  echo "FAIL: the string __test appears in the release image's own files" >&2
  exit 1
fi
# The test-only components must not exist at all: not by file, not by name (REQ-SEC-068).
if docker run --rm --entrypoint sh "$IMG" -c \
  'grep -rIlE "WITAN_TEST_(HARNESS|HOOK)|test_key_log|x-witan-test-hook|harness-cimd|sign-hook" /app --exclude-dir=node_modules | grep .'; then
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

# The local embedder (ruling #152). PENDING: the open source compliance review (Otto) has not cleared the model and runtime licences, so a release
# is not cut from this image yet; the checks below are the static ones that already hold. The full widening belongs to the slice 2a test seam task.
echo "PENDING: the embedder (all-MiniLM-L6-v2, onnxruntime-node, @huggingface/tokenizers) awaits the open source compliance review" >&2
# No GPU provider files and no image libraries (CUDA, TensorRT, DirectML, libvips) anywhere in the image.
gpu="$(docker run --rm --user root --entrypoint sh "$IMG" -c \
  'find / -xdev \( -path /proc -o -path /sys \) -prune -o \( -iname "*cuda*" -o -iname "*tensorrt*" -o -iname "*directml*" -o -iname "*libvips*" -o -iname "*providers_shared*" \) -print')"
if [ -n "$gpu" ]; then
  echo "FAIL: GPU provider or image library files exist in the release image:" >&2
  echo "$gpu" >&2
  exit 1
fi
# The model with its manifest, licence and attribution, and the licence texts; the runtime's own telemetry switched off.
if ! docker run --rm --entrypoint sh "$IMG" -c \
  'test -f /opt/witan/models/all-MiniLM-L6-v2/witan-model.json && test -f /opt/witan/models/all-MiniLM-L6-v2/LICENSE && test -f /opt/witan/models/all-MiniLM-L6-v2/ATTRIBUTION.txt && test -f /opt/witan/licenses/THIRD_PARTY_NOTICES.md && test -f /opt/witan/licenses/onnxruntime/ThirdPartyNotices.txt && test "$ORT_DISABLE_TELEMETRY" = 1'; then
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

# Every harness setting, through the one configuration source the server has (environment).
docker run -d --name "$APP" --network "$NET" -p "$PORT:3000" \
  -e DATABASE_URL=postgres://witan:check@"$PG":5432/witan \
  -e WITAN_PUBLIC_BASE_URL="http://localhost:$PORT" \
  -e WITAN_ENV=test \
  -e WITAN_TEST_HARNESS_HOST="$LST" \
  -e WITAN_TEST_HARNESS_CA="$(cat "$CERTS/ca.pem")" \
  -e WITAN_TEST_HOOK_TOKEN="$HOOK_TOKEN" \
  --add-host "$PROBE_NAME:$PROBE_IP" \
  "$IMG" >/dev/null
docker network connect "$PUBNET" "$APP"

up=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/healthz")" = "200" ]; then up=1; break; fi
  sleep 2
done
if [ "$up" != 1 ]; then
  docker logs "$APP" >&2
  echo "FAIL: release image did not become healthy" >&2
  exit 1
fi

for route in seed-directory clock tamper; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' -d '{}' "http://localhost:$PORT/__test/$route")"
  if [ "$code" != "404" ]; then
    echo "FAIL: POST /__test/$route answered $code, expected 404" >&2
    exit 1
  fi
done
# TC-AUTH-034 runtime: the signing hook and its log do not exist, even for a caller holding the credential.
for route in sign key-log; do
  for method in POST GET; do
    code="$(curl -s -o /dev/null -w '%{http_code}' -X "$method" -H 'content-type: application/json' -H "x-witan-test-hook: $HOOK_TOKEN" \
      -d '{"claims":{}}' "http://localhost:$PORT/__test/$route")"
    if [ "$code" != "404" ]; then
      echo "FAIL: $method /__test/$route answered $code, expected 404 (REQ-SEC-068)" >&2
      exit 1
    fi
  done
done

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
hits_control="$(hits)"
contacts_before="$(contacts)"
tls_before="$(tlserrs)"

# A client_id on the harness host is an internal target in the release image: refused, and nothing is fetched.
cid="https://$LST:8443/client.json"
body="$(mktemp)"
code="$(curl -s -o "$body" -w '%{http_code}' -G "http://localhost:$PORT/authorize" \
  --data-urlencode "client_id=$cid" --data-urlencode 'redirect_uri=http://127.0.0.1:9/cb' --data-urlencode 'response_type=code' \
  --data-urlencode 'code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' --data-urlencode 'code_challenge_method=S256' --data-urlencode 'state=x')"
if [ "$code" != "400" ] || ! grep -q "not known to Witan" "$body"; then
  echo "FAIL: /authorize for a client on the harness host answered $code, expected a refusal (REQ-SEC-068)" >&2
  cat "$body" >&2
  exit 1
fi
contacts_after="$(contacts)"
if [ "$contacts_after" != "$contacts_before" ]; then
  echo "FAIL: the release image connected to the harness host (REQ-SEC-068)" >&2
  docker logs "$LST" >&2
  exit 1
fi

# Trust anchor: a client_id on a name the SSRF guard allows (a public address) whose certificate comes from the harness
# CA. The release process must reach the listener, fail the TLS handshake and send no request.
cid="https://$PROBE_NAME:8443/probe.json"
code="$(curl -s -o "$body" -w '%{http_code}' -G "http://localhost:$PORT/authorize" \
  --data-urlencode "client_id=$cid" --data-urlencode 'redirect_uri=http://127.0.0.1:9/cb' --data-urlencode 'response_type=code' \
  --data-urlencode 'code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' --data-urlencode 'code_challenge_method=S256' --data-urlencode 'state=x')"
if [ "$code" != "400" ]; then
  echo "FAIL: /authorize for a client certified by the harness CA answered $code, expected a refusal (REQ-SEC-068 item 3)" >&2
  exit 1
fi
hits_after="$(hits)"
if [ "$hits_after" != "$hits_control" ]; then
  echo "FAIL: the release image trusted the harness CA: an HTTP request reached the listener (REQ-SEC-068 item 3)" >&2
  docker logs "$LST" >&2
  exit 1
fi
tls_after="$(tlserrs)"
if [ "$tls_after" = "$tls_before" ]; then
  echo "FAIL: the probe never reached the listener's TLS handshake, so the trust anchor was not tested" >&2
  docker logs "$LST" >&2
  exit 1
fi
rm -f "$body"
echo "release image check: ok"
