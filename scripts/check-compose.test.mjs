// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

const compose = readFileSync(fileURLToPath(new URL("../deploy/compose/compose.yaml", import.meta.url)), "utf8");
const override = readFileSync(fileURLToPath(new URL("../deploy/compose/compose.caddy.yaml", import.meta.url)), "utf8");

test("every host port binding of the app and the proxy defaults to loopback", () => {
  for (const [name, file] of [["witan", compose], ["caddy", override]]) {
    const service = file.split(new RegExp(`\\n {2}${name}:\\n`))[1].split(/\n {2}\w+:\n/)[0];
    const ports = [...service.matchAll(/^\s+- "([^"]+:\d+)"/gm)].map((m) => m[1]);
    assert.ok(ports.length > 0, `${name} publishes a port`);
    for (const p of ports) assert.match(p, /^(127\.0\.0\.1|\$\{WITAN_BIND:-127\.0\.0\.1\}):/, `${name} port ${p} must default to 127.0.0.1`);
  }
});

test("the database volume mounts at /var/lib/postgresql (the Postgres 18 image layout)", () => {
  const db = compose.split(/\n {2}db:\n/)[1].split(/\n {2}\w+:\n/)[0];
  assert.match(db, /^\s+- witan-db:\/var\/lib\/postgresql$/m);
});

test("the database has an init process, so a stopped health check cannot make PostgreSQL restart (#200)", () => {
  const db = compose.split(/\n {2}db:\n/)[1].split(/\n {2}[\w-]+:\n/)[0];
  assert.match(db, /^ {4}init: true$/m);
});

test("the database is asked over TCP, so its first setup does not count as healthy (#203)", () => {
  const db = compose.split(/\n {2}db:\n/)[1].split(/\n {2}[\w-]+:\n/)[0];
  assert.match(db, /"pg_isready -h 127\.0\.0\.1 /);
});

test("the Postgres image is pinned once, in compose.yaml, which Dependabot tracks", async () => {
  const { readdirSync } = await import("node:fs");
  const root = fileURLToPath(new URL("..", import.meta.url));
  const files = [
    ...readdirSync(`${root}scripts`).filter((f) => f.endsWith(".sh")).map((f) => `scripts/${f}`),
    "packages/server/test/helpers/db.ts",
  ];
  for (const f of files) {
    assert.doesNotMatch(readFileSync(`${root}${f}`, "utf8"), /pgvector\/pgvector:\d/, `${f} must read the image from compose.yaml`);
  }
  assert.match(compose, /^\s+image: pgvector\/pgvector:\d[^\s]*$/m);
});

// `pg_dump` refuses a server newer than itself, so the image's tools and the database move together (Dependabot groups both files).
test("the image takes its PostgreSQL tools from the same pgvector release and major version as the database", () => {
  const dockerfile = readFileSync(fileURLToPath(new URL("../packages/server/Dockerfile", import.meta.url)), "utf8");
  const db = /^\s+image: (pgvector\/pgvector:\S+)$/m.exec(compose)[1];
  assert.equal(/^FROM (pgvector\/pgvector:\S+) AS pgtools$/m.exec(dockerfile)?.[1], `${db}-trixie`);
  const major = /-pg(\d+)$/.exec(db)[1];
  assert.deepEqual([...new Set([...dockerfile.matchAll(/postgresql(?:\/|-client-)(\d+)/g)].map((m) => m[1]))], [major]);
});

test("the app service has a health check on /healthz, so `up --wait` means ready (fix round 3, item 6)", () => {
  const witan = compose.split(/\n {2}witan:\n/)[1].split(/\n {2}\w+:\n/)[0];
  assert.match(witan, /^\s+healthcheck:$/m);
  assert.match(witan, /\/healthz/);
  // The image has no curl or wget: the check runs node.
  assert.match(witan, /test:\s*\["CMD", "node"/);
  assert.match(witan, /start_period:/);
});

test("every `up` in the persistence script waits for healthy services before setup runs", () => {
  const script = readFileSync(fileURLToPath(new URL("check-compose-persistence.sh", import.meta.url)), "utf8");
  const ups = script.split("\n").filter((l) => /\$DC up\b/.test(l));
  assert.equal(ups.length, 2, "expected the first start and the restart");
  for (const l of ups) assert.match(l, /--wait\b/, `${l.trim()} must use --wait`);
});

const service = (name) => compose.split(new RegExp(`\\n {2}${name}:\\n`))[1].split(/\n {2}[\w-]+:\n/)[0];

test("only the backup service reaches the backup folder: it is outside the database volume, ignored by git, and not started by `up`", () => {
  const backup = service("backup");
  assert.match(backup, /^\s+- \$\{WITAN_BACKUPS_DIR:-\.\/backups\}:\/backups$/m);
  assert.match(backup, /^\s+- \$\{WITAN_SECRETS_DIR:-\.\/secrets\}:\/run\/secrets:ro$/m);
  assert.match(backup, /^\s+profiles: \["backup"\]$/m);
  assert.doesNotMatch(backup, /^\s+(ports|depends_on):$/m, "no port, and it runs with everything else down");
  assert.match(backup, /^\s+image: \$\{COMPOSE_PROJECT_NAME\}-witan$/m, "the image Compose builds for the witan service, so both are the same release");
  assert.doesNotMatch(service("witan"), /^\s+image:/m);
  for (const name of ["db", "kek-init", "witan"]) assert.doesNotMatch(service(name), /\/backups|WITAN_BACKUP_RECIPIENT/, name);
  assert.match(readFileSync(fileURLToPath(new URL("../.gitignore", import.meta.url)), "utf8"), /^deploy\/compose\/backups\/$/m);
});

test("the erasure log lies outside the database volume and the backup folder: only the server writes it, and the backup reads it", () => {
  const folder = "${WITAN_ERASURE_LOG_DIR_HOST:-./erasure-log}:/erasure-log";
  const mounts = (name) => service(name).split("\n").filter((l) => /^\s+- .*:\/erasure-log/.test(l)).map((l) => l.trim().slice(2));
  assert.deepEqual(["db", "kek-init", "witan", "backup"].map(mounts), [[], [folder], [folder], [`${folder}:ro`]]);
  for (const name of ["kek-init", "witan", "backup"]) assert.match(service(name), /^\s+WITAN_ERASURE_LOG_DIR: \/erasure-log$/m, name);
  for (const [file, line] of [[".gitignore", "deploy/compose/erasure-log/"], [".dockerignore", "deploy/compose/erasure-log"]]) {
    assert.ok(readFileSync(fileURLToPath(new URL(`../${file}`, import.meta.url)), "utf8").split("\n").includes(line), file);
  }
  for (const f of ["persistence", "keys", "backup"]) {
    assert.match(readFileSync(fileURLToPath(new URL(`check-compose-${f}.sh`, import.meta.url)), "utf8"), /^export .*WITAN_ERASURE_LOG_DIR_HOST/m, `${f}: a folder of its own`);
  }
});

test("a check script that ends with `down -v` takes its project name from nowhere else", () => {
  for (const f of ["persistence", "keys", "backup"]) {
    const script = readFileSync(fileURLToPath(new URL(`check-compose-${f}.sh`, import.meta.url)), "utf8");
    assert.match(script, /^export COMPOSE_PROJECT_NAME="witan-[a-z]+-check"$/m, f);
  }
});

test("kek-init is a one-shot with the narrowest rights that can create the file (ruling #133)", () => {
  const init = service("kek-init");
  assert.match(init, /^\s+restart: "no"$/m);
  assert.match(init, /^\s+user: "0:0"$/m);
  assert.match(init, /^\s+read_only: true$/m);
  assert.match(init, /^\s+cap_drop: \[ALL\]$/m);
  assert.match(init, /^\s+cap_add: \[CHOWN, DAC_OVERRIDE, FOWNER\]$/m);
  assert.match(init, /no-new-privileges:true/);
  assert.match(init, /WITAN_KEK_OWNER_UID: \$\{WITAN_UID:-1000\}/);
  assert.match(init, /dist\/cli\/kek-init\.js/);
});

test("the app service waits for kek-init to complete, mounts the key folder read-only and has no core dumps or extra swap", () => {
  const witan = service("witan");
  assert.match(witan, /kek-init:\n\s+condition: service_completed_successfully/);
  assert.match(witan, /\$\{WITAN_SECRETS_DIR:-\.\/secrets\}:\/run\/secrets:ro/);
  assert.doesNotMatch(witan, /^\s+secrets:$/m, "the key is a read-only folder mount, not a compose secret: Compose creates containers before kek-init runs");
  assert.match(witan, /WITAN_KEK_FILE: \/run\/secrets\/witan-kek/);
  assert.match(witan, /WITAN_KEYRING_DATABASE_URL:/);
  assert.match(witan, /ulimits:\n\s+core: 0/);
  const mem = /mem_limit: (\S+)/.exec(witan)?.[1];
  assert.ok(mem, "mem_limit is set");
  assert.equal(/memswap_limit: (\S+)/.exec(witan)?.[1], mem, "memswap_limit equals mem_limit");
});

// GitHub CI (Linux): the key file is 0400 and owned by the service uid, so the runner user cannot copy or compare it ("cp: cannot open ... for reading:
// Permission denied"); documented backup of it needs sudo. The keys check therefore copies and compares it only inside a container, which also keeps
// the owner and mode on restore. A host-side `cp`, `cmp` or `cat` outside a quoted container command would fail on Linux and pass on macOS.
test("the keys check reads, copies and compares the key file only inside a container", () => {
  const keys = readFileSync(fileURLToPath(new URL("./check-compose-keys.sh", import.meta.url)), "utf8");
  const hostSide = keys
    .split("\n")
    .filter((l) => !l.trim().startsWith("#"))
    .map((l) => l.replace(/'[^']*'/g, "''"))
    .filter((l) => /(^|[\s;&|(])(cp|cmp|cat|sudo)\s/.test(l));
  assert.deepEqual(hostSide, []);
  assert.match(keys, /^in_secrets\(\) \{/m);
});

test("the database logs no statement text or row values and archives no write-ahead log", () => {
  const db = service("db");
  for (const flag of [
    "log_statement=none",
    "log_parameter_max_length=0",
    "log_parameter_max_length_on_error=0",
    "log_min_duration_statement=-1",
    "log_min_error_statement=panic",
    "log_error_verbosity=terse",
    "archive_mode=off",
  ]) {
    assert.match(db, new RegExp(`^\\s+- ${flag}$`, "m"), `${flag} is set`);
  }
  assert.match(db, /ulimits:\n\s+core: 0/);
  const mem = /mem_limit: (\S+)/.exec(db)?.[1];
  assert.equal(/memswap_limit: (\S+)/.exec(db)?.[1], mem);
});

test("the secrets folder is git-ignored, and the smoke scripts use their own folder and wait for health", () => {
  const root = fileURLToPath(new URL("..", import.meta.url));
  assert.match(readFileSync(`${root}.gitignore`, "utf8"), /^deploy\/compose\/secrets\/$/m);
  for (const f of ["check-compose-persistence.sh", "check-compose-keys.sh"]) {
    const script = readFileSync(`${root}scripts/${f}`, "utf8");
    assert.match(script, /WITAN_SECRETS_DIR="\$\(mktemp -d\)"/, `${f} uses its own secrets folder`);
    for (const l of script.split("\n").filter((x) => /\$DC up\b/.test(x))) assert.match(l, /--wait\b/, `${l.trim()} must use --wait`);
  }
});

// #100: the plain localhost quickstart starts the database, the key step and the server only. Caddy (ports 80 and 443) is defined only in the opt-in override file,
// together with the fixed subnet and address that let WITAN_TRUSTED_PROXIES name it, so the base file alone cannot start a proxy the server does not trust.
test("the default stack has no Caddy, no fixed subnet and no ports 80 or 443; the Caddy override defines Caddy with the subnet and the trusted proxy together", () => {
  assert.doesNotMatch(compose, /^ {2}caddy:$/m, "no caddy service in the file that the default stack reads");
  assert.doesNotMatch(compose, /caddy-(data|config)/, "no Caddy volumes in the base file");
  assert.match(service("tunnel"), /^\s+profiles: \["tunnel"\]$/m);
  assert.doesNotMatch(compose, /^\s+subnet:/m, "no subnet in the file that the default stack reads");
  assert.doesNotMatch(compose, /ipv4_address/, "no fixed address in the file that the default stack reads");
  assert.match(service("witan"), /WITAN_TRUSTED_PROXIES: \$\{WITAN_TRUSTED_PROXIES:-\}/);
  for (const name of ["db", "kek-init", "witan"]) assert.doesNotMatch(service(name), /:(80|443)"/, `${name} publishes no port 80 or 443`);
  assert.match(override, /^ {2}caddy:$/m);
  assert.match(override, /image: caddy:\d/);
  assert.match(override, /:80"/);
  assert.match(override, /:443"/);
  const address = /ipv4_address: \$\{WITAN_PROXY_ADDRESS:-([\d.]+)\}/.exec(override)?.[1];
  assert.ok(address, "Caddy gets its address from WITAN_PROXY_ADDRESS");
  assert.match(override, /subnet: \$\{WITAN_PROXY_SUBNET:-[\d.]+\/\d+\}/);
  // Caddy's address first, then any proxy the operator listed in .env (a CDN in front of Caddy): the override must not discard the operator's list.
  assert.match(
    override,
    new RegExp(`WITAN_TRUSTED_PROXIES: \\$\\{WITAN_PROXY_ADDRESS:-${address.replaceAll(".", "\\.")}\\}\\$\\{WITAN_TRUSTED_PROXIES:\\+,\\$\\{WITAN_TRUSTED_PROXIES\\}\\}$`, "m"),
    "the trusted proxies are the address Caddy gets plus the operator's own list",
  );
  // With no address set, the server takes the https address Caddy serves: a server on plain http would refuse every request that comes through Caddy.
  assert.ok(
    override.includes("\n      WITAN_PUBLIC_BASE_URL: ${WITAN_PUBLIC_BASE_URL:-https://${WITAN_HOSTNAME:-localhost}${WITAN_HTTPS_PORT:+:${WITAN_HTTPS_PORT}}}\n"),
    "the server's address defaults to the one Caddy serves, and one the operator sets wins",
  );
  // A value in the example would win over that default for everybody who copies it.
  const example = readFileSync(fileURLToPath(new URL("../deploy/compose/.env.example", import.meta.url)), "utf8");
  assert.doesNotMatch(example, /^WITAN_PUBLIC_BASE_URL=/m);
});
