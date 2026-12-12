// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// scripts/release.sh: the shell steps of the release workflow and of its dry run (decisions #305, #310). Docker is a fake on PATH; git is real.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const script = fileURLToPath(new URL("./release.sh", import.meta.url));
const VERSION = "1.2.3-alpha.1";
const REVISION = "0123456789abcdef0123456789abcdef01234567";
const D = (c) => `sha256:${c.repeat(64)}`;

// Runs one subcommand in a fresh folder. `docker` is the body of the fake docker script (its arguments are "$@"); `setup` prepares the folder.
function run(cmd, { docker = "exit 0", env = {}, setup = () => {} } = {}) {
  const root = mkdtempSync(join(tmpdir(), "release-sh-"));
  const bin = join(root, "bin");
  const work = join(root, "work");
  mkdirSync(bin);
  mkdirSync(work);
  writeFileSync(join(bin, "docker"), `#!/usr/bin/env bash\nset -u\n${docker}\n`);
  chmodSync(join(bin, "docker"), 0o755);
  // A no-op sleep, so retries do not slow the tests.
  writeFileSync(join(bin, "sleep"), "#!/usr/bin/env bash\n");
  chmodSync(join(bin, "sleep"), 0o755);
  const out = join(root, "github_output");
  const genv = join(root, "github_env");
  writeFileSync(out, "");
  writeFileSync(genv, "");
  setup(work);
  const r = spawnSync("bash", [script, cmd], {
    cwd: work,
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      GITHUB_OUTPUT: out,
      GITHUB_ENV: genv,
      IMAGE: "registry.test/witan",
      TAG: `v${VERSION}`,
      VERSION,
      REVISION,
      ...env,
    },
  });
  // A fake may log its calls to bin/calls, one per line.
  const calls = existsSync(join(bin, "calls")) ? readFileSync(join(bin, "calls"), "utf8") : "";
  const result = { ...r, output: readFileSync(out, "utf8"), envFile: readFileSync(genv, "utf8"), calls };
  rmSync(root, { recursive: true, force: true });
  return result;
}

const labels = (over = {}) =>
  JSON.stringify({
    "org.opencontainers.image.title": "Witan reference server",
    "org.opencontainers.image.description": "Reference server",
    "org.opencontainers.image.version": VERSION,
    "org.opencontainers.image.revision": REVISION,
    "org.opencontainers.image.source": "https://github.com/witanprotocol/witan",
    "org.opencontainers.image.licenses": "Apache-2.0",
    ...over,
  });

// A git repository whose HEAD holds the server package at VERSION and is origin/main; `after` may add commits or tags.
const ID = ["-c", "user.name=t", "-c", "user.email=t@example.test"];
function repo(after) {
  return (work) => {
    const git = (...a) => {
      const r = spawnSync("git", a, { cwd: work, encoding: "utf8" });
      assert.equal(r.status, 0, r.stderr);
    };
    mkdirSync(join(work, "packages/server"), { recursive: true });
    writeFileSync(join(work, "packages/server/package.json"), JSON.stringify({ name: "@witan/server", version: VERSION }));
    git("init", "-q", "-b", "main");
    git("add", ".");
    git(...ID, "commit", "-q", "-m", "version");
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    after(git);
  };
}
const annotated = (git, tag) => git(...ID, "tag", "-a", "-m", tag, tag);

test("check-tag accepts only an annotated tag of the server's version on main, and exports VERSION", () => {
  const ok = run("check-tag", { setup: repo((git) => annotated(git, `v${VERSION}`)) });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.envFile, `VERSION=${VERSION}\n`);

  const light = run("check-tag", { setup: repo((git) => git("tag", `v${VERSION}`)) });
  assert.equal(light.status, 1);
  assert.match(light.stderr, /lightweight tag/);

  const notVersion = run("check-tag", { env: { TAG: "release-1" }, setup: repo((git) => annotated(git, "release-1")) });
  assert.equal(notVersion.status, 1);
  assert.match(notVersion.stderr, /not a version tag/);

  const other = run("check-tag", { env: { TAG: "v1.2.4" }, setup: repo((git) => annotated(git, "v1.2.4")) });
  assert.equal(other.status, 1);
  assert.match(other.stderr, /does not match the server package version/);

  const offMain = run("check-tag", {
    setup: repo((git) => {
      git(...ID, "commit", "-q", "--allow-empty", "-m", "unreviewed");
      annotated(git, `v${VERSION}`);
    }),
  });
  assert.equal(offMain.status, 1);
  assert.match(offMain.stderr, /not on main/);
  for (const r of [light, notVersion, other, offMain]) assert.equal(r.envFile, "");
});

// A registry index for the tag: one manifest per linux platform, plus an attestation manifest.
const index = (archs) =>
  JSON.stringify({
    mediaType: "application/vnd.oci.image.index.v1+json",
    digest: D("a"),
    manifests: [
      ...archs.map(([arch, c]) => ({ digest: D(c), platform: { os: "linux", architecture: arch } })),
      { digest: D("f"), platform: { os: "unknown", architecture: "unknown" } },
    ],
  });

test("refuse-published passes only when the registry says the tag does not exist or is out of reach, and fails closed on any other error", () => {
  // GHCR answers a package that does not exist yet (the first push) with a refused pull token, never with "not found".
  for (const err of [
    `registry.test/witan:v${VERSION}: not found`,
    "MANIFEST_UNKNOWN: manifest unknown",
    "denied: requested access to the resource is denied",
    `failed to authorize: failed to fetch anonymous token: unexpected status from GET request to https://ghcr.io/token: 403 Forbidden`,
  ]) {
    const r = run("refuse-published", { docker: `echo "ERROR: ${err}" >&2; exit 1` });
    assert.equal(r.status, 0, `${err}: ${r.stderr}`);
    assert.match(r.stdout, /is not published yet/);
  }

  // A complete index under the tag is a published release. Anything else under it (a failed push leaves a single platform manifest) is refused too,
  // and said to be partial, so the owner knows to delete it rather than to bump the version.
  const found = (manifest) => `[ "$*" = "buildx imagetools inspect registry.test/witan:v${VERSION} --format {{ json .Manifest }}" ] || exit 9; echo '${manifest}'`;
  const exists = run("refuse-published", { docker: found(index([["amd64", "b"], ["arm64", "c"]])) });
  assert.equal(exists.status, 1);
  assert.match(exists.stderr, /already exists/);
  for (const [manifest, holds] of [
    [JSON.stringify({ mediaType: "application/vnd.oci.image.manifest.v1+json", digest: D("c"), config: {}, layers: [] }), /a single image manifest, not an index/],
    [index([["arm64", "c"]]), /linux platforms: arm64\)/],
    ["not json", /linux platforms: unreadable\)/],
  ]) {
    const r = run("refuse-published", { docker: found(manifest) });
    assert.equal(r.status, 1, manifest);
    assert.match(r.stderr, /exists but is not a complete release image/);
    assert.match(r.stderr, holds);
    assert.doesNotMatch(r.stderr, /already exists/);
  }

  for (const err of ["503 Service Unavailable", "toomanyrequests: rate limit", "i/o timeout"]) {
    const r = run("refuse-published", { docker: `echo "ERROR: ${err}" >&2; exit 1` });
    assert.equal(r.status, 1, err);
    assert.match(r.stderr, /Could not tell whether/);
  }
});

// The fake docker for check-local: `create` and `inspect` give the labels per platform, `run` gives the process.arch the native modules loaded under.
const localDocker = ({ arm64Labels = labels(), arm64Arch = "arm64" } = {}) => `
case "$1" in
  create) echo "cid-\${3#linux/}" ;;
  inspect) if [ "\${4:-}" = cid-arm64 ]; then echo '${arm64Labels}'; else echo '${labels()}'; fi ;;
  rm) ;;
  run) case "$*" in *"--platform linux/arm64"*) printf ${arm64Arch} ;; *) printf x64 ;; esac ;;
  *) exit 9 ;;
esac`;

test("check-local checks the labels and loads the native modules on both platforms of the local image", () => {
  const ok = run("check-local", { docker: localDocker() });
  assert.equal(ok.status, 0, ok.stderr);

  const badLabel = run("check-local", { docker: localDocker({ arm64Labels: labels({ "org.opencontainers.image.version": "0.0.0-local" }) }) });
  assert.equal(badLabel.status, 1);
  assert.match(badLabel.stderr, /labels of the local linux\/arm64 image are wrong/);

  const wrongArch = run("check-local", { docker: localDocker({ arm64Arch: "x64" }) });
  assert.equal(wrongArch.status, 1);
  assert.match(wrongArch.stderr, /linux\/arm64 image ran as x64/);
});

// The fake docker for push: the local image's id (in the containerd store, the index digest), the staging registry's index for the tag, and the
// registry's index for the tag after `imagetools create`. Every call is logged.
// `fails` is how many times the registry read-back fails before it answers (a counter file next to the fake).
const STAGE = "localhost:5000/witan-stage";
const pushDocker = ({ manifest = index([["amd64", "b"], ["arm64", "c"]]), localId = D("a"), staged = localId, fails = 0 } = {}) => `
echo "$*" >>"$(dirname "$0")/calls"
case "$*" in
  "image inspect registry.test/witan:v${VERSION} --format {{ .Id }}") echo '${localId}' ;;
  "tag registry.test/witan:v${VERSION} ${STAGE}:v${VERSION}") ;;
  "push ${STAGE}:v${VERSION}") ;;
  "buildx imagetools inspect ${STAGE}:v${VERSION} --format {{ json .Manifest }}") echo '{"digest":"${staged}"}' ;;
  "buildx imagetools create --tag registry.test/witan:v${VERSION} ${STAGE}@${localId}") ;;
  "buildx imagetools inspect registry.test/witan:v${VERSION} --format {{ json .Manifest }}")
    n="$(cat "$(dirname "$0")/reads" 2>/dev/null || echo 0)"; echo $((n + 1)) >"$(dirname "$0")/reads"
    if [ "$n" -lt ${fails} ]; then echo "ERROR: 502 Bad Gateway" >&2; exit 1; fi
    echo '${manifest}' ;;
  *) exit 9 ;;
esac`;

test("push records the index digest and each platform's manifest digest, and fails unless the pushed image is the checked one", () => {
  const ok = run("push", { docker: pushDocker() });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.output, `digest=${D("a")}\ndigest-amd64=${D("b")}\ndigest-arm64=${D("c")}\n`);
  // `docker push` (which writes each platform manifest to the tag before the index, and GHCR refuses the second tag write) only goes to the staging
  // registry; the registry gets the checked index by digest from there, in one `imagetools create`, and nothing else writes to it.
  const writes = ok.calls.split("\n").filter((c) => /^(push|tag|buildx imagetools create)/.test(c));
  assert.deepEqual(writes, [
    `tag registry.test/witan:v${VERSION} ${STAGE}:v${VERSION}`,
    `push ${STAGE}:v${VERSION}`,
    `buildx imagetools create --tag registry.test/witan:v${VERSION} ${STAGE}@${D("a")}`,
  ]);

  // The staging registry holding anything but the checked image stops the push before the registry is written to.
  const badStage = run("push", { docker: pushDocker({ staged: D("e") }) });
  assert.equal(badStage.status, 1);
  assert.match(badStage.stderr, /staged image .* is not the image that was checked.*Nothing was published/);
  assert.doesNotMatch(badStage.calls, /imagetools create/);

  // The tag is published by then, so a transient registry error on the read-back is retried rather than failing the job.
  const flaky = run("push", { docker: pushDocker({ fails: 4 }) });
  assert.equal(flaky.status, 0, flaky.stderr);
  assert.equal(flaky.output, ok.output);
  const down = run("push", { docker: pushDocker({ fails: 5 }) });
  assert.equal(down.status, 1);
  assert.match(down.stderr, /502 Bad Gateway/);
  assert.match(down.stderr, /Could not read back/);

  const other = run("push", { docker: pushDocker({ localId: D("e"), staged: D("e") }) });
  assert.equal(other.status, 1);
  assert.match(other.stderr, /is not the image that was checked/);

  const oneArch = run("push", { docker: pushDocker({ manifest: index([["amd64", "b"]]) }) });
  assert.equal(oneArch.status, 1);
  assert.match(oneArch.stderr, /holds 'amd64', not amd64 and arm64/);
  const otherAfterRetry = run("push", { docker: pushDocker({ localId: D("e"), staged: D("e"), fails: 2 }) });
  assert.equal(otherAfterRetry.status, 1);
  assert.match(otherAfterRetry.stderr, /is not the image that was checked/);
  for (const r of [badStage, down, other, oneArch, otherAfterRetry]) assert.equal(r.output, "");
});

test("check-pushed reads both platforms' labels from the registry", () => {
  const images = (arm64) => JSON.stringify({ "linux/amd64": { config: { Labels: JSON.parse(labels()) } }, "linux/arm64": { config: { Labels: arm64 } } });
  const docker = (arm64) => `[ "$*" = "buildx imagetools inspect registry.test/witan@${D("a")} --format {{ json .Image }}" ] || exit 9; echo '${images(arm64)}'`;
  const ok = run("check-pushed", { docker: docker(JSON.parse(labels())), env: { DIGEST: D("a") } });
  assert.equal(ok.status, 0, ok.stderr);
  const bad = run("check-pushed", { docker: docker(JSON.parse(labels({ "org.opencontainers.image.revision": "other" }))), env: { DIGEST: D("a") } });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /labels of the pushed linux\/arm64 image are wrong/);
});

test("check-sboms fails when an SBOM does not describe its own platform's native packages", () => {
  const sbom = (arch) => JSON.stringify({ spdxVersion: "SPDX-2.3", packages: [{ name: "@node-rs/argon2" }, { name: `@node-rs/argon2-linux-${arch}-gnu` }] });
  const files = (amd, arm) => (work) => {
    writeFileSync(join(work, "sbom-amd64.spdx.json"), sbom(amd));
    writeFileSync(join(work, "sbom-arm64.spdx.json"), sbom(arm));
  };
  const ok = run("check-sboms", { setup: files("x64", "arm64") });
  assert.equal(ok.status, 0, ok.stderr);
  const swapped = run("check-sboms", { setup: files("arm64", "x64") });
  assert.equal(swapped.status, 1);
  assert.match(swapped.stderr, /sbom-amd64\.spdx\.json does not describe linux\/amd64/);
});
