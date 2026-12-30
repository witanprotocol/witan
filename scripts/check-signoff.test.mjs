// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { checkSignoff } from "./check-signoff.mjs";

const repo = mkdtempSync(join(tmpdir(), "signoff-"));
after(() => rmSync(repo, { recursive: true, force: true }));

const OWNER = ["Olive Owner", "1+olive@users.noreply.github.com"];
const OUTSIDE = ["Jane Doe", "jane@example.com"];
const BOT = ["dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com"];
const by = ([name, email]) => `Signed-off-by: ${name} <${email}>`;

function git(args, [name, email] = OWNER) {
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_SYSTEM: "/dev/null",
    GIT_AUTHOR_NAME: name,
    GIT_AUTHOR_EMAIL: email,
    GIT_COMMITTER_NAME: OWNER[0],
    GIT_COMMITTER_EMAIL: OWNER[1],
  };
  execFileSync("git", ["-C", repo, ...args], { env, stdio: "pipe" });
}
git(["init", "-q"]);

const cases = [
  ["the owner's squash with the owner's sign-off", OWNER, `feat: x\n\nBody\n\n${by(OWNER)}`, true],
  ["no sign-off at all", OWNER, "feat: x\n\nBody", false],
  ["a sign-off quoted in the body is not a trailer", OWNER, `feat: x\n\n${by(OWNER)}\n\nMore body`, false],
  ["a sign-off without an address", OWNER, "feat: x\n\nSigned-off-by: Olive Owner", false],
  ["an outside commit without a sign-off", OUTSIDE, "fix: y", false],
  ["an outside commit with its author's sign-off", OUTSIDE, `fix: y\n\n${by(OUTSIDE)}`, true],
  ["an outside commit with only the owner's sign-off", OUTSIDE, `fix: y\n\n${by(OWNER)}`, false],
  // merge-signed adds the owner's line as its own paragraph after the pull request description.
  ["the author's sign-off above the owner's paragraph", OUTSIDE, `fix: y\n\n${by(OUTSIDE)}\n\n${by(OWNER)}`, true],
  ["CRLF line ends, as in a description edited on the web", OUTSIDE, `fix: y\r\n\r\n${by(OUTSIDE)}\r\n\r\n${by(OWNER)}`, true],
  ["the author's name with another address", OUTSIDE, `fix: y\n\n${by(["jane doe", "jane@work.example"])}`, true],
  ["the author's address with another name", OUTSIDE, `fix: y\n\n${by(["J. Doe", "Jane@Example.com"])}`, true],
  ["a bot commit certified by the owner", BOT, `chore: bump\n\n${by(OWNER)}`, true],
  ["a bot commit without a sign-off", BOT, "chore: bump", false],
];

for (const [title, author, message, passes] of cases) {
  test(title, () => {
    git(["commit", "-q", "--allow-empty", "--cleanup=verbatim", "-m", message], author);
    const reason = checkSignoff(repo, "HEAD");
    assert.equal(reason === null, passes, reason ?? "passed");
  });
}
