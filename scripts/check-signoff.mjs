// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The check after merge (#111): the commit that landed on main carries a Signed-off-by trailer, and a sign-off that names its author.
// For maintainer and agent work the author is the owner, so that is the owner's certification; for outside work it is the contributor's own.
// Nothing from the commit is printed, so that no name or message can act as a workflow command in the log.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const SIGNER = /^(.+?) <([^<>\s]+@[^<>\s]+)>$/;
// A bot's commit needs only one Signed-off-by trailer: there is no author to match.
const BOT = /^\d+\+[^@]+\[bot\]@users\.noreply\.github\.com$/;

/** Returns null when the commit is signed off as it should be, otherwise the reason it is not. */
export function checkSignoff(root, rev) {
  const format = "--format=%an%x00%ae%x00%(trailers:key=Signed-off-by,valueonly,unfold)%x00%B";
  const [name, email, trailers, message] = execFileSync("git", ["-C", root, "log", "-1", format, rev, "--"], { encoding: "utf8" }).split("\0");
  if (!trailers.split("\n").some((t) => SIGNER.test(t.trim()))) return "it has no Signed-off-by trailer";
  if (BOT.test(email)) return null;
  // Any line counts for the author, as for the DCO app: merge-signed puts the owner's line in a paragraph after the contributor's.
  const own = [...message.matchAll(/^Signed-off-by:(.*)$/gim)].some((line) => {
    const signer = SIGNER.exec(line[1].trim());
    return signer !== null && (signer[1].toLowerCase() === name.toLowerCase() || signer[2].toLowerCase() === email.toLowerCase());
  });
  return own ? null : "no Signed-off-by line names its author";
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const rev = process.argv[2] ?? "HEAD";
  const sha = execFileSync("git", ["rev-parse", "--verify", `${rev}^{commit}`], { encoding: "utf8" }).trim();
  const reason = checkSignoff(process.cwd(), sha);
  if (reason !== null) {
    console.error(`Commit ${sha} is not signed off: ${reason}. See "Contribution check (DCO)" in docs/licensing.md.`);
    process.exit(1);
  }
  console.log(`Commit ${sha} is signed off.`);
}
