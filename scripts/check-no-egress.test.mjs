// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

// The detector of scripts/check-no-egress.sh is a filter over tcpdump lines. This pins it to lines taken from real captures: what a clean server shows must
// pass, and every way out (another host, the proxy, an IPv6 address, a DNS question for another name) must be reported.
const script = readFileSync(fileURLToPath(new URL("./check-no-egress.sh", import.meta.url)), "utf8");
const parts = [/^none_ok\(\) \{.*\}$/m, /^db_re\(\) \{.*\}$/m, /^CAP_HEAD=.*$/m, /^question_re\(\) \{.*\}$/m, /^answer_re\(\) \{[\s\S]*?^\}/m, /^violations\(\) \{[\s\S]*?^\}/m].map((re) => re.exec(script)?.[0]);

const run = (lines, phase = "startup, model load") =>
  spawnSync("bash", ["-c", `DB_IPS=(192.168.147.2 192.168.147.7); APP_IP=192.168.147.4; ${parts.join("\n")}\nviolations "$1"`, "bash", phase], { input: lines.join("\n") + "\n", encoding: "utf8" }).stdout.trim();

test("the script defines the parts this test reads", () => {
  for (const part of parts) assert.ok(part);
});

test("what a clean server shows is allowed: Postgres, port 3000, loopback, DNS for the database name, neighbour discovery, ARP", () => {
  const allowed = [
    "1796298166.723853 eth0  Out IP 192.168.147.4.45044 > 192.168.147.2.5432: Flags [S], seq 3748258105, win 64240, length 0",
    "1796298166.723983 eth0  In  IP 192.168.147.2.5432 > 192.168.147.4.45044: Flags [S.], seq 3417122016, ack 3748258106, length 0",
    "1796298400.100000 eth0  Out IP 192.168.147.4.40001 > 192.168.147.7.5432: Flags [P.], seq 1:85, length 84",
    "1796298166.711613 lo    In  IP 127.0.0.1.54378 > 127.0.0.1.3000: Flags [.], ack 1, win 64, length 0",
    "1796298166.718259 lo    In  IP 127.0.0.1.3000 > 127.0.0.1.54378: Flags [.], ack 177, win 64, length 0",
    "1796298170.000000 eth0  In  IP 192.168.147.9.51000 > 192.168.147.4.3000: Flags [S], seq 1, win 64240, length 0",
    "1796298143.376732 lo    In  IP 127.0.0.1.53214 > 127.0.0.11.52727: 38166+ A? db. (20)",
    "1796298143.377414 lo    In  IP 127.0.0.11.53 > 127.0.0.1.53214: 38166 1/0/0 A 192.168.147.2 (38)",
    // The same question from a resolver that sends an EDNS0 OPT record (11 bytes more): `options edns0` in /etc/resolv.conf, as on GitHub's Ubuntu
    // runners (the failing CI run showed only these, length 31). The answer is the same.
    "1796413708.359682 lo    In  IP 127.0.0.1.41704 > 127.0.0.11.47988: 11018+ [1au] A? db. (31)",
    "1796413708.359999 lo    In  IP 127.0.0.11.53 > 127.0.0.1.41704: 11018 1/0/0 A 192.168.147.2 (38)",
    // Port 49152, an ordinary ephemeral port: without `-T domain` tcpdump reads it as BCM-LI-SHIM and shows no question (this failed CI on Dependabot #67).
    "1796990922.978453 lo    In  IP 127.0.0.1.49152 > 127.0.0.11.52310: 4660+ [1au] A? db. (31)",
    "1796990922.978999 lo    In  IP 127.0.0.11.53 > 127.0.0.1.49152: 4660 1/0/0 A 192.168.147.2 (38)",
    "1796298141.058694 eth0  M  IP6 :: > ff02::1:ff8e:a0bf: ICMP6, neighbor solicitation, who has fe80::340b:15ff:fe8e:a0bf, length 32",
    "1798821918.817837 eth0  M   IP6 fe80::c9c:8aff:fef3:8364 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28",
    "1796298141.158694 eth0  B   ARP, Request who-has 192.168.147.1 tell 192.168.147.4, length 28",
  ];
  assert.equal(run(allowed), "");
});

test("the detector and the counts of check_phase use the same question and answer patterns", () => {
  assert.equal(script.match(/grep -(v -|c)E "\$\(question_re\)"/g)?.length, 2);
  assert.equal(script.match(/grep -(v -|c)E "\$\(answer_re "\$(1|phase)"\)"/g)?.length, 2);
});

test("a ServFail of the database name's length is allowed while Postgres is restarted, and in no other phase", () => {
  const down = "1798818414.362247 lo    In  IP 127.0.0.11.53 > 127.0.0.1.33168: 47455 ServFail- 0/0/0 (20)";
  assert.equal(run([down], "projection rebuild"), "");
  for (const phase of ["startup, model load", "search (brain_search with the canary)", "idle 120s", "control"]) assert.equal(run([down], phase), down);
});

test("every way out is reported, also while Postgres is restarted", () => {
  const bad = [
    "1796298340.902448 eth0  Out IP 192.168.147.5.37266 > 192.168.147.3.3128: Flags [S], seq 3544100669, length 0", // the proxy listener
    "1796298340.900000 eth0  Out IP 192.168.147.4.40000 > 13.107.4.50.443: Flags [S], seq 1, length 0", // another host
    "1796298340.900001 eth0  Out IP 192.168.147.4.40002 > 192.168.147.9.5432: Flags [S], seq 1, length 0", // port 5432 on another host than the database
    "1796298340.900002 eth0  Out IP6 fd00::2.40000 > 2606:4700::1.443: Flags [S], seq 1, length 0", // IPv6
    "1796298340.900464 lo    In  IP 127.0.0.1.52605 > 127.0.0.11.38006: 50492+ A? proxy. (23)", // a DNS question for another name
    "1796298340.900465 lo    In  IP 127.0.0.1.52605 > 127.0.0.11.38006: 50492+ [1au] A? dx. (31)", // another name of the same length
    "1796298340.900466 lo    In  IP 127.0.0.1.52605 > 127.0.0.12.38006: 50492+ [1au] A? db. (31)", // another resolver than Docker's embedded one
    "1796298340.900467 lo    In  IP 127.0.0.1.49152 > 127.0.0.12.52310: 4660+ A? db. (20)", // another resolver, port 49152
    "1796298340.900468 eth0  Out IP 192.168.147.4.49152 > 13.107.4.50.52310: 4660+ A? db. (20)", // another host, port 49152
    "1796298340.901876 lo    In  IP 127.0.0.11.53 > 127.0.0.1.52605: 50492 1/0/0 A 192.168.147.3 (44)", // an answer that is not the database
    "1796298340.901949 lo    In  IP 127.0.0.11.53 > 127.0.0.1.60858: 4924 NXDomain 0/0/0 (23)", // an unanswerable name
    "1796298340.902000 eth0  Out IP 192.168.147.4.40003 > 192.168.147.2.53: 4660+ A? db. (20)", // DNS sent straight to another resolver
    "1796298340.902100 eth0  Out IP 192.168.147.4.40004 > 13.107.4.50.3000: Flags [S], seq 1, length 0", // port 3000 on another host is not the server's own
    "1796298340.902200 eth0  In  IP 13.107.4.50.3000 > 192.168.147.4.40004: Flags [S.], seq 1, ack 2, length 0",
    "1798821927.540529 lo    In  IP 127.0.0.1.35926 > 127.0.0.11.38523: 34512+ [1au] A? db.abcdefghijklmnopqrstuvwxyz.dx.internal.cloudapp.net. (83)", // the database name with a search domain
    "1798821927.540561 lo    In  IP 127.0.0.11.53 > 127.0.0.1.35926: 34512 ServFail- 0/0/0 (72)", // and its answer
    "1798821927.540562 lo    In  IP 127.0.0.12.53 > 127.0.0.1.35926: 34512 ServFail- 0/0/0 (20)", // ServFail from another resolver
    "1798821927.540563 lo    In  IP 127.0.0.11.53 > 127.0.0.1.35926: 34512 NXDomain- 0/0/0 (20)", // another error
    "1798821927.540564 lo    In  IP 127.0.0.1.35926 > 127.0.0.11.38523: 34512+ TXT? db. (20)", // another record type
    "1798821927.540565 lo    In  IP 127.0.0.1.35926 > 127.0.0.11.38523: 34512+ A? db. (43)", // the database name with bytes after the question
    "1798821927.540566 eth0  Out IP 192.168.147.4.46165 > 192.168.147.9.7777: domain [length 2 < 12] (invalid)", // UDP that is no DNS, to another address
    // Names that hold the text of an allowed line (the first is from a real capture).
    "1798821967.516238 lo    In  IP 127.0.0.1.57478 > 127.0.0.11.42944: 50012+ A? a 127.0.0.1.3000 ICMP6, b. (43)",
    "1798821967.516239 lo    In  IP 127.0.0.1.57478 > 127.0.0.11.42944: 50012+ A? a ARP, IP 192.168.147.4.1 > 192.168.147.2.5432: b. (60)",
  ];
  for (const phase of ["startup, model load", "projection rebuild"]) assert.deepEqual(run(bad, phase).split("\n"), bad);
});

test("a capture that has stopped or is gone fails the check, in every phase and in the control", () => {
  const fn = /^need_capture\(\) \{[\s\S]*?^\}/m.exec(script)?.[0];
  const status = (docker) => spawnSync("bash", ["-c", `fail() { exit 1; }; docker() { ${docker}; }; ${fn}\nneed_capture cap phase`]).status;
  assert.equal(status("echo true"), 0);
  assert.equal(status("echo false"), 1);
  assert.equal(status("return 1"), 1);
  assert.match(script, /^ {2}all="\$\(cap_lines "\$CAP"\)" \|\| fail .*\n {2}need_capture "\$CAP" /m);
  assert.match(script, /^control_bad="\$\(cap_lines "\$CTLCAP" \| violations control\)" \|\| fail .*\nneed_capture "\$CTLCAP" /m);
});

// A listener that writes its lines one by one. `docker logs | grep -q` stops at the first match, the writer then fails on the closed pipe, and under pipefail
// the match counts as not found. The script must read everything first.
const bash = (body) => spawnSync("bash", ["-c", `set -euo pipefail\nfail() { echo "FAIL: $*"; exit 1; }\nPROXY=proxy; CTLCAP=ctlcap; CANARY=canary123\n${body}`], { encoding: "utf8" });
const logs = (...lines) => `docker() { ${lines.map((l) => `echo '${l}'; sleep 0.05`).join("; ") || ":"}; }`;

test("whatever the listener heard fails a phase, and the canary in it fails the run", () => {
  const fn = /^check_phase\(\) \{[\s\S]*?^\}/m.exec(script)?.[0];
  // Every writer is slow here, so a reader that ends early (the stub of `violations`, a `head`) is always gone before its text comes: a pipe between the two
  // ends the script with 141, which chance decides when both are quick.
  const slow = 'printf() { command sleep 0.05; builtin printf "$@"; }';
  const stubs = `${parts[0]}; SEEN=0; CAP=cap; sleep() { command sleep 0.0; }; cap_lines() { :; }; need_capture() { :; }; violations() { :; }; question_re() { echo x; }; answer_re() { echo x; }; ${slow}`;
  const phase = (docker, more = "") => bash(`${stubs}; ${more}\n${docker.replaceAll("sleep", "command sleep")}\n${fn}\ncheck_phase p`);
  assert.equal(phase(logs()).status, 0);
  const heard = phase(logs("PROXYCONN", "PROXYLINE CONNECT a:443 HTTP/1.1", "PROXYCONN"));
  assert.equal(heard.status, 1);
  assert.match(heard.stdout, /contacted the proxy listener/);
  assert.notEqual(phase("docker() { return 1; }").status, 0);
  // A list longer than a pipe holds: the first lines are shown, and the verdict still names the phase.
  const long = "seq -f 'line %06.0f of a long list' 1 20000";
  const found = phase(logs(), `violations() { ${long}; }`);
  assert.deepEqual([found.status, found.stderr.trim().split("\n").length], [1, 20]);
  assert.match(found.stdout, /^FAIL: phase 'p': traffic other than/);
  const loud = phase(`docker() { ${long}; }`);
  assert.deepEqual([loud.status, loud.stderr.trim().split("\n").length], [1, 5]);
  assert.match(loud.stdout, /^FAIL: phase 'p': the server contacted the proxy listener/);

  const canary = /^heard=.*\n.*CANARY.*$/m.exec(script)?.[0];
  assert.equal(bash(`${logs("PROXYCONN")}\n${canary}`).status, 0);
  assert.match(bash(`${logs("PROXYLINE canary123", "PROXYCONN")}\n${canary}`).stdout, /the canary reached/);
});

test("a log or a filter that fails ends the check, and only a search that found nothing counts as nothing", () => {
  const defs = `${parts.join("\n")}\n${/^cap_lines\(\) \{.*\}$/m.exec(script)?.[0]}\n${/^check_phase\(\) \{[\s\S]*?^\}/m.exec(script)?.[0]}`;
  const packet = "1796298166.723853 eth0  Out IP 192.168.147.4.45044 > 192.168.147.2.5432: Flags [S], seq 1, length 0";
  // `docker logs cap` is the capture, `docker logs proxy` the listener, which heard nothing.
  const phase = (capture, more = "") =>
    bash(`DB_IPS=(192.168.147.2); APP_IP=192.168.147.4; SEEN=0; CAP=cap\n${defs}\nsleep() { :; }; need_capture() { :; }; docker() { if [ "$2" = cap ]; then ${capture}; fi; }\n${more}\ncheck_phase p`);
  for (const nothing of ["echo 'listening on any'", `echo '${packet}'`]) assert.equal(phase(nothing).status, 0, nothing);
  assert.match(phase(`echo '${packet}'; return 1`).stdout, /^FAIL: phase 'p': the packet capture could not be read/);
  // A grep that fails, one pattern at a time: in the reading of the log, in each filter, and in the counts.
  const broken = (when) => phase(`echo '${packet}'`, `grep() { if [[ "$*" == ${when} ]]; then return 2; fi; command grep "$@"; }`);
  for (const when of ["*'{10}'*", "*'ARP, '*", "*5432*", "*3000*", "-v*'A\\?'*", "-v*1/0/0*", "-c*'A\\?'*", "-c*1/0/0*", "'-c .'"]) assert.notEqual(broken(when).status, 0, when);
  assert.match(broken("*5432*").stdout, /^FAIL: phase 'p': the packets could not be checked/);
});

test("the control needs both the capture filter and the proxy listener", () => {
  const verdict = /^need_capture "\$CTLCAP".*\n([\s\S]*?)^echo "PASS/m.exec(script)?.[1];
  const control = (bad, ...lines) => bash(`control_bad='${bad}'\n${logs(...lines)}\n${verdict}`);
  const telemetry = ["PROXYCONN", "PROXYLINE CONNECT mobile.events.data.microsoft.com:443 HTTP/1.1", "PROXYCONN"];
  assert.equal(control("a packet", ...telemetry).status, 0);
  assert.match(control("", ...telemetry).stdout, /FAIL: control did not fire: the capture filter/);
  assert.match(control("a packet", "PROXYCONN").stdout, /FAIL: control did not fire: the proxy listener/);
});

test("the server's own file changes: a list that cannot be read or filtered fails the check", () => {
  const block = /^changed=.*\n(?:.*\n)*?fi$/m.exec(script)?.[0];
  assert.ok(block);
  const run = (docker, more = "") => bash(`APP=app\n${parts[0]}\ndocker() { ${docker}; }\n${more}\n${block}`);
  assert.equal(run("echo 'C /tmp'; echo 'A /tmp/go'").status, 0);
  assert.equal(run(":").status, 0);
  assert.match(run("echo 'C /tmp'; echo 'A /app/offline.db'").stdout, /^FAIL: the server added or changed files/);
  for (const r of [run("echo 'C /tmp'; return 1"), run("echo 'C /tmp'", "grep() { return 2; }")]) assert.match(r.stdout, /^FAIL: the server's filesystem changes could not be read/);
});

test("the two images are compared only when each of the four paths was read in both", () => {
  const block = /^tree_hash\(\) \{[\s\S]*?^\}\n(?:.*\n)*?(?=\n)/m.exec(script)?.[0];
  assert.ok(block);
  const root = mkdtempSync(join(tmpdir(), "witan-tree-"));
  const paths = ["app/node_modules/.pnpm/onnxruntime-node@1", "app/node_modules/.pnpm/@huggingface+tokenizers@1", "app/dist/search", "opt/witan/models"];
  const image = (name) => {
    for (const p of paths) {
      mkdirSync(join(root, name, p), { recursive: true });
      writeFileSync(join(root, name, p, "file"), p);
    }
  };
  // The script of the container runs here, on a folder that stands for the image.
  const run = (more = "") => bash(`REL=rel; SEAM=seam; cd '${root}'\ndocker() { (cd "$5" && sh -c "$(sed -E 's# /(app|opt)/# \\1/#g' <<<"$7")"); }\n${more}\n${block}`);
  try {
    for (const name of ["rel", "seam"]) image(name);
    assert.equal(run().status, 0, run().stdout + run().stderr);
    writeFileSync(join(root, "seam", paths[0], "file"), "other");
    assert.match(run().stdout, /^FAIL: the runtime, the search code or the model differ/);
    image("seam");
    const unread = /^FAIL: the runtime, the search code or the model could not be read/;
    for (const p of paths) {
      for (const name of ["rel", "seam"]) renameSync(join(root, name, p, "file"), join(root, name, `${paths.indexOf(p)}`));
      assert.match(run().stdout, unread, `${p} is empty in both`);
      for (const name of ["rel", "seam"]) renameSync(join(root, name, p), join(root, name, "gone"));
      assert.match(run().stdout, unread, `${p} is missing in both`);
      for (const name of ["rel", "seam"]) renameSync(join(root, name, "gone"), join(root, name, p));
      for (const name of ["rel", "seam"]) image(name);
    }
    assert.match(run("docker() { return 1; }").stdout, unread);
    // A program and not a shell function: the container's `sh`, and the one of Linux, do not take functions over. It fails for the files, and the sum of the sums still works.
    mkdirSync(join(root, "bin"));
    writeFileSync(join(root, "bin", "sha256sum"), "#!/bin/sh\n[ $# = 0 ] || exit 1\necho same\n", { mode: 0o755 });
    assert.match(run(`PATH='${root}/bin':"$PATH"`).stdout, unread);
  } finally {
    rmSync(root, { recursive: true });
  }
});
