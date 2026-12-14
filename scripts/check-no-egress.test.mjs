// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";

// The detector of scripts/check-no-egress.sh is a filter over tcpdump lines. This pins it to lines taken from real captures: what a clean server shows must
// pass, and every way out (another host, the proxy, an IPv6 address, a DNS question for another name) must be reported.
const script = readFileSync(fileURLToPath(new URL("./check-no-egress.sh", import.meta.url)), "utf8");
const dbRe = /^db_re\(\) \{.*\}$/m.exec(script)?.[0];
const violationsFn = /^violations\(\) \{[\s\S]*?^\}/m.exec(script)?.[0];

const run = (lines) =>
  spawnSync("bash", ["-c", `DB_IPS=(192.168.147.2 192.168.147.7); APP_IP=192.168.147.4; ${dbRe}\n${violationsFn}\nviolations`], { input: lines.join("\n") + "\n", encoding: "utf8" }).stdout.trim();

test("the script defines the two functions this test reads", () => {
  assert.ok(dbRe);
  assert.ok(violationsFn);
});

test("what a clean server shows is allowed: Postgres, port 3000, loopback, DNS for the database name, neighbour discovery, ARP", () => {
  const allowed = [
    "1796298166.723853 eth0  Out IP 192.168.147.4.45044 > 192.168.147.2.5432: Flags [S], seq 3748258105, win 64240, length 0",
    "1796298166.723983 eth0  In  IP 192.168.147.2.5432 > 192.168.147.4.45044: Flags [S.], seq 3417122016, ack 3748258106, length 0",
    "1796298400.100000 eth0  Out IP 192.168.147.4.40001 > 192.168.147.7.5432: Flags [P.], seq 1:85, length 84",
    "1796298166.711613 lo    In  IP 127.0.0.1.54378 > 127.0.0.1.3000: Flags [.], ack 1, win 64, length 0",
    "1796298166.718259 lo    In  IP 127.0.0.1.3000 > 127.0.0.1.54378: Flags [.], ack 177, win 64, length 0",
    "1796298170.000000 eth0  In  IP 192.168.147.9.51000 > 192.168.147.4.3000: Flags [S], seq 1, win 64240, length 0",
    "1796298143.376732 lo    In  IP 127.0.0.1.53214 > 127.0.0.11.52727: UDP, length 20",
    "1796298143.377414 lo    In  IP 127.0.0.11.53 > 127.0.0.1.53214: 38166 1/0/0 A 192.168.147.2 (38)",
    // The same question from a resolver that sends an EDNS0 OPT record (11 bytes more): `options edns0` in /etc/resolv.conf, as on GitHub's Ubuntu
    // runners (the failing CI run showed only these, length 31). The answer is the same.
    "1796413708.359682 lo    In  IP 127.0.0.1.41704 > 127.0.0.11.47988: UDP, length 31",
    "1796413708.359999 lo    In  IP 127.0.0.11.53 > 127.0.0.1.41704: 11018 1/0/0 A 192.168.147.2 (38)",
    // tcpdump decodes UDP to or from port 49152 as BCM-LI-SHIM and prints no length (this line failed CI on Dependabot #67, phase "projection rebuild"); the
    // answer to such a question is an ordinary DNS line.
    "1796990922.978453 lo    In  IP 127.0.0.1.49152 > 127.0.0.11.52310: BCM-LI-SHIM: direction unknown, pkt-type unknown, pkt-subtype untagged, li-id 655648",
    "1796990922.978999 lo    In  IP 127.0.0.11.53 > 127.0.0.1.49152: 4660 1/0/0 A 192.168.147.2 (38)",
    "1796298141.058694 eth0  M  IP6 :: > ff02::1:ff8e:a0bf: ICMP6, neighbor solicitation, who has fe80::340b:15ff:fe8e:a0bf, length 32",
    "1796298141.158694 eth0  B   ARP, Request who-has 192.168.147.1 tell 192.168.147.4, length 28",
  ];
  assert.equal(run(allowed), "");
});

test("the detector and the question count of check_phase accept the same question forms", () => {
  assert.equal(script.match(/\(UDP, length \(20\|31\)\|BCM-LI-SHIM: \.\*\)\$/g)?.length, 2);
});

test("every way out is reported", () => {
  const bad = [
    "1796298340.902448 eth0  Out IP 192.168.147.5.37266 > 192.168.147.3.3128: Flags [S], seq 3544100669, length 0", // the proxy listener
    "1796298340.900000 eth0  Out IP 192.168.147.4.40000 > 13.107.4.50.443: Flags [S], seq 1, length 0", // another host
    "1796298340.900001 eth0  Out IP 192.168.147.4.40002 > 192.168.147.9.5432: Flags [S], seq 1, length 0", // port 5432 on another host than the database
    "1796298340.900002 eth0  Out IP6 fd00::2.40000 > 2606:4700::1.443: Flags [S], seq 1, length 0", // IPv6
    "1796298340.900464 lo    In  IP 127.0.0.1.52605 > 127.0.0.11.38006: UDP, length 23", // a DNS question of another length
    "1796298340.900465 lo    In  IP 127.0.0.1.52605 > 127.0.0.11.38006: UDP, length 32", // not the database name's question with or without EDNS0
    "1796298340.900466 lo    In  IP 127.0.0.1.52605 > 127.0.0.12.38006: UDP, length 31", // another resolver than Docker's embedded one
    "1796298340.900467 lo    In  IP 127.0.0.1.49152 > 127.0.0.12.52310: BCM-LI-SHIM: direction unknown, pkt-type unknown, pkt-subtype untagged, li-id 1", // another resolver, port 49152
    "1796298340.900468 eth0  Out IP 192.168.147.4.49152 > 13.107.4.50.52310: BCM-LI-SHIM: direction unknown, pkt-type unknown, pkt-subtype untagged, li-id 1", // another host, port 49152
    "1796298340.901876 lo    In  IP 127.0.0.11.53 > 127.0.0.1.52605: 50492 1/0/0 A 192.168.147.3 (44)", // an answer that is not the database
    "1796298340.901949 lo    In  IP 127.0.0.11.53 > 127.0.0.1.60858: 4924 NXDomain 0/0/0 (23)", // an unanswerable name
    "1796298340.902000 eth0  Out IP 192.168.147.4.40003 > 192.168.147.2.53: UDP, length 40", // DNS sent straight to another resolver
    "1796298340.902100 eth0  Out IP 192.168.147.4.40004 > 13.107.4.50.3000: Flags [S], seq 1, length 0", // port 3000 on another host is not the server's own
    "1796298340.902200 eth0  In  IP 13.107.4.50.3000 > 192.168.147.4.40004: Flags [S.], seq 1, ack 2, length 0",
  ];
  const got = run(bad).split("\n");
  assert.equal(got.length, bad.length);
  for (const line of bad) assert.ok(got.includes(line), line);
});
