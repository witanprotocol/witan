// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { sentBy } from "../src/outbound.js";

// Lines of real captures (tcpdump -i any -nn -tt -T domain), addresses included.
describe("sentBy", () => {
  it.each([
    ["1.0 eth0  Out IP 192.168.166.2.47842 > 10.0.0.1.443: Flags [S], seq 912372521, win 64240, options [mss 1460], length 0", "connect 10.0.0.1:443"],
    ["1.0 lo    In  IP 127.0.0.1.54630 > 127.0.0.1.443: Flags [S], seq 865058751, win 65495, length 0", "connect 127.0.0.1:443"],
    ["1.0 lo    In  IP6 ::1.51032 > ::1.443: Flags [S], seq 3863837279, win 65476, length 0", "connect [::1]:443"],
    ["1.0 eth0  Out IP 192.168.166.2.47842 > 10.0.0.1.443: Flags [P.], seq 1:518, ack 1, win 63, length 517", "data 10.0.0.1:443"],
    ["1.0 eth0  Out IP 192.168.166.2.47842 > 10.0.0.1.3000: Flags [S], seq 1, win 63, length 0", "connect 10.0.0.1:3000"],
    ["1.0 lo    In  IP 127.0.0.1.52031 > 127.0.0.11.36103: 48149+ A? sink-control.invalid. (38)", "dns sink-control.invalid"],
    ["1.0 lo    In  IP 127.0.0.1.52031 > 127.0.0.11.36103: 48149+ [1au] AAAA? abc12.db. (38)", "dns abc12.db"],
    ["1.0 eth0  Out IP 192.168.166.2.40000 > 10.0.0.9.514: UDP, length 20", "udp 10.0.0.9:514"],
  ])("reports %s", (line, what) => expect(sentBy(line)).toBe(what));

  it.each([
    "1.0 lo    In  IP 127.0.0.1.443 > 127.0.0.1.54630: Flags [R.], seq 0, ack 865058752, win 0, length 0",
    "1.0 eth0  Out IP 192.168.166.2.47842 > 10.0.0.1.443: Flags [.], ack 1, win 63, length 0",
    "1.0 eth0  Out IP 192.168.166.2.3000 > 192.168.166.1.50000: Flags [P.], seq 1:100, ack 1, win 63, length 99",
    "1.0 eth0  In  IP 192.168.166.1.50000 > 192.168.166.2.3000: Flags [S], seq 1, win 63, length 0",
    "1.0 eth0  In  IP 10.0.0.1.443 > 192.168.166.2.47842: Flags [P.], seq 1:100, ack 1, win 63, length 99",
    "1.0 lo    In  IP 127.0.0.1.49507 > 127.0.0.11.36103: 10402+ A? db. (20)",
    "1.0 lo    In  IP 127.0.0.11.53 > 127.0.0.1.52031: 48149 NXDomain 0/0/0 (38)",
    "1.0 eth0  Out ARP, Request who-has 192.168.166.1 tell 192.168.166.2, length 28",
  ])("leaves out %s", (line) => expect(sentBy(line)).toBeUndefined());
});
