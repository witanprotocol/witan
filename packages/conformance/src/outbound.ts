// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What a server container sends out by itself: a packet capture beside it, in its own network namespace (loopback included), so the signal does not depend on the
// server or on who listens at the other end. The same capture as scripts/check-no-egress.sh. Left out: traffic to the database and the lookup of its name, answers on
// the server's own port and loopback connections to it, ICMP, ARP and lines that do not parse.
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);
const SERVER_PORT = "3000";
const DB = "db";
/** The name the watch looks up to prove itself; a late repeat of that question is not the server's. */
const CONTROL_NAME = "watch-control.invalid";
/** How long a window stays open after the act: a server may answer first and connect afterwards, from a timer or a queue. */
const TAIL_MS = 1000;
/** The same wait for a case that reads the counters of the host the server must not reach. */
export const lateRequests = (): Promise<void> => new Promise((r) => setTimeout(r, TAIL_MS));
/** Loopback address the watch itself connects to, to know that everything before has been printed. No case uses it. */
const MARK = "127.0.0.2";

/**
 * What one line of `tcpdump -i any -nn -T domain` says the server sent: `connect <address>:<port>` for an attempt to open a TCP connection, `data <address>:<port>`
 * for content on an open one, `dns <name>` for a question, `udp <address>:<port>`. Undefined for what came in, for answers on the server's port, and for ARP and ICMP.
 */
export function sentBy(line: string): string | undefined {
  const m = /^\S+ (\S+)\s+(\S+)\s+IP6? (\S+)\.(\d+) > (\S+)\.(\d+): (.*)$/.exec(line);
  if (!m) return undefined;
  const [, dev, direction, from, fromPort, to, toPort, rest] = m as unknown as string[] as [string, string, string, string, string, string, string, string];
  if (dev !== "lo" && direction !== "Out") return undefined;
  if (fromPort === SERVER_PORT || (dev === "lo" && toPort === SERVER_PORT)) return undefined;
  const target = `${to.includes(":") ? `[${to}]` : to}:${toPort}`;
  if (rest.startsWith("Flags [")) {
    if (/^Flags \[S[^.\]]*\]/.test(rest)) return `connect ${target}`;
    return Number(/, length (\d+)/.exec(rest)?.[1] ?? 0) > 0 ? `data ${target}` : undefined;
  }
  if (rest.startsWith("ICMP") || from === "127.0.0.11") return undefined;
  const name = / [A-Z0-9]+\? (\S+?)\.? \(\d+\)/.exec(rest)?.[1];
  return name === undefined ? `udp ${target}` : name === DB ? undefined : `dns ${name}`;
}

export class OutboundWatch {
  private readonly lines: string[] = [];
  private partial = "";
  private port = 1;
  private stats = "";
  private constructor(private readonly app: string, private readonly name: string, private readonly child: ChildProcess) {
    child.stdout?.on("data", (d: Buffer) => {
      const parts = (this.partial + d.toString("utf8")).split("\n");
      this.partial = parts.pop() ?? "";
      this.lines.push(...parts);
    });
    child.stderr?.on("data", (d: Buffer) => (this.stats += d.toString("utf8")));
  }

  /** Starts the capture beside the main deployment and proves that it sees a name lookup, an attempt to connect and content sent from the server's container. */
  static async start(): Promise<OutboundWatch> {
    const app = process.env["WITAN_CONFORMANCE_APP_CONTAINER"];
    const image = process.env["WITAN_CONFORMANCE_CAPTURE_IMAGE"];
    if (!app || !image) throw new Error("the outbound watch needs WITAN_CONFORMANCE_APP_CONTAINER and WITAN_CONFORMANCE_CAPTURE_IMAGE (set by scripts/conformance-run.sh)");
    const name = `${app}-watch`;
    await run("docker", ["rm", "-f", name]).catch(() => undefined);
    const child = spawn("docker", ["run", "--rm", "--name", name, "--network", `container:${app}`, "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", image,
      "tcpdump", "-i", "any", "-nn", "-l", "-tt", "--immediate-mode", "-s", "512", "-T", "domain", `not (port 5432 and host ${DB})`], { stdio: ["ignore", "pipe", "pipe"] });
    const w = new OutboundWatch(app, name, child);
    try {
      await new Promise<void>((resolve, reject) => {
        child.stderr?.on("data", () => {
          if (w.stats.includes("listening on")) resolve();
        });
        child.on("error", reject);
        child.on("close", () => reject(new Error(`the capture did not start: ${w.stats}`)));
      });
      // Without a route for private IPv6 addresses the kernel refuses such a connection before any packet exists. Best effort: a container may have no IPv6 at all.
      await run("docker", ["exec", name, "ip", "-6", "route", "add", "local", "fd00::/8", "dev", "lo"]).catch(() => undefined);
      const seen = await w.window(() => w.inServer(`require("dns").lookup("${CONTROL_NAME}", () => {});
        const s = require("net").createServer((c) => c.on("data", () => process.exit(0))).listen(0, "127.0.0.1", () => { console.log(s.address().port); require("net").connect(s.address().port, "127.0.0.1").write("x"); });`), 0);
      const at = `127.0.0.1:${seen.result.trim()}`;
      for (const want of [`dns ${CONTROL_NAME}`, `connect ${at}`, `data ${at}`]) if (!seen.sent.includes(want)) throw new Error(`the outbound watch did not see its own control "${want}" (saw: ${seen.sent.join("; ")})`);
      return w;
    } catch (e) {
      await w.stop();
      throw e;
    }
  }

  /** Runs a script with the server container's own Node and network, for controls. */
  async inServer(script: string): Promise<string> {
    return (await run("docker", ["exec", this.app, "node", "-e", script])).stdout;
  }

  /** What the server's container sent out while `act` ran and for a second after it, each target once. `tailMs` 0 is for an act whose process has ended with it. */
  async during<T>(act: () => Promise<T>, tailMs = TAIL_MS): Promise<{ result: T; sent: string[] }> {
    const { result, sent } = await this.window(act, tailMs);
    return { result, sent: sent.filter((x) => !x.startsWith(`dns ${CONTROL_NAME}`)) };
  }

  private async window<T>(act: () => Promise<T>, tailMs: number): Promise<{ result: T; sent: string[] }> {
    const from = await this.settled();
    const result = await act();
    if (tailMs > 0) await new Promise((r) => setTimeout(r, tailMs));
    const to = await this.settled();
    return { result, sent: [...new Set(this.lines.slice(from, to).map(sentBy).filter((x): x is string => x !== undefined && !x.startsWith(`connect ${MARK}:`)))] };
  }

  /**
   * The names looked up and the addresses a connection was tried to while `act` ran. Content on a connection that was open before, such as the end of an earlier fetch,
   * is left out: no new target can be reached with it.
   */
  async reachedDuring(act: () => Promise<unknown>): Promise<string[]> {
    return (await this.during(act)).sent.filter((x) => !x.startsWith("data "));
  }

  /**
   * Connects to the mark address from the container and waits until the capture has printed it: every earlier packet is printed too, unless the kernel dropped it. So the
   * capture is then asked for its counts (SIGUSR1), and a dropped packet, or no count, is an error.
   */
  private async settled(): Promise<number> {
    const mark = `connect ${MARK}:${String(++this.port)}`;
    const from = this.lines.length;
    const counted = this.stats.length;
    await run("docker", ["exec", this.name, "sh", "-c", `nc -z -w 1 ${MARK} ${String(this.port)}; kill -USR1 1`]); // nothing listens at the mark: refused
    for (const end = Date.now() + 10_000; Date.now() < end; await new Promise((r) => setTimeout(r, 10))) {
      const at = this.lines.findIndex((l, i) => i >= from && sentBy(l) === mark);
      const dropped = /(\d+) packets? dropped by kernel/.exec(this.stats.slice(counted))?.[1];
      if (dropped !== undefined && dropped !== "0") throw new Error(`the outbound watch missed packets: ${dropped} dropped by the kernel`);
      if (at >= 0 && dropped !== undefined) return at + 1;
    }
    throw new Error("the outbound watch lost its capture: it no longer prints what the server's container sends, or how many packets it missed");
  }

  async stop(): Promise<void> {
    await run("docker", ["rm", "-f", this.name]).catch(() => undefined);
    this.child.kill();
  }
}
