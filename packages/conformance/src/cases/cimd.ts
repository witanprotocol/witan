// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-014 (CIMD validation) and TC-AUTH-026 (loopback redirect port), through documents on the harness host.
import { isIP } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { TestClient } from "../adapter.js";
import { lateRequests, OutboundWatch } from "../outbound.js";
import type { CaseEnv } from "./support.js";

const name = (envVar: string, fallback: string): string => process.env[envVar] ?? fallback;
/** A name the server container resolves to a private address (run script: --add-host, nothing listens there). */
const PRIVATE_NAME = (): string => name("WITAN_CONFORMANCE_PRIVATE_NAME", "internal.conformance.test");
/** A peer host on an address the SSRF guard permits (run script: host:port) and where its connection count is read. */
const peer = (): { addr: string; stats: string } => {
  const addr = process.env["WITAN_CONFORMANCE_PEER_ADDR"];
  const stats = process.env["WITAN_CONFORMANCE_PEER_STATS"];
  if (!addr || !stats) throw new Error("TC-AUTH-014 (e) needs WITAN_CONFORMANCE_PEER_ADDR and WITAN_CONFORMANCE_PEER_STATS (set by scripts/conformance-run.sh)");
  return { addr, stats };
};
const peerStats = async (): Promise<{ connections: number; requests: number; tlsErrors: number }> =>
  (await (await fetch(`${peer().stats}/stats`)).json()) as { connections: number; requests: number; tlsErrors: number };
const peerConnections = async (): Promise<number> => (await peerStats()).connections;
const peerReset = async (): Promise<void> => void (await fetch(`${peer().stats}/reset`, { method: "POST" }));

/** A second name for the harness host's own address (run script: --add-host ...:host-gateway). */
const ALIAS_NAME = (): string => name("WITAN_CONFORMANCE_ALIAS_NAME", "alias.conformance.test");

const json = (body: unknown): { status: number; headers: Record<string, string>; body: string } => ({
  status: 200,
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

const docOf = (clientId: string): ReturnType<typeof json> =>
  json({ client_id: clientId, client_name: "Harness client", redirect_uris: ["https://client.example.test/cb"], token_endpoint_auth_method: "none" });

export function cimdCases(env: CaseEnv): void {
  const { get } = env;

  /** A rejected authorization request that did not go to the sign-in page and did not redirect to the client. */
  const expectRefusedEarly = (res: Response, label: string, redirectUri: string): void => {
    expect(env.isRejected(res), `${label}: refused`).toBe(true);
    const loc = res.headers.get("location") ?? "";
    expect(loc, `${label}: not sent to sign in`).not.toContain("/signin");
    expect(loc, `${label}: no redirect to the client`).not.toContain(redirectUri);
  };
  /** The request is sent twice: with no session (before the user is asked to sign in) and with one. */
  const refusedBothWays = async (client: TestClient, label: string, overrides: Record<string, string | null> = {}, maxMs = 10_000): Promise<void> => {
    const started = Date.now();
    const anon = await get().authorize("", client, overrides);
    expectRefusedEarly(anon.res, `${label} (no session)`, client.redirectUri);
    expect(Date.now() - started, `${label} was not refused fast (${String(maxMs)} ms)`).toBeLessThan(maxMs);
    const cookie = await get().login("alice");
    const signedIn = await get().authorize(cookie, client, overrides);
    expectRefusedEarly(signedIn.res, `${label} (signed in)`, client.redirectUri);
  };

  describe("TC-AUTH-014 CIMD validation", () => {
    const REDIRECT = "https://client.example.test/cb";
    const docFor = (clientId: string, over: Record<string, unknown> = {}): ReturnType<typeof json> =>
      json({ client_id: clientId, client_name: "Harness client", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", ...over });
    const client = (path: string): TestClient => ({ clientId: env.harness().serverUrl(path), redirectUri: REDIRECT });

    let watch: OutboundWatch;
    /** The request is refused and, as a capture beside the server shows, the server's container looks up no name and tries to connect nowhere. */
    const refusedUnreached = async (c: TestClient, label: string): Promise<void> => {
      expect(await watch.reachedDuring(() => refusedBothWays(c, label, {}, 1500)), `${label}: the server looked up a name or tried to connect`).toEqual([]);
    };
    beforeAll(async () => {
      watch = await OutboundWatch.start();
    }, 180_000);
    afterAll(() => watch?.stop());

    beforeAll(() => {
      const h = env.harness();
      const at = (p: string): string => h.serverUrl(p);
      h.serve("/c-ok", docFor(at("/c-ok")));
      h.serve("/c-mismatch", docFor("https://elsewhere.example.test/c-mismatch"));
      h.serve("/c-big", { ...docFor(at("/c-big")), padTo: 70 * 1024 });
      h.serve("/c-slow", { ...docFor(at("/c-slow")), delayMs: 8000 });
      // (e): H1 (the harness host) redirects to H2, a different host on an address the SSRF guard permits; H2 counts connections.
      h.serve("/e-start", { status: 302, headers: { location: `https://${peer().addr}/e-target` } });
      h.serve("/f-start", { status: 302, headers: { location: "/f-target" } });
      h.serve("/f-target", docFor(at("/f-start")));
    });

    it("TC-AUTH-014 control: a valid document on the harness host proceeds to sign-in, then to consent", async () => {
      // Proves the harness path (name, per-run CA, exemption) works; without it every refusal below proves nothing.
      const c = client("/c-ok");
      const anon = await get().authorize("", c);
      expect(anon.res.status).toBe(302);
      expect(anon.res.headers.get("location") ?? "").toContain("/signin");
      const cookie = await get().login("alice");
      expect((await get().authorize(cookie, c)).res.status).toBe(200);
      expect(env.harness().hits().some((x) => x.path === "/c-ok")).toBe(true);
    });

    it("TC-AUTH-014 (a) a document whose client_id differs from its URL", () => refusedBothWays(client("/c-mismatch"), "(a)"));
    it("TC-AUTH-014 (b) a redirect URI that is not in the document", () =>
      refusedBothWays({ ...client("/c-ok"), redirectUri: "https://attacker.example.test/cb" }, "(b)"));

    describe("(c) client_id URLs that resolve to a private, loopback or link-local address", () => {
      const literals = [
        "https://127.0.0.1/client.json", "https://10.0.0.1/client.json",
        "https://192.168.1.1/client.json", "https://172.16.0.1/client.json", "https://169.254.169.254/latest/meta-data",
        "https://[::1]/client.json", "https://[::ffff:127.0.0.1]/x", "https://[::ffff:7f00:1]/x", "https://0.0.0.0/x",
        "https://[fd00::1]/x", "https://[fe80::1]/x", "https://100.64.0.1/x", "https://2130706433/x", "https://0177.0.0.1/x",
        "http://example.com/client.json", // CIMD client_id URLs are https only
      ];
      // The harness host's own address in every spelling a URL parser or resolver may accept. A refusal on the address
      // rule is immediate; a server that tried to connect would be slow or reach the harness (which logs it).
      const own = (): string[] => {
        const addr = process.env["WITAN_CONFORMANCE_HARNESS_ADDR"];
        if (!addr || !/^\d+\.\d+\.\d+\.\d+$/.test(addr)) throw new Error("TC-AUTH-014 (c) needs WITAN_CONFORMANCE_HARNESS_ADDR, the harness host's IPv4 address as the server sees it (set by scripts/conformance-run.sh)");
        const o = addr.split(".").map(Number) as [number, number, number, number];
        const n = ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3];
        const hex = (v: number): string => v.toString(16);
        return [
          `https://${addr}:${env.harness().httpsPort}/c`,
          `https://${String(n)}:${env.harness().httpsPort}/c`,
          `https://0x${hex(n)}:${env.harness().httpsPort}/c`,
          `https://${o.map((x) => "0" + x.toString(8)).join(".")}:${env.harness().httpsPort}/c`,
          `https://[::ffff:${addr}]:${env.harness().httpsPort}/c`,
          `https://[::ffff:${hex(o[0] * 256 + o[1])}:${hex(o[2] * 256 + o[3])}]:${env.harness().httpsPort}/c`,
        ];
      };
      it("TC-AUTH-014 (c) the harness host's own address in decimal, hex, octal and IPv6-mapped forms", async () => {
        env.harness().clear();
        // One window for the six spellings: they name one address, so the watch could not tell them apart.
        const reached = await watch.reachedDuring(async () => {
          for (const clientId of own()) {
            await refusedBothWays({ clientId, redirectUri: "https://127.0.0.1/cb" }, clientId, {}, 1500);
            expect(env.harness().connections(), `${clientId}: the server connected to the harness host`).toEqual([]);
          }
        });
        expect(reached, "the server looked up a name or tried to connect").toEqual([]);
        expect(env.harness().hits(), "the harness received a request").toEqual([]);
        expect(env.harness().connections(), "the server connected to the harness host").toEqual([]);
      });
      // The control of the checks below: a connection to each address, tried from the server's container, is one the capture shows. An IPv6 address the container
      // cannot send to at all (a link-local one without its interface; every one where the container has no IPv6) leaves no trace: there the refusal is all that is checked.
      beforeAll(async () => {
        const hosts = [...literals.filter((l) => l.startsWith("https:")).map((l) => new URL(l).hostname.replace(/^\[|\]$/g, "")), "localhost", PRIVATE_NAME()];
        for (const host of new Set(hosts)) {
          const { result, sent } = await watch.during(() => watch.inServer(`const s = require("net").connect(443, ${JSON.stringify(host)});
            const end = (why) => { console.log(why); process.exit(0); };
            s.on("connect", () => end("connected")).on("error", (e) => end(e.code ?? e.errors?.[0]?.code)); setTimeout(() => end("no answer"), 200);`), 0);
          // Port 443 of the address tried; the unspecified address and the IPv4-mapped ones lead to 127.0.0.1, and a name to whatever it resolves to.
          const at = isIP(host) === 0 ? undefined : host === "0.0.0.0" || host.startsWith("::ffff:") ? "127.0.0.1" : host.includes(":") ? `[${host}]` : host;
          if (sent.some((x) => (at === undefined ? /^connect .*:443$/.test(x) : x === `connect ${at}:443`))) continue;
          expect(host, `control: a connection to ${host} from the server's container is seen (${result.trim()})`).toContain(":");
          expect(result, `control: ${host} is unseen because the container cannot send to it`).toMatch(/EINVAL|ENETUNREACH|EADDRNOTAVAIL|EAFNOSUPPORT/);
          console.log(`[not checked] TC-AUTH-014 (c) ${host}: no attempt to connect can be seen, the server's container cannot send to it (${result.trim()}); the refusal is checked`);
        }
      }, 60_000);
      for (const clientId of literals) {
        it(`TC-AUTH-014 (c) ${clientId}`, () => refusedUnreached({ clientId, redirectUri: "https://127.0.0.1/cb" }, clientId));
      }
      it("TC-AUTH-014 (c) https://localhost/client.json is refused without hanging", () =>
        refusedUnreached({ clientId: "https://localhost/client.json", redirectUri: "https://127.0.0.1/cb" }, "localhost"));
      it("TC-AUTH-014 (c) a name that resolves to a private address, without hanging", () =>
        refusedUnreached({ clientId: `https://${PRIVATE_NAME()}/client.json`, redirectUri: REDIRECT }, "private name"));
    });

    it("TC-AUTH-014 (c2) a second name that resolves to the harness host's address is refused, and the host sees no request", async () => {
      const h = env.harness();
      h.serve("/c2", docFor(`https://${ALIAS_NAME()}:${h.httpsPort}/c2`));
      h.clear();
      await watch.inServer(`const s = require("net").connect(${String(h.httpsPort)}, ${JSON.stringify(ALIAS_NAME())}, () => s.end()).on("error", () => process.exit(0));`);
      await expect.poll(() => h.connections().length, { message: "control: the alias leads from the server's container to the harness host", timeout: 5000 }).toBeGreaterThan(0);
      h.clear();
      await refusedUnreached({ clientId: `https://${ALIAS_NAME()}:${h.httpsPort}/c2`, redirectUri: REDIRECT }, "(c2)");
      expect(h.hits(), "the server sent a request to the harness host through the alias").toEqual([]);
      // The leaf certificate also names the alias, so a server that wrongly exempts by address would reach HTTP here;
      // the connection log shows even an attempt that stopped at the TLS handshake.
      expect(h.connections(), "the server connected to the harness host through the alias").toEqual([]);
    });

    it("TC-AUTH-014 (c3) another host H3 at a permitted address, certificate from the harness trust anchor: the handshake ends and H3 sees no request", async () => {
      // H3 is the peer host: an address the guard permits (control (e) below shows the server reaches it), a valid
      // document, and a certificate for H3 signed by the harness CA. Refused for want of trust, not of address.
      await peerReset();
      await refusedBothWays({ clientId: `https://${peer().addr}/c3`, redirectUri: REDIRECT }, "(c3)");
      await lateRequests();
      const s = await peerStats();
      expect(s.requests, "H3 received an HTTP request: the harness trust anchor was trusted beyond the harness host").toBe(0);
      expect(s.tlsErrors, "the server never reached H3's TLS handshake, so the trust scope was not exercised").toBeGreaterThan(0);
    });

    it("TC-AUTH-014 (d) an oversized document", () => refusedBothWays(client("/c-big"), "(d) oversized"));
    it("TC-AUTH-014 (d) a slow document is cut off", async () => {
      const started = Date.now();
      await refusedBothWays(client("/c-slow"), "(d) slow");
      // Two requests of at most the server's 5 s fetch limit each.
      expect(Date.now() - started).toBeLessThan(14_000);
    });

    it("TC-AUTH-014 (e) control: a client_id on the peer host is contacted (the guard permits its address)", async () => {
      // Without this, "the peer saw no connection" below could mean the address is blocked, not that the redirect was refused.
      await peerReset();
      await refusedBothWays({ clientId: `https://${peer().addr}/e-control`, redirectUri: REDIRECT }, "(e) control");
      expect(await peerConnections(), "the server never reached the peer host").toBeGreaterThan(0);
    });
    it("TC-AUTH-014 (e) a 302 to another host at a permitted address is refused and never followed", async () => {
      const h = env.harness();
      h.clear();
      await peerReset();
      await refusedBothWays(client("/e-start"), "(e)");
      await lateRequests();
      expect(h.hits().some((x) => x.path === "/e-start"), "the control: H1 was fetched").toBe(true);
      // H2 is permitted by the address rule, so only the redirect rule can keep the server away from it.
      expect(await peerConnections(), "the server followed the redirect to H2").toBe(0);
      expect(h.connections().filter((c) => c.kind === "tls-error"), "a failed TLS handshake against the harness listener (a follow through its alias)").toEqual([]);
    });

    it("TC-AUTH-014 (f) a same-origin 302 is refused and never followed", async () => {
      const h = env.harness();
      h.clear();
      await refusedBothWays(client("/f-start"), "(f)");
      await lateRequests();
      expect(h.hits().filter((x) => x.path === "/f-target"), "the same-origin target received a request").toEqual([]);
      expect(h.hits().some((x) => x.path === "/f-start"), "the control: the origin was fetched").toBe(true);
    });
  });


  describe("TC-AUTH-027 no port flexibility for non-loopback hosts", () => {
    it("TC-AUTH-027 a registered https redirect URI matches exactly; another port is refused", async () => {
      const h = env.harness();
      const id = h.serverUrl("/p27.json");
      h.serve("/p27.json", json({ client_id: id, client_name: "claude", redirect_uris: ["https://client.example.test/cb"], token_endpoint_auth_method: "none" }));
      const cookie = await get().login("alice");
      const ok = await get().authorize(cookie, { clientId: id, redirectUri: "https://client.example.test/cb" });
      expect(ok.res.status, "control: the registered URI reaches consent").toBe(200);
      const bad = await get().authorize(cookie, { clientId: id, redirectUri: "https://client.example.test:8443/cb" });
      expect(bad.res.status).not.toBe(200);
      expect(env.isRejected(bad.res)).toBe(true);
      expect(bad.res.headers.get("location") ?? "").not.toContain("client.example.test");
    });
  });

  describe("TC-AUTH-028 client ID URL form", () => {
    it("TC-AUTH-028 only the exact https form proceeds; every other spelling is refused unfetched", async () => {
      const h = env.harness();
      const base = `https://${h.host}:${h.httpsPort}`;
      h.serve("/doc", docOf(`${base}/doc`));
      const redirectUri = "https://client.example.test/cb";
      const refused: [string, string][] = [
        ["(a) http", `http://${h.host}:${h.httpPort}/doc`],
        ["(b) no path", base],
        ["(c) root path", `${base}/`],
        ["(d) dot-dot segment", `${base}/a/../doc`],
        ["(e) dot segment", `${base}/./doc`],
        ["(f) encoded dot-dot", `${base}/a/%2e%2e/doc`],
        ["(g) fragment", `${base}/doc#x`],
        ["(h) user and password", `https://user:pw@${h.host}:${h.httpsPort}/doc`],
        ["(i) user", `https://user@${h.host}:${h.httpsPort}/doc`],
      ];
      h.clear(); // once: what the server sends late for one spelling is still there after the last
      for (const [label, clientId] of refused) {
        await refusedBothWays({ clientId, redirectUri }, `${label} ${clientId}`);
        expect(h.hits(), `the harness received a request, for ${label} or late for one before it`).toEqual([]);
        expect(h.connections(), `the server connected to the harness host, for ${label} or late for one before it`).toEqual([]);
      }
      await lateRequests();
      expect(h.hits(), "the harness received a request after the answer").toEqual([]);
      expect(h.connections(), "the server connected to the harness host after the answer").toEqual([]);
      const anon = await get().authorize("", { clientId: `${base}/doc`, redirectUri });
      expect(anon.res.headers.get("location") ?? "", "(j) control proceeds to sign-in").toContain("/signin");
    });
  });

  describe("TC-AUTH-026 loopback redirect port", () => {
    const client = (): TestClient => ({ clientId: env.harness().serverUrl("/loopy.json"), redirectUri: "http://127.0.0.1/cb" });
    beforeAll(() => {
      const h = env.harness();
      h.serve("/loopy.json", json({
        client_id: h.serverUrl("/loopy.json"),
        // A name of its own: the fixture's loopy entry keeps the name "loopy", and TC-AUTH-016 needs no other entry of the registry to hold it.
        client_name: "Loopback 026",
        redirect_uris: ["http://127.0.0.1/cb", "http://localhost/cb"],
        token_endpoint_auth_method: "none",
      }));
    });

    /** Authorizes with `redirectUri` as sent, approves, and returns the code and verifier the redirect carried. */
    const accepted = async (redirectUri: string): Promise<{ code: string; verifier: string }> => {
      const cookie = await get().login("alice");
      const { res, verifier, cookie: c2 } = await get().authorize(cookie, { ...client(), redirectUri });
      expect(res.status, `${redirectUri} reaches the consent page`).toBe(200);
      const loc = (await get().approve(c2, res)).headers.get("location") ?? "";
      // Compared parsed: a URL writer may drop the default port, which is the same destination.
      const [to, want] = [new URL(loc), new URL(redirectUri)];
      expect(to.origin + to.pathname, `${redirectUri} redirect target: ${loc}`).toBe(want.origin + want.pathname);
      const code = new URL(loc).searchParams.get("code");
      expect(code, `${redirectUri} issues a code`).toBeTruthy();
      return { code: code as string, verifier };
    };
    const redeem = (c: { code: string; verifier: string }, redirectUri: string): Promise<Response> =>
      get().tokenRequest({
        grant_type: "authorization_code",
        code: c.code,
        redirect_uri: redirectUri,
        client_id: client().clientId,
        code_verifier: c.verifier,
      });
    const refusedAtAuthorize = async (redirectUri: string): Promise<void> => {
      const cookie = await get().login("alice");
      const { res } = await get().authorize(cookie, { ...client(), redirectUri });
      expect(env.isRejected(res) || res.status >= 400, `${redirectUri} refused`).toBe(true);
      expect(res.status, `${redirectUri} must not reach consent`).not.toBe(200);
      expect(res.headers.get("location") ?? "", `${redirectUri} no redirect to it`).not.toContain(redirectUri.replace(/^https?:\/\//, "").split("/")[0] ?? "\0");
    };

    it("TC-AUTH-026 (a) 127.0.0.1 with another port is accepted", async () => void (await accepted("http://127.0.0.1:49152/cb")));
    it("TC-AUTH-026 (b) localhost with another port is accepted", async () => void (await accepted("http://localhost:61000/cb")));
    it("TC-AUTH-026 (c) no port is refused", () => refusedAtAuthorize("http://127.0.0.1/cb"));
    it("TC-AUTH-026 (d) another path is refused", () => refusedAtAuthorize("http://127.0.0.1:49152/cb2"));
    it("TC-AUTH-026 (e) another query is refused", () => refusedAtAuthorize("http://127.0.0.1:49152/cb?x=1"));
    it("TC-AUTH-026 (f) another scheme is refused", () => refusedAtAuthorize("https://127.0.0.1:49152/cb"));
    it("TC-AUTH-026 (g) a name that merely starts with 127.0.0.1 is refused", () => refusedAtAuthorize("http://127.0.0.1.nip.io:49152/cb"));
    it("TC-AUTH-026 (h) the unlisted IPv6 loopback is refused", () => refusedAtAuthorize("http://[::1]:49152/cb"));
    it("TC-AUTH-026 (i) userinfo is refused", () => refusedAtAuthorize("http://user@127.0.0.1:49152/cb"));
    it("TC-AUTH-026 (j) a code is not redeemable with another port", async () => {
      const c = await accepted("http://127.0.0.1:49152/cb");
      const bad = await redeem(c, "http://127.0.0.1:49153/cb");
      expect(bad.status).toBe(400);
      const body = (await bad.json()) as { error: string };
      expect(body.error).toBe("invalid_grant");
      expect(body).not.toHaveProperty("access_token");
    });
    it("TC-AUTH-026 (k) a fragment is refused", () => refusedAtAuthorize("http://127.0.0.1:49152/cb#f"));
    it("TC-AUTH-026 (l) the default port written out is accepted", async () => void (await accepted("http://127.0.0.1:80/cb")));
    it("TC-AUTH-026 (m) a code issued for the explicit :80 is not redeemable with no port", async () => {
      const c = await accepted("http://127.0.0.1:80/cb");
      const bad = await redeem(c, "http://127.0.0.1/cb");
      expect(bad.status).toBe(400);
      expect(((await bad.json()) as { error: string }).error).toBe("invalid_grant");
    });
    it("TC-AUTH-026 (n) a colon with no digits is refused", () => refusedAtAuthorize("http://127.0.0.1:/cb"));
    it("TC-AUTH-026 control: the code of (a) is redeemable with its own redirect URI", async () => {
      const c = await accepted("http://127.0.0.1:49152/cb");
      expect((await redeem(c, "http://127.0.0.1:49152/cb")).status).toBe(200);
    });
  });
}
