// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as httpsServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import Fastify from "fastify";
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { fetchClientMetadata } from "../src/oauth/cimd.js";
import { createTokenService } from "../src/oauth/tokens.js";
import { harnessCimdDeps } from "../src/test-seam/harness-cimd.js";
import { registerTestSeam } from "../src/test-seam/index.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

// REQ-SEC-068: the test-only components, each off unless the test build wires it.
describe("signing hook", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });

  async function build(hookToken?: string) {
    const app = Fastify();
    const clock = new OffsetClock();
    await createTokenService({ cfg: db.cfg, pool: db.pool, clock }).warm(); // the server has created its key by the time a hook is used
    registerTestSeam(app, {
      pool: db.pool,
      clock,
      env: "test",
      sessions: createSessions(db.pool, clock),
      ...(hookToken ? { hookToken } : {}),
    });
    await db.pool.query("truncate test_key_log").catch(() => undefined);
    return app;
  }
  const sign = (app: Awaited<ReturnType<typeof build>>, remoteAddress: string, headers: Record<string, string> = {}, body: unknown = { claims: { sub: "x" } }) =>
    app.inject({ method: "POST", url: "/__test/sign", remoteAddress, headers, payload: body as object });

  it("signs from loopback with the current key, and the signature verifies against the published public key", async () => {
    const app = await build();
    const res = await sign(app, "127.0.0.1", {}, { claims: { sub: "x" }, header: { jwk: { kty: "EC" } } });
    expect(res.statusCode).toBe(200);
    const token = res.json<{ token: string }>().token;
    const hdr = decodeProtectedHeader(token);
    expect(hdr.alg).toBe("ES256");
    expect(hdr).toHaveProperty("jwk"); // the caller's header parameter is carried through
    const { rows } = await db.pool.query<{ kid: string; public_jwk: JWK }>("select kid, public_jwk from oauth_signing_keys");
    const key = rows.find((r) => r.kid === hdr.kid);
    expect(key).toBeDefined();
    await expect(compactVerify(token, await importJWK({ ...(key as { public_jwk: JWK }).public_jwk, alg: "ES256" }, "ES256"))).resolves.toBeDefined();
  });

  it("refuses a non-loopback caller without the credential, accepts it with the credential, and logs every use", async () => {
    const app = await build("per-run-credential-1234567890");
    expect((await sign(app, "10.1.2.3")).statusCode).toBe(403);
    expect((await sign(app, "10.1.2.3", { "x-witan-test-hook": "wrong" })).statusCode).toBe(403);
    expect((await sign(app, "10.1.2.3", { "x-witan-test-hook": "per-run-credential-1234567890" })).statusCode).toBe(200);
    expect((await sign(app, "::1")).statusCode).toBe(200);
    const log = (await sign(app, "127.0.0.1", {}, { claims: {} })).statusCode; // a fifth use
    expect(log).toBe(200);
    const res = await app.inject({ method: "GET", url: "/__test/key-log", remoteAddress: "127.0.0.1" });
    const rows = res.json<{ outcome: string; remote: string }[]>();
    expect(rows.map((r) => r.outcome)).toEqual(["refused", "refused", "signed", "signed", "signed"]);
    expect(rows[0]?.remote).toBe("10.1.2.3");
  });

  it("without a configured credential, a non-loopback caller can never use it, and the key log is guarded the same way", async () => {
    const app = await build();
    expect((await sign(app, "10.1.2.3", { "x-witan-test-hook": "" })).statusCode).toBe(403);
    expect((await app.inject({ method: "GET", url: "/__test/key-log", remoteAddress: "10.1.2.3" })).statusCode).toBe(403);
  });

  it("logs a use only after the signature was produced: a failed signing is not logged as signed", async () => {
    const app = await build();
    // An HMAC algorithm cannot sign with the brain's EC key, so signing throws.
    const res = await sign(app, "127.0.0.1", {}, { claims: { sub: "x" }, header: { alg: "HS256" } });
    expect(res.statusCode).toBe(400);
    const rows = (await app.inject({ method: "GET", url: "/__test/key-log", remoteAddress: "127.0.0.1" })).json<{ outcome: string }[]>();
    expect(rows.map((r) => r.outcome)).not.toContain("signed");
    expect(rows.map((r) => r.outcome)).toEqual(["sign_failed"]);
  });

  it("rejects a malformed body", async () => {
    const app = await build();
    expect((await sign(app, "127.0.0.1", {}, { header: {} })).statusCode).toBe(400);
  });
});

describe("harness CIMD host", () => {
  let dir: string;
  let server: Server;
  let port: number;
  let hits: string[];
  const pem = (n: string) => readFileSync(join(dir, n), "utf8");

  function makeCa(name: string): void {
    const o = (f: string) => join(dir, f);
    const run = (args: string[]) => execFileSync("openssl", args, { stdio: "pipe" });
    writeFileSync(o(`${name}.cnf`), "[v3]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n");
    run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", o(`${name}-ca.key`), "-out", o(`${name}-ca.pem`), "-subj", `/CN=${name}-ca`, "-days", "1"]);
    run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", o(`${name}.key`), "-out", o(`${name}.csr`), "-subj", "/CN=localhost"]);
    run(["x509", "-req", "-in", o(`${name}.csr`), "-CA", o(`${name}-ca.pem`), "-CAkey", o(`${name}-ca.key`), "-CAcreateserial", "-out", o(`${name}.pem`), "-days", "1", "-extfile", o(`${name}.cnf`), "-extensions", "v3"]);
  }

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "witan-harness-"));
    makeCa("good");
    makeCa("other");
    hits = [];
    server = httpsServer({ key: pem("good.key"), cert: pem("good.pem") }, (req, res) => {
      hits.push(req.url ?? "");
      if (req.url === "/redirect") {
        res.writeHead(302, { location: `https://localhost:${port}/c` }).end();
        return;
      }
      const id = `https://localhost:${port}${req.url}`;
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ client_id: id, redirect_uris: ["http://127.0.0.1:9/cb"] }));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => {
    server.close();
  });

  const fetchAs = (host: string, ca: string, base?: (h: string) => Promise<string[]>, path = "/c") =>
    fetchClientMetadata(new URL(`https://${host}:${port}${path}`), harnessCimdDeps({ host: "localhost", ca, ...(base ? { lookup: base } : {}) }));

  it("fetches the document from the exempt host, trusting only the per-run CA", async () => {
    const meta = await fetchAs("localhost", pem("good-ca.pem"));
    expect(meta.clientId).toBe(`https://localhost:${port}/c`);
  });

  it("rejects a certificate the per-run CA did not sign", async () => {
    hits.length = 0;
    await expect(fetchAs("localhost", pem("other-ca.pem"))).rejects.toThrow();
  });

  it("does not exempt any other name, even one that resolves to the same loopback address", async () => {
    const loop = async () => ["127.0.0.1"];
    await expect(fetchAs("other.example", pem("good-ca.pem"), loop)).rejects.toThrow(/not public/);
    // matched by name as sent: a trailing dot is a different name
    await expect(fetchAs("localhost.", pem("good-ca.pem"), loop)).rejects.toThrow(/not public/);
    await expect(fetchAs("127.0.0.1", pem("good-ca.pem"))).rejects.toThrow(/not public/);
    await expect(fetchAs("[::1]", pem("good-ca.pem"))).rejects.toThrow(/not public/);
  });

  it("refuses a redirect from the exempt host and never requests its target", async () => {
    hits.length = 0;
    await expect(fetchAs("localhost", pem("good-ca.pem"), undefined, "/redirect")).rejects.toThrow();
    expect(hits, "the 302 was requested, its target was not").toEqual(["/redirect"]);
  });

  it("still enforces https, the size cap and the redirect refusal for the exempt host", async () => {
    await expect(fetchClientMetadata(new URL(`http://localhost:${port}/c`), harnessCimdDeps({ host: "localhost", ca: pem("good-ca.pem") }))).rejects.toThrow(/https/);
    await expect(
      fetchClientMetadata(new URL(`https://localhost:${port}/c`), { ...harnessCimdDeps({ host: "localhost", ca: pem("good-ca.pem") }), maxBytes: 10 }),
    ).rejects.toThrow(/too large/);
  });
});
