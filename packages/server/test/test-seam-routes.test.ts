// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify, { type FastifyInstance } from "fastify";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { surviveLostConnections } from "../src/db/lost-connection.js";
import { createGate } from "../src/audit/gate.js";
import { createSessions } from "../src/auth/sessions.js";
import { OffsetClock } from "../src/clock.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { runtimeConfig } from "../src/db/roles.js";
import { createKeyringStore, type KeyringStore } from "../src/keyring/store.js";
import { AuditSeamControl } from "../src/test-seam/audit-seam.js";
import { registerTestSeam } from "../src/test-seam/index.js";
import { SEAM_ROUTES } from "../src/test-seam/routes.js";
import { startAuditForTest, type AuditHarness } from "./helpers/audit.js";
import { startKeyed, type Keyed } from "./helpers/keys.js";
import { FakeEmbedder } from "./helpers/search.js";
import { memorySigner } from "./helpers/signer.js";

// REQ-SEC-068 item 2 and TC-AUTH-034: the route table lists every seam route, and every one of them refuses a caller that is neither on loopback nor holding the credential.
describe("test seam: the route table and the guard", () => {
  let k: Keyed;
  let ring: KeyringStore;
  let kr: pg.Pool;
  let app: FastifyInstance;
  let h: AuditHarness;
  const registered: string[] = [];
  const TOKEN = "per-run-credential-0123456789";

  beforeAll(async () => {
    k = await startKeyed();
    ring = createKeyringStore(runtimeConfig(k.db.cfg));
    kr = new pg.Pool({ connectionString: k.db.cfg.keyringDatabaseUrl, max: 2 });
    surviveLostConnections(kr);
    h = await startAuditForTest(k);
    const gate = createGate({ keys: k.keys, ring, pool: k.db.app, clock: k.clock, log: () => undefined });
    const clock = new OffsetClock();
    app = Fastify({ trustProxy: true }); // as the server runs: a forged X-Forwarded-For then changes req.ip, and must not change the guard
    app.addHook("onRoute", (r) => {
      for (const m of [r.method].flat()) if (r.url.startsWith("/__test")) registered.push(`${m} ${r.url}`);
    });
    registerTestSeam(app, { pool: k.db.pool, clock, env: "test", sessions: createSessions(k.db.pool, clock), signer: await memorySigner(), ring, keys: k.keys, embedder: new FakeEmbedder(), keyringPool: kr, hookToken: TOKEN, audit: { audit: h.audit, control: new AuditSeamControl(), appPool: k.db.app, ring, gate, directory: new BuiltinDirectory(k.db.app) } });
    await app.ready();
  });
  afterAll(async () => {
    await app.close();
    await kr.end().catch(() => undefined);
    await ring.close();
    await h.stop();
    await k.stop();
  });

  const concrete = (path: string) => path.replace(/:[a-z]+/g, "x");
  const hit = (method: string, url: string, headers: Record<string, string>) =>
    app.inject({ method: method as "GET", url, remoteAddress: "10.1.2.3", headers, ...(method === "GET" || method === "DELETE" ? {} : { payload: {} }) });

  it("lists exactly the routes the seam registers (HEAD aside), so a new route cannot go unlisted", () => {
    const real = registered.filter((r) => !r.startsWith("HEAD ")).sort();
    const table = SEAM_ROUTES.map(([m, p]) => `${m} ${p}`).sort();
    expect(real).toEqual(table);
  });

  it("refuses every listed route from another address, with no credential, a wrong one, or a forged forwarding header", async () => {
    expect(SEAM_ROUTES.length).toBeGreaterThan(15);
    for (const [method, path] of SEAM_ROUTES) {
      const url = concrete(path);
      const attempts: Array<Record<string, string>> = [{}, { "x-witan-test-hook": "wrong-credential-0123456789" }, { "x-forwarded-for": "127.0.0.1" }, { "x-forwarded-for": "::1", "x-real-ip": "127.0.0.1", forwarded: "for=127.0.0.1" }];
      for (const headers of attempts) {
        const res = await hit(method, url, headers);
        expect(res.statusCode, `${method} ${url} ${JSON.stringify(headers)}`).toBe(403);
      }
    }
  });

  it("lets the credential through to the route's own answer", async () => {
    for (const [method, path] of SEAM_ROUTES) {
      const res = await hit(method, concrete(path), { "x-witan-test-hook": TOKEN });
      expect(res.statusCode, `${method} ${path}`).not.toBe(403);
    }
  });
});
