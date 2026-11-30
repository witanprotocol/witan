// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// REQ-SEC-068 item 1, test build only: signs a caller-chosen header and claims with the current signing key so
// conformance can mint tokens the server would never issue. Guarded (loopback, or a per-run credential the
// harness holds) and every use, allowed or refused, is written to a log the harness can read back.
import { timingSafeEqual } from "node:crypto";
import type { FastifyInstance, FastifyRequest } from "fastify";
import { CompactSign, importJWK, type JWK } from "jose";
import type { Pool } from "pg";

export const HOOK_CREDENTIAL_HEADER = "x-witan-test-hook";

const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|::ffff:127\.\d+\.\d+\.\d+)$/;

function sameSecret(a: string, b: string): boolean {
  const [x, y] = [Buffer.from(a), Buffer.from(b)];
  return x.length === y.length && timingSafeEqual(x, y);
}

export function registerSignHook(app: FastifyInstance, deps: { pool: Pool; hookToken: string | undefined }): void {
  const { pool, hookToken } = deps;
  let ready: Promise<unknown> | undefined;
  const ensureLog = (): Promise<unknown> =>
    (ready ??= pool.query(
      "create table if not exists test_key_log (id bigserial primary key, at timestamptz not null default now(), action text not null, kid text, remote text not null, outcome text not null)",
    ));

  // The socket address, not req.ip: nothing the caller sends can make it look like loopback.
  const remoteOf = (req: FastifyRequest): string => req.socket.remoteAddress ?? "unknown";
  const allowed = (req: FastifyRequest): boolean => {
    if (LOOPBACK.test(remoteOf(req))) return true;
    const given = req.headers[HOOK_CREDENTIAL_HEADER];
    return hookToken !== undefined && hookToken !== "" && typeof given === "string" && sameSecret(given, hookToken);
  };
  const record = async (action: string, req: FastifyRequest, outcome: string, kid?: string): Promise<void> => {
    await ensureLog();
    await pool.query("insert into test_key_log (action, kid, remote, outcome) values ($1, $2, $3, $4)", [action, kid ?? null, remoteOf(req), outcome]);
  };

  app.post("/__test/sign", async (req, reply) => {
    if (!allowed(req)) {
      await record("sign", req, "refused");
      return reply.code(403).send({ error: "forbidden" });
    }
    const b = req.body as { header?: unknown; claims?: unknown } | null;
    const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
    if (!isObj(b?.claims) || (b.header !== undefined && !isObj(b.header))) {
      await record("sign", req, "bad_request");
      return reply.code(400).send({ error: "bad_request" });
    }
    const { rows } = await pool.query<{ kid: string; private_jwk: JWK }>(
      "select kid, private_jwk from oauth_signing_keys order by created_at desc, kid desc limit 1",
    );
    const current = rows[0];
    if (!current) {
      await record("sign", req, "no_key");
      return reply.code(409).send({ error: "no_signing_key" });
    }
    try {
      const key = await importJWK({ ...current.private_jwk, alg: "ES256" }, "ES256");
      const header = { alg: "ES256", kid: current.kid, typ: "at+jwt", ...(b.header as Record<string, unknown> | undefined) };
      const token = await new CompactSign(new TextEncoder().encode(JSON.stringify(b.claims))).setProtectedHeader(header as { alg: string }).sign(key);
      // Logged after the signature exists: a use that produced nothing is never recorded as a use of the key.
      await record("sign", req, "signed", current.kid);
      return reply.send({ token });
    } catch {
      await record("sign", req, "sign_failed", current.kid);
      return reply.code(400).send({ error: "bad_request" });
    }
  });

  app.get("/__test/key-log", async (req, reply) => {
    if (!allowed(req)) {
      await record("read-log", req, "refused");
      return reply.code(403).send({ error: "forbidden" });
    }
    await ensureLog();
    const { rows } = await pool.query("select id, at, action, kid, remote, outcome from test_key_log order by id");
    return reply.send(rows);
  });
}
