// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// REQ-SEC-068 item 1, test build only: signs a caller-chosen header and claims with the current signing key so
// conformance can mint tokens the server would never issue. Guarded (loopback, or a per-run credential the
// harness holds) and every use, allowed or refused, is written to a log the harness can read back.
import { timingSafeEqual } from "node:crypto";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Clock } from "../clock.js";
import type { KeyringStore } from "../keyring/store.js";
import type { Signer } from "../oauth/signer.js";

export const HOOK_CREDENTIAL_HEADER = "x-witan-test-hook";

const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|::ffff:127\.\d+\.\d+\.\d+)$/;

function sameSecret(a: string, b: string): boolean {
  const [x, y] = [Buffer.from(a), Buffer.from(b)];
  return x.length === y.length && timingSafeEqual(x, y);
}

/** The socket address, not req.ip: nothing the caller sends can make it look like loopback. A request passes from loopback, or with the per-run credential. */
export function seamAllowed(req: FastifyRequest, hookToken: string | undefined): boolean {
  if (LOOPBACK.test(req.socket.remoteAddress ?? "unknown")) return true;
  const given = req.headers[HOOK_CREDENTIAL_HEADER];
  return hookToken !== undefined && hookToken !== "" && typeof given === "string" && sameSecret(given, hookToken);
}

/** `ring` is the seam's own owner connection: the app role cannot read `key_log`, and the hook's uses are written and read through it. */
export function registerSignHook(
  app: FastifyInstance,
  deps: { signer: Signer; ring: KeyringStore; clock: Clock; hookToken: string | undefined },
): void {
  const { signer, ring, clock, hookToken } = deps;

  const allowed = (req: FastifyRequest): boolean => seamAllowed(req, hookToken);
  // REQ-SEC-068 item 4: every use, allowed or refused, is a key lifecycle log entry (REQ-CRYPT-072). Key ID, kind, a fixed outcome code: no claims, no caller.
  const record = (action: "sign" | "read-log", outcome: string, kid?: string): Promise<void> =>
    ring.log({ event: "signing_hook_use", at: clock.now(), keyId: kid, trigger: action, reason: outcome });

  app.post("/__test/sign", async (req, reply) => {
    if (!allowed(req)) {
      await record("sign", "refused");
      return reply.code(403).send({ error: "forbidden" });
    }
    const b = req.body as { header?: unknown; claims?: unknown } | null;
    const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
    if (!isObj(b?.claims) || (b.header !== undefined && !isObj(b.header))) {
      await record("sign", "bad_request");
      return reply.code(400).send({ error: "bad_request" });
    }
    let kid: string;
    try {
      kid = signer.currentKid();
    } catch {
      await record("sign", "no_key");
      return reply.code(409).send({ error: "no_signing_key" });
    }
    try {
      const token = await signer.sign((b.header as Record<string, unknown> | undefined) ?? {}, b.claims);
      // Logged after the signature exists: a use that produced nothing is never recorded as a use of the key.
      await record("sign", "signed", kid);
      return reply.send({ token });
    } catch {
      await record("sign", "sign_failed", kid);
      return reply.code(400).send({ error: "bad_request" });
    }
  });

  // Read-only and content-free: event, key ID, time, trigger, reason code, count.
  app.get("/__test/key-log", async (req, reply) => {
    if (!allowed(req)) {
      await record("read-log", "refused");
      return reply.code(403).send({ error: "forbidden" });
    }
    const rows = await ring.allKeyLog();
    return reply.send(
      rows.map((r) => ({ id: r.id, at: r.at, event: r.event, key_id: r.keyId ?? null, trigger: r.trigger ?? null, reason: r.reason ?? null, count: r.count ?? null })),
    );
  });
}
