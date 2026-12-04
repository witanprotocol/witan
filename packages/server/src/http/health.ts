// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import type { KeyService } from "../crypto/key-service.js";

const HEALTH_TIMEOUT_MS = 2000;

export async function dbAnswers(pool: Pool): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("timeout")), HEALTH_TIMEOUT_MS);
    });
    await Promise.race([pool.query("select 1"), timeout]);
    return true;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** 503 when the database does not answer, or when the key service is unavailable (REQ-CRYPT-034). Setup pending is healthy. */
export function registerHealth(app: FastifyInstance, pool: Pool, keys?: KeyService): void {
  app.get("/healthz", async (_req, reply) => {
    if (keys && !keys.healthy()) return reply.code(503).send({ status: "unavailable" });
    if (await dbAnswers(pool)) return { status: "ok" };
    return reply.code(503).send({ status: "unavailable" });
  });
}
