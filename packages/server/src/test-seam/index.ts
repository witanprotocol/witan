// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only routes. Compiled only when WITAN_TEST_SEAM=1; the release image has none of this.
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import type { OffsetClock } from "../clock.js";
import { hashPassword, newPersonHandle } from "../directory/builtin.js";
import { ensureOrgId } from "../directory/org.js";
import { registerClient } from "../oauth/clients.js";

export class SeamRefused extends Error {}

/** The OAuth client every conformance run signs in with (pre-registered; the CIMD guard stays on). */
export const SEAM_CLIENT_ID = "conformance-client";
export const SEAM_REDIRECT_URI = "http://localhost:8080/cb";

interface SeedBody {
  groups: { name: string; parent?: string }[];
  users: { username: string; password: string; groups: string[]; admin?: boolean }[];
}

function parseSeed(b: unknown): SeedBody | null {
  const o = b as Partial<SeedBody> | null;
  if (!o || !Array.isArray(o.users) || !Array.isArray(o.groups)) return null;
  const okGroups = o.groups.every((g) => typeof g?.name === "string" && g.name !== "");
  const okUsers = o.users.every(
    (u) =>
      typeof u?.username === "string" &&
      typeof u.password === "string" &&
      Array.isArray(u.groups) &&
      u.groups.every((g) => typeof g === "string"),
  );
  return okGroups && okUsers ? (o as SeedBody) : null;
}

export function registerTestSeam(
  app: FastifyInstance,
  deps: { pool: Pool; clock: OffsetClock; env: string | undefined },
): void {
  if (deps.env !== "test") throw new SeamRefused("the test seam starts only with WITAN_ENV=test");
  const { pool, clock } = deps;

  // Replaces the whole directory (and everything that hangs off it). The built-in directory has flat
  // groups in slice 1, so a group with `parent` is refused until nested groups exist.
  app.post("/__test/seed-directory", async (req, reply) => {
    const seed = parseSeed(req.body);
    if (!seed) return reply.code(400).send({ error: "bad_request" });
    // Nested groups do not exist yet (Kai F4): refuse instead of silently flattening the fixture.
    if (seed.groups.some((g) => g.parent !== undefined)) {
      return reply.code(400).send({ error: "nested_groups_unsupported" });
    }
    const hashes = await Promise.all(seed.users.map((u) => hashPassword(u.password)));
    const client = await pool.connect();
    try {
      await client.query("begin");
      await client.query("truncate persons, groups, oauth_clients cascade");
      const groupIds = new Map<string, string>();
      for (const g of seed.groups) {
        const r = await client.query<{ id: string }>("insert into groups (name) values ($1) returning id", [g.name]);
        groupIds.set(g.name, r.rows[0]?.id ?? "");
      }
      for (const [i, u] of seed.users.entries()) {
        const p = await client.query<{ id: string }>("insert into persons (person_handle) values ($1) returning id", [
          newPersonHandle(),
        ]);
        const personId = p.rows[0]?.id;
        await client.query("insert into users (person_id, username, password_hash, is_admin) values ($1, $2, $3, $4)", [
          personId,
          u.username,
          hashes[i],
          u.admin === true,
        ]);
        for (const g of u.groups) {
          const gid = groupIds.get(g);
          if (!gid) throw new SeamRefused(`unknown group ${g}`);
          await client.query("insert into group_members (group_id, person_id) values ($1, $2)", [gid, personId]);
        }
      }
      await ensureOrgId(client);
      await client.query("commit");
    } catch (e) {
      await client.query("rollback").catch(() => undefined);
      if (e instanceof SeamRefused) return reply.code(400).send({ error: "bad_request" });
      throw e;
    } finally {
      client.release();
    }
    await registerClient(pool, { clientId: SEAM_CLIENT_ID, name: "Conformance client", redirectUris: [SEAM_REDIRECT_URI] });
    return reply.code(204).send();
  });

  app.post("/__test/clock", async (req, reply) => {
    const at = (req.body as { at?: unknown } | null)?.at;
    const d = typeof at === "string" && /^\d{4}-\d\d-\d\dT/.test(at) ? new Date(at) : null;
    if (!d || Number.isNaN(d.getTime())) return reply.code(400).send({ error: "bad_request" });
    clock.setTo(d);
    return reply.code(204).send();
  });
}
