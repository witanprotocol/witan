// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Sealed built-in group names (BP-33 Task 8): REQ-CRYPT-124 (type `directory_group/1`, no plaintext uniqueness, no entry), REQ-CRYPT-013, REQ-PRIN-007
// (membership never reads a name), REQ-AUD-011, REQ-SEC-068 item 6. TC-CRYPT-007 (group runs), TC-LEAK-085, TC-CRYPT-001 (group name strings).
import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import { RECORD_TYPES } from "../../src/crypto/encoding.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import { openGroupNames, openScopeNames, sealGroupName, sealScopeName } from "../../src/items/sealing.js";
import { groupId } from "../../src/test-seam/lookup.js";
import { createTestAccount } from "../helpers/accounts.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

describe("sealed group names", () => {
  let k: Keyed;
  let alerts: string[];
  const report = async (r: string): Promise<void> => void alerts.push(r);
  const pool = () => k.db.pool;
  const make = async (name: string): Promise<string> => {
    const id = randomUUID();
    await pool().query("insert into groups (id, sealed_name) values ($1, $2)", [id, sealGroupName(k.keys, id, name)]);
    return id;
  };

  beforeAll(async () => {
    k = await startKeyed();
  });
  afterAll(async () => {
    await k.stop();
  });

  it("the record type is pinned: layout 1, fields org_id, group_id, field, org_key_version", () => {
    expect(RECORD_TYPES.directory_group).toEqual({ layouts: [1], fields: ["org_id", "group_id", "field", "org_key_version"] });
  });

  it("a name seals and opens in its own row", async () => {
    alerts = [];
    const id = await make("Finance Team");
    const names = await openGroupNames(k.keys, pool(), [id], report);
    expect(names.get(id)).toBe("Finance Team");
    expect(alerts).toEqual([]);
  });

  it("a sealed name moved to another group's row, a scope's name moved into a group row and a group's into a scope each fail to open, are unknown with one alert, and change no membership (TC-CRYPT-007)", async () => {
    alerts = [];
    const a = await make(`Alpha-${randomUUID().slice(0, 6)}`);
    const b = await make(`Beta-${randomUUID().slice(0, 6)}`);
    const member = await createTestAccount({ pool: pool(), ring: k.ring, keys: k.keys, clock: k.clock }, { name: `gm${randomUUID().slice(0, 6)}`, password: "correct horse battery staple" });
    await pool().query("insert into group_members (group_id, person_id) select $1, id from persons where person_handle = $2", [a, member]);
    const before = await new BuiltinDirectory(pool()).facts(member);
    // Group A's sealed name moved into B's row.
    const sealedA = (await pool().query<{ sealed_name: Buffer }>("select sealed_name from groups where id = $1", [a])).rows[0]?.sealed_name;
    await pool().query("update groups set sealed_name = $2 where id = $1", [b, sealedA]);
    expect((await openGroupNames(k.keys, pool(), [b], report)).get(b)).toBeUndefined();
    expect(alerts).toHaveLength(1);
    // A scope name moved into a group row.
    await pool().query("update groups set sealed_name = $2 where id = $1", [b, sealScopeName(k.keys, b, "Scope Name")]);
    expect((await openGroupNames(k.keys, pool(), [b], report)).get(b)).toBeUndefined();
    expect(alerts).toHaveLength(2);
    // A group's sealed name, opened as a scope name, does not open either.
    const sid = `scp_${randomUUID().slice(0, 8)}`;
    const org = (await pool().query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id;
    await pool().query("insert into scopes (id, org_id, kind, sealed_name) values ($1, $2, 'group', $3)", [sid, org, sealedA]);
    expect((await openScopeNames(k.keys, pool(), [sid])).get(sid)).toBeUndefined();
    // Membership and facts are unchanged by any of it.
    expect(await new BuiltinDirectory(pool()).facts(member)).toEqual(before);
  });

  it("the access path never reads a group name: only the sealing module, the admin name check and display, the seam's lookup and the upgrade mention the opener (TC-LEAK-085)", () => {
    const SRC = new URL("../../src/", import.meta.url).pathname;
    const walk = (d: string): string[] => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith(".ts") ? [join(d, f)] : []));
    const users = walk(SRC).filter((p) => /openGroupNames/.test(readFileSync(p, "utf8"))).map((p) => relative(SRC, p));
    // The one-time upgrade opens every group name to check its seal against the plaintext before it drops the column; the admin page opens names for
    // the uniqueness check and to show them (decision #295); nothing on the access path does.
    expect(users.sort()).toEqual(["admin/names.ts", "admin/refs.ts", "items/sealing.ts", "test-seam/lookup.ts", "upgrade/cutover.ts", "upgrade/seal.ts"]);
    // Nothing on the access path imports those two admin modules either (Kai): a new reader there fails by path, not only by name.
    const openers = new Set([join(SRC, "admin/names.ts"), join(SRC, "admin/refs.ts")]);
    const accessPath = ["authz", "mcp", "tools", "directory"].flatMap((d) => walk(join(SRC, d)));
    const importers = accessPath.filter((p) =>
      [...readFileSync(p, "utf8").matchAll(/from\s+"(\.[^"]+)"/g)].some((m) => openers.has(join(dirname(p), (m[1] as string).replace(/\.js$/, ".ts")))),
    );
    expect(accessPath.length).toBeGreaterThan(0);
    expect(importers.map((p) => relative(SRC, p))).toEqual([]);
  });

  it("the key form comparison refuses `Sales` after `sales`, and finds the group by any spelling it is typed in", async () => {
    const stem = `sales${randomUUID().slice(0, 6)}`;
    const id = await make(stem);
    const d = { pool: pool(), keys: k.keys };
    expect(await groupId(d, stem)).toBe(id);
    expect(await groupId(d, stem.toUpperCase())).toBe(id);
    expect(await groupId(d, ` ${stem} `)).toBe(id);
    expect(keyForm(stem.toUpperCase())).toBe(keyForm(stem));
    expect(await groupId(d, `${stem}-other`)).toBeUndefined();
  });

  it("no plaintext name column exists, and the sealed one states its class", async () => {
    const cols = (await pool().query<{ column_name: string; data_type: string }>("select column_name, data_type from information_schema.columns where table_name = 'groups' order by column_name")).rows;
    expect(cols.map((r) => r.column_name)).toEqual(["created_at", "generation", "id", "sealed_name"]);
    // The generation is a class M counter (0064); the sealed name is the only column that can hold text.
    expect(cols.filter((r) => ["text", "bytea", "character varying", "character", "json", "jsonb"].includes(r.data_type)).map((r) => r.column_name)).toEqual(["sealed_name"]);
    const note = (await pool().query<{ d: string | null }>("select col_description('groups'::regclass, a.attnum) as d from pg_attribute a where a.attrelid = 'groups'::regclass and a.attname = 'sealed_name'")).rows[0]?.d;
    expect(note).toMatch(/class S/);
  });

  it("the group name is in no dump of the table", async () => {
    const canary = `CanaryGroup-${randomUUID().slice(0, 8)}`;
    await make(canary);
    const dump = (await pool().query<{ t: string }>("select x::text as t from groups x")).rows.map((r) => r.t).join("\n");
    for (const form of [canary, canary.toLowerCase(), Buffer.from(canary).toString("hex"), Buffer.from(canary).toString("base64")]) expect(dump.includes(form)).toBe(false);
  });
});
