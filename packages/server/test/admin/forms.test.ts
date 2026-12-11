// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Single-use admin forms (REQ-SEC-049, REQ-ADM-003, plan Task 2): the row holds the token's hash, never the token; a form is good only for its own live
// page session, kind and object; old forms and the forms of revoked sessions are swept.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { consumeForm, formTokenHash, issueForm, markFormUsed, sweepForms } from "../../src/admin/forms.js";
import { insertBareUser } from "../helpers/accounts.js";
import { startTestDb, type TestDb } from "../helpers/testdb.js";

describe("admin forms", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => db?.stop());

  const session = async (): Promise<string> => {
    const personId = await insertBareUser(db.pool, `h-${randomUUID()}`);
    const r = await db.pool.query<{ id: string }>("insert into page_sessions (token_hash, person_id, created_at) values ($1, $2, now()) returning id", [randomUUID(), personId]);
    return r.rows[0]?.id as string;
  };

  it("stores only the SHA-256 of a 128-bit token, and binds the kind, the object and the shown state", async () => {
    const s = await session();
    const token = await issueForm(db.app, s, "group.rename", "g1", { generation: 3 });
    expect(token).toMatch(/^[0-9a-z]{26}$/);
    const dump = JSON.stringify((await db.pool.query("select * from admin_forms")).rows);
    expect(dump).not.toContain(token);
    const row = (await db.pool.query<{ token_hash: Buffer; bound: unknown }>("select token_hash, bound from admin_forms where page_session_id = $1", [s])).rows[0];
    expect(row?.token_hash.equals(formTokenHash(token))).toBe(true);
    expect(row?.bound).toEqual({ generation: 3 });
    expect(await issueForm(db.app, s, "group.rename", "g1", { generation: 3 })).not.toBe(token);
  });

  it("is forbidden for another session, kind or object, or an unknown or malformed token; used once it is `used`", async () => {
    const s = await session();
    const other = await session();
    const token = await issueForm(db.app, s, "group.rename", "g1", { generation: 1 });
    expect(await consumeForm(db.app, other, token, "group.rename", "g1")).toBe("forbidden");
    expect(await consumeForm(db.app, s, token, "group.delete", "g1")).toBe("forbidden");
    expect(await consumeForm(db.app, s, token, "group.rename", "g2")).toBe("forbidden");
    expect(await consumeForm(db.app, s, "0".repeat(26), "group.rename", "g1")).toBe("forbidden");
    expect(await consumeForm(db.app, s, `${token} `, "group.rename", "g1")).toBe("forbidden");
    expect(await consumeForm(db.app, s, token, "group.rename", "g1")).toEqual({ bound: { generation: 1 } });
    await markFormUsed(db.app, token, new Date());
    expect(await consumeForm(db.app, s, token, "group.rename", "g1")).toBe("used");
  });

  it("the serving role cannot change what a form is bound to", async () => {
    const s = await session();
    await issueForm(db.app, s, "group.rename", "g1", { generation: 1 });
    await expect(db.app.query("update admin_forms set bound = '{}' where page_session_id = $1", [s])).rejects.toThrow(/permission denied/);
  });

  it("a revoked page session's forms stop working and are swept; old forms are swept; a deleted session takes its forms", async () => {
    const s = await session();
    const live = await session();
    const token = await issueForm(db.app, s, "agent.block", "e1", {});
    const keep = await issueForm(db.app, live, "agent.block", "e1", {});
    const old = await issueForm(db.app, live, "agent.block", "e2", {});
    await db.pool.query("update admin_forms set created_at = now() - interval '25 hours' where token_hash = $1", [formTokenHash(old)]);
    await db.pool.query("update page_sessions set revoked_at = now() where id = $1", [s]);
    expect(await consumeForm(db.app, s, token, "agent.block", "e1")).toBe("forbidden");
    expect(await sweepForms(db.app, new Date())).toBeGreaterThanOrEqual(2);
    const left = (await db.pool.query<{ token_hash: Buffer }>("select token_hash from admin_forms where page_session_id in ($1, $2)", [s, live])).rows;
    expect(left.map((r) => r.token_hash.toString("hex"))).toEqual([formTokenHash(keep).toString("hex")]);
    await db.pool.query("delete from page_sessions where id = $1", [live]);
    expect((await db.pool.query("select 1 from admin_forms where page_session_id = $1", [live])).rows).toHaveLength(0);
  });
});
