// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { BuiltinDirectory, hashPassword, newPersonHandle } from "../src/directory/builtin.js";
import type { PersonHandle } from "../src/directory/types.js";
import { startTestDb, type TestDb } from "./helpers/testdb.js";

describe("builtin directory", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await startTestDb();
  });
  afterAll(async () => {
    await db.stop();
  });
  beforeEach(async () => {
    await db.pool.query("truncate group_members, groups, users, persons cascade");
  });

  async function addUser(username: string, password: string, status = "active"): Promise<PersonHandle> {
    const handle = newPersonHandle();
    const p = await db.pool.query<{ id: string }>(
      "insert into persons (person_handle) values ($1) returning id",
      [handle],
    );
    await db.pool.query("insert into users (person_id, username, password_hash, status) values ($1,$2,$3,$4)", [
      p.rows[0]?.id,
      username,
      await hashPassword(password),
      status,
    ]);
    return handle;
  }

  it("authenticate returns handle for right password", async () => {
    const handle = await addUser("alice", "correct horse battery");
    const dir = new BuiltinDirectory(db.pool);
    expect(await dir.authenticate("alice", "correct horse battery")).toBe(handle);
    expect(await dir.authenticate("ALICE", "correct horse battery")).toBe(handle);
  });

  it("authenticate returns null for wrong password and for unknown user with equal timing class", async () => {
    await addUser("alice", "correct horse battery");
    const verify = vi.fn(async (_hash: string, _password: string) => false);
    const dir = new BuiltinDirectory(db.pool, { verify });
    expect(await dir.authenticate("alice", "wrong")).toBeNull();
    expect(verify).toHaveBeenCalledTimes(1);
    verify.mockClear();
    expect(await dir.authenticate("nobody", "wrong")).toBeNull();
    // The unknown-user path still runs one Argon2 verify, against a dummy hash.
    expect(verify).toHaveBeenCalledTimes(1);
    expect(verify.mock.calls[0]?.[0].startsWith("$argon2id$")).toBe(true);
  });

  it("facts reads live membership", async () => {
    const handle = await addUser("alice", "correct horse battery");
    const g = await db.pool.query<{ id: string }>("insert into groups (name) values ('G-fin') returning id");
    const gid = g.rows[0]?.id ?? "";
    await db.pool.query(
      "insert into group_members (group_id, person_id) select $1, id from persons where person_handle = $2",
      [gid, handle],
    );
    const dir = new BuiltinDirectory(db.pool);
    expect((await dir.facts(handle)).groupIds).toContain(gid);
    await db.pool.query("delete from group_members"); // REQ-SEC-014: the next call sees the removal
    expect((await dir.facts(handle)).groupIds).not.toContain(gid);
  });

  it("disabled user facts status disabled", async () => {
    const handle = await addUser("dis", "correct horse battery", "disabled");
    const dir = new BuiltinDirectory(db.pool);
    expect((await dir.facts(handle)).status).toBe("disabled");
    expect(await dir.authenticate("dis", "correct horse battery")).toBeNull();
    expect((await dir.facts("unknown" as PersonHandle)).status).toBe("disabled");
  });

  it("person_handle is not derived from username or email", async () => {
    const a = newPersonHandle();
    const b = newPersonHandle();
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[a-z2-7]{26}$/); // 128 bits in base32
    const handle = await addUser("alice@example.com", "correct horse battery");
    expect(handle).not.toContain("alice");
  });

  it("stores passwords as Argon2id", async () => {
    await addUser("alice", "correct horse battery");
    const { rows } = await db.pool.query<{ password_hash: string }>("select password_hash from users");
    expect(rows[0]?.password_hash.startsWith("$argon2id$")).toBe(true);
  });
});
