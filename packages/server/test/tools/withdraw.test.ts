// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { addAgent } from "../helpers/authz.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// What `brain_withdraw` answers, and to whom (REQ-TOOL-007 to 009, 012, 121, REQ-AUTHZ-032, 042; TC-LEAK-003). The change itself is in `test/items/withdraw.test.ts`.
describe("brain_withdraw", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
    await addAgent(a.e.k.db.pool, a.e.w.orgId, "ag-brand-new", "new");
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
  });

  const pool = () => a.e.k.db.pool;
  const withdraw = (args: unknown, person = a.e.w.alice, agent = "ag-all") => a.e.call("brain_withdraw", args, { person, agent });
  const unknown = () => `iv_${randomBytes(13).toString("hex").slice(0, 26)}`;
  const itemOf = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_withdraw", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };

  it("returns the version as it now is, records the read, and the version can be proposed again", async () => {
    const id = await a.proposal();
    const item = itemOf(await withdraw({ item_id: id }));
    expect(item).toMatchObject({ id, status: "private", title: "Forecast note", content: "Numbers for the quarter", scope: { type: "private" } });
    expect(item).not.toHaveProperty("target_scope");
    expect((await a.e.call("brain_get", { item_id: id }, { person: a.e.w.alice })).structured).toEqual({ item });
    const log = await pool().query("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [a.e.w.alice, id]);
    expect(log.rows[0]).toEqual({ recorded_scope_id: a.e.w.scopes.priv.alice });
    expect((await a.e.call("brain_propose", { item_id: id, target_scope_id: a.e.w.scopes.org }, { person: a.e.w.alice })).isError).toBe(false);
  });

  it("a version of the caller's own that is not pending is invalid_state: withdrawn before, private, published", async () => {
    const id = await a.proposal();
    itemOf(await withdraw({ item_id: id }));
    expect(await withdraw({ item_id: id })).toEqual(INVALID_STATE);
    const published = await a.e.put({ scope: a.e.w.scopes.fin, kind: "group", status: "published", writer: a.e.w.alice, title: "Own published", content: "x" });
    expect(await withdraw({ item_id: published })).toEqual(INVALID_STATE);
    expect((await a.stateOf(published)).status).toBe("published");
  });

  it("everyone but the writer gets the answer for an unknown ID, the steward who may read it included, and nothing changes", async () => {
    const id = await a.proposal();
    const published = await a.e.put({ scope: a.e.w.scopes.fin, kind: "group", status: "published", writer: a.e.w.alice, title: "Published", content: "x" });
    expect((await a.e.call("brain_get", { item_id: id }, { person: a.e.w.carol })).isError).toBe(false); // control: carol reads it as steward
    for (const person of [a.e.w.carol, a.erin, a.hana, a.e.w.bob, a.admin]) {
      const none = await withdraw({ item_id: unknown() }, person);
      expect(none).toEqual(NOT_FOUND);
      for (const target of [id, published]) expect(JSON.stringify(await withdraw({ item_id: target }, person))).toBe(JSON.stringify(none));
    }
    expect((await a.stateOf(id)).status).toBe("pending");
  });

  it("both principals count: an agent without write_private or without read on private gets not_found, a new agent has both by default", async () => {
    const id = await a.proposal();
    for (const agent of ["ag-nowrite", "ag-nopriv", "ag-wonly"]) expect(await withdraw({ item_id: id }, a.e.w.alice, agent), agent).toEqual(NOT_FOUND);
    expect((await a.stateOf(id)).status).toBe("pending");
    itemOf(await withdraw({ item_id: id }, a.e.w.alice, "ag-brand-new"));
  });

  it("asks nothing of the target: a writer who is not in the scope takes the proposal back, also while writes are paused", async () => {
    const id = await a.proposal({ writer: a.e.w.bob }); // bob is not in Finance
    await pool().query("update read_log_state set resume_at = $1", [new Date(a.e.k.clock.now().getTime() + 3_600_000)]);
    try {
      expect(itemOf(await withdraw({ item_id: id }, a.e.w.bob)).status).toBe("private");
    } finally {
      await pool().query("update read_log_state set resume_at = null");
    }
  });

  it("the arguments are checked first", async () => {
    const id = await a.proposal();
    for (const bad of [{}, { item_id: "" }, { item_id: id, reason: "changed my mind" }, null]) expect(await withdraw(bad), JSON.stringify(bad)).toEqual(INVALID_INPUT);
    expect((await a.stateOf(id)).status).toBe("pending");
  });

  it("a version that does not open is not found, and stays as it is; a read log that cannot be written changes nothing", async () => {
    const id = await a.proposal();
    await pool().query("create function test_no_log() returns trigger language plpgsql as $$ begin raise exception 'no'; end $$");
    await pool().query("create trigger test_no_log before insert on readlog.entries for each row execute function test_no_log()");
    try {
      expect(await withdraw({ item_id: id })).toEqual(UNAVAILABLE);
    } finally {
      await pool().query("drop trigger test_no_log on readlog.entries");
      await pool().query("drop function test_no_log()");
    }
    expect((await a.stateOf(id)).status).toBe("pending");
    await pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [id]);
    expect(await withdraw({ item_id: id })).toEqual(NOT_FOUND);
    expect((await a.stateOf(id)).status).toBe("pending");
  });
});
