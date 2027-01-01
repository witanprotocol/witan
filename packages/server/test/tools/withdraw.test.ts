// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import { brainWithdraw } from "../../src/tools/withdraw.js";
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

  it("a read log that cannot be written changes nothing", async () => {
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
  });

  it("an item store that fails after the checks is unavailable and logged, never not_found: the note is still pending", async () => {
    const id = await a.proposal();
    await pool().query("revoke select on version_citations from witan_app");
    const from = a.e.logs.length;
    try {
      expect(await withdraw({ item_id: id })).toEqual(UNAVAILABLE);
    } finally {
      await pool().query("grant select on version_citations to witan_app");
    }
    expect(a.e.logs.slice(from)).toContain("brain_withdraw unavailable before the transition: db_42501");
    expect((await a.stateOf(id)).status).toBe("pending");
  });

  // Another agent of the writer acts between the checks of the first call and its change: that call takes back only the proposal it checked.
  describe("when the writer's other agent gets there first", () => {
    const meanwhile = async (id: string) => itemOf(await withdraw({ item_id: id }, a.e.w.alice, "ag-brand-new"));
    const proposeToOrg = async (id: string) => expect((await a.e.call("brain_propose", { item_id: id, target_scope_id: a.e.w.scopes.org }, { person: a.e.w.alice })).isError).toBe(false);
    /** A call whose `method` of `part` runs `other` once before it goes on. */
    const interrupted = (part: "audit" | "ring", method: "beginFloor" | "getDataKey", other: () => Promise<unknown>, id: string) => {
      const d = a.e.depsFor();
      let done = false;
      const proxy = new Proxy(d[part] as object, {
        get: (t, p) => {
          const member: unknown = Reflect.get(t, p);
          if (typeof member !== "function") return member;
          return async (...args: unknown[]) => {
            if (p === method && !done) {
              done = true;
              await other();
            }
            return (member as (...x: unknown[]) => unknown).apply(t, args);
          };
        },
      });
      return brainWithdraw({ ...d, [part]: proxy }, a.e.token(a.e.w.alice), { item_id: id });
    };

    it.each([
      ["between the checks and the change", "audit", "beginFloor"],
      ["before the content is opened", "ring", "getDataKey"],
    ] as const)("withdrawn and proposed again %s: invalid_state, and the new proposal stays pending", async (_when, part, method) => {
      const id = await a.proposal();
      const out = await interrupted(part, method, async () => {
        await meanwhile(id);
        await proposeToOrg(id);
      }, id);
      expect(out).toEqual(INVALID_STATE);
      expect(await a.stateOf(id)).toMatchObject({ status: "pending", target_scope_id: a.e.w.scopes.org });
    });

    it("only withdrawn before the content is opened: invalid_state, not not_found", async () => {
      const id = await a.proposal();
      expect(await interrupted("ring", "getDataKey", () => meanwhile(id), id)).toEqual(INVALID_STATE);
      expect((await a.stateOf(id)).status).toBe("private");
    });
  });

  describe("a version that does not open (REQ-WRT-029 item 2, REQ-TOOL-121)", () => {
    const damageContent = (id: string) => pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [id]);
    const reads = async (id: string) => (await pool().query("select 1 from readlog.entries where version_id = $1", [id])).rows.length;

    it("is taken back all the same and answered as not_found, with no read recorded: nothing was returned", async () => {
      const id = await a.proposal();
      await damageContent(id);
      expect(await withdraw({ item_id: id })).toEqual(NOT_FOUND);
      expect((await a.stateOf(id)).status).toBe("private");
      expect(await reads(id)).toBe(0);
      expect(await withdraw({ item_id: id })).toEqual(INVALID_STATE);
    });

    it.each(["damaged", "gone"] as const)("is taken back too when every key wrap of it is %s: the wraps stay as they are, an alert is raised, and nobody can publish it (TC-CRYPT-042 (a), (d))", async (how) => {
      const id = await a.proposal();
      const { dek } = (await pool().query<{ dek: string }>("select dek_id as dek from item_versions where id = $1", [id])).rows[0] as { dek: string };
      const wraps = async () => (await a.e.kr.query("select wrap_id, wrapped, status_class from item_data_keys where dek_id = $1 order by wrap_id", [dek])).rows;
      await a.e.kr.query(how === "gone" ? "delete from item_data_keys where dek_id = $1" : "update item_data_keys set wrapped = set_byte(wrapped, length(wrapped) - 1, get_byte(wrapped, length(wrapped) - 1) # 1) where dek_id = $1", [dek]);
      const before = await wraps();
      expect(before).toHaveLength(how === "gone" ? 0 : 1);
      const carol = await a.browserFor(a.e.w.carol);
      const url = `/approvals/${id}`;
      expect((await carol.req("GET", url)).body).not.toContain(`action="${url}/confirm"`);
      expect(await withdraw({ item_id: id })).toEqual(NOT_FOUND);
      expect((await a.stateOf(id)).status).toBe("private");
      expect(await wraps()).toEqual(before);
      await settleAllAlerts();
      expect((await pool().query("select 1 from integrity_alerts")).rows.length).toBeGreaterThan(0);
      expect(await a.e.call("brain_propose", { item_id: id, target_scope_id: a.e.w.scopes.fin }, { person: a.e.w.alice })).toEqual(NOT_FOUND);
      expect((await a.stateOf(id)).status).toBe("private");
    });

    it("is unavailable and unchanged while the keyring is down", async () => {
      const id = await a.proposal();
      await damageContent(id);
      const d = a.e.depsFor();
      const ring = new Proxy(d.ring, { get: (t, p, r) => (p === "getDataKey" ? () => Promise.reject(new Error("keyring down")) : Reflect.get(t, p, r)) });
      expect(await brainWithdraw({ ...d, ring }, a.e.token(a.e.w.alice), { item_id: id })).toEqual(UNAVAILABLE);
      expect((await a.stateOf(id)).status).toBe("pending");
    });
  });
});
