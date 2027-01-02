// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createInProgress } from "../../src/audit/in-progress.js";
import { SESSION_COOKIE } from "../../src/auth/sessions.js";
import { establishPageContext } from "../../src/authz/page.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { eraseResumer, finishErase, type EraseDeps, type FinishDeps } from "../../src/items/erase.js";
import { affectedBy, eraseSharedVersion, type Affected, type EraseSharedResult } from "../../src/items/withhold.js";
import { NOT_FOUND, REPLACED_SINCE } from "../../src/tools/result.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { addGrant } from "../helpers/authz.js";

// T8, the change itself (REQ-TOOL-902, REQ-SEC-038, 040, 051, REQ-ERA-011): what goes with a shared version that is deleted, and what races with it. The link and the
// page are in `test/web/delete.test.ts`.
describe("deleting a shared version (T8)", () => {
  let a: ApprovalEnv;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
    for (const selector of ["groups", "org"] as const) await addGrant(pool(), "ag-all", { selector, actions: ["delete"], effect: "allow" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.transitionStep.current = undefined;
    await a.e.reset();
    await pool().query("truncate actions_in_progress, item_numbers");
    await a.e.kr.query("truncate erasure_log");
    a.logs.length = 0;
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const fin = () => w().scopes.fin;
  const people = () => w().scopes.other;
  const org = () => w().scopes.org;
  const status = async (id: string) => (await a.stateOf(id)).status;
  const deps = (over: Partial<EraseDeps> = {}): EraseDeps => {
    const d = a.e.depsFor();
    return { keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, clock: d.clock, audit: a.audit.audit, directory: d.context.directory, log: (m) => a.logs.push(m), ...over };
  };
  const shared = (title: string, o: { scope?: string; kind?: "group" | "org"; writer?: string; status?: "published" | "superseded" | "withheld"; supersedes?: string } = {}) =>
    a.e.put({ scope: o.scope ?? fin(), kind: o.kind ?? "group", status: o.status ?? "published", writer: o.writer ?? w().alice, title, content: `Words of ${title}`, ...(o.supersedes ? { supersedes: o.supersedes } : {}) });
  const builtOn = (id: string, source: string, kind?: "declared" | "observed" | "request") => a.e.builtOn(id, source, kind);
  /** The events that the server writes when a shared version is written and approved. Without them the walk asks for it, because it knows no order. */
  const withEvents = async (id: string) => {
    for (const e of ["write", "approve"]) await pool().query("insert into version_events (version_id, event) values ($1, $2)", [id, e]);
    return id;
  };
  /** What the page would show this steward now. */
  const affected = async (id: string, person = w().carol): Promise<Affected> => {
    const ctx = await establishPageContext(a.e.depsFor().context, person as PersonHandle, "sess-page");
    try {
      return await affectedBy(ctx.client, id);
    } finally {
      await ctx.abort();
    }
  };
  const makeLink = async (id: string, person = w().carol): Promise<Buffer> => {
    const link = randomBytes(32);
    await pool().query("insert into delete_links values ($1, $2, $3, 'ag-all', now(), now() + interval '1 hour')", [link, id, person]);
    return link;
  };
  async function remove(id: string, o: { person?: string; seen?: string; link?: Buffer; over?: Partial<EraseDeps>; fresh?: boolean; between?: () => Promise<unknown> } = {}): Promise<EraseSharedResult> {
    const person = o.person ?? w().carol;
    const browser = await a.browserFor(person, { fresh: o.fresh ?? true });
    const session = await a.sessions.getPageSession(browser.jar.get(SESSION_COOKIE) as string);
    const ctx = await establishPageContext(a.e.depsFor().context, person as PersonHandle, "sess-page");
    await ctx.abort();
    const input = { versionId: id, link: o.link ?? (await makeLink(id, person)), seen: o.seen ?? (await affected(id, person)).digest, session: session!, caller: ctx };
    await o.between?.();
    return eraseSharedVersion(deps(o.over), input);
  }
  const DONE = { kind: "erased", finished: true };
  const CHANGED = { kind: "refused", why: "changed" };
  const propose = (who: "alice" | "bob", id: string) => a.e.call("brain_propose", { item_id: id, target_scope_id: org() }, { person: w()[who] });
  const requiredOf = async (id: string) => (await pool().query("select state, recorded_scope_id as scope from declassifications where proposal_version_id = $1 and state <> 'void'", [id])).rows;
  const approveAs = async (person: string, id: string) => {
    const b = await a.browserFor(person);
    return b.req("POST", `/approvals/${id}/confirm`, formFields((await b.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`));
  };
  /** A Finance note, a Company note built on it, and bob's private one, which he wrote after he read the Company one. The two last ones through the tools. */
  const through = async () => {
    const f = await withEvents(await shared("Finance note"));
    const z = await builtOn(await withEvents(await shared("Company note", { scope: org(), kind: "org" })), f);
    expect((await a.e.call("brain_get", { item_id: z }, { person: w().bob })).isError).toBe(false);
    const made = await a.e.call("brain_remember", { title: "Bob's note", content: "From the Company note" }, { person: w().bob });
    const y = (made.structured as { item: { id: string } }).item.id;
    expect((await pool().query("select source_version_id as id, kind, via_version_id as via from version_sources where version_id = $1 order by kind desc", [y])).rows).toEqual([{ id: z, kind: "observed", via: null }, { id: f, kind: "chain", via: z }]);
    return { f, z, y };
  };
  const hanaStewardsTheCompany = (): void => {
    for (const [when, sql] of [[beforeAll, "insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2"], [afterAll, "delete from scope_stewards where scope_id = $1 and person_id = (select id from persons where person_handle = $2)"]] as const) {
      when(() => pool().query(sql, [org(), a.hana]));
    }
  };
  const tool = async (name: Parameters<typeof a.e.call>[0], args: object, person: string): Promise<string> => {
    const r = await a.e.call(name, args as never, { person });
    expect(r.isError, `${name}: ${JSON.stringify(r.structured)}`).toBe(false);
    return (r.structured as { item: { id: string } }).item.id;
  };
  const offer = (person: string, id: string, target = org()) => tool("brain_propose", { item_id: id, target_scope_id: target }, person);
  const withdraw = (person: string, id: string) => tool("brain_withdraw", { item_id: id }, person);
  /** Carol confirms for Finance that this proposal may go on. */
  const confirmForFinance = (id: string) => confirmFor(fin(), w().carol, id);
  const confirmFor = async (scope: string, steward: string, id: string) => {
    const path = `/declassifications/${(await pool().query("select id from declassifications where proposal_version_id = $1 and recorded_scope_id = $2 and state = 'required'", [id, scope])).rows[0].id}`;
    const b = await a.browserFor(steward);
    expect((await b.req("POST", `${path}/confirm`, formFields((await b.req("GET", path)).body, `${path}/confirm`))).statusCode).toBeLessThan(400);
  };
  /** Carol's Finance note, alice's proposal to the Company built on it, and hana's private note, which she wrote after she opened the proposal on its page. */
  const throughProposal = async () => {
    const f = await withEvents(await shared("Finance note", { writer: w().carol }));
    await tool("brain_get", { item_id: f }, w().alice);
    const z = await tool("brain_remember", { title: "Alice's proposal", content: "From the Finance note" }, w().alice);
    await offer(w().alice, z);
    await confirmForFinance(z);
    expect((await (await a.browserFor(a.hana)).req("GET", `/approvals/${z}`)).statusCode).toBe(200);
    const y = await tool("brain_remember", { title: "Hana's note", content: "From the proposal" }, a.hana);
    expect((await pool().query("select source_version_id as id, kind, via_version_id as via from version_sources where version_id = $1 order by kind desc", [y])).rows).toEqual([{ id: z, kind: "observed", via: null }, { id: f, kind: "chain", via: z }]);
    return { f, z, y };
  };
  const audited = async () => (await pool().query("select action, action_id, actor_kind, refs, attrs, counts from audit_records where seq > $1 order by seq", [floor])).rows;
  const logged = async () => (await a.e.kr.query("select version_id, scope from erasure_log order by entry")).rows;
  const indexed = async (ids: string[]) => (await pool().query<{ id: string }>("select version_id as id from search.entries where version_id = any ($1) order by 1", [ids])).rows.map((r) => r.id);

  it("hides what was built on it, to the end of the chain and in every place, in one action; the note itself is erased and its data key destroyed", async () => {
    const v = await shared("Root");
    const d1 = await builtOn(await shared("One", { writer: w().carol }), v);
    const d2 = await builtOn(await shared("Two", { scope: people(), writer: a.hana }), d1, "declared");
    const d3 = await builtOn(await shared("Three", { scope: org(), kind: "org", writer: w().bob }), d2, "request");
    const old = await builtOn(await shared("Replaced", { status: "superseded" }), v);
    const other = await shared("Not built on it");
    const dek = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [v])).rows[0]!.dek_id;

    expect(await remove(v)).toEqual(DONE);

    expect(await status(v)).toBe("erased");
    for (const id of [d1, d2, d3, old]) expect(await status(id)).toBe("withheld");
    expect(await status(other)).toBe("published");
    expect((await a.e.kr.query("select 1 from item_data_keys where dek_id = $1", [dek])).rowCount).toBe(0);
    expect(await logged()).toEqual([{ version_id: v, scope: fin() }]);
    expect(await indexed([v, d1, d2, d3, old, other])).toEqual([other]);
    for (const id of [v, d1]) expect(await a.e.call("brain_get", { item_id: id }, { person: w().alice })).toEqual(NOT_FOUND);
    // The hidden ones keep their words and their keys: a steward can bring them back.
    expect((await pool().query("select 1 from item_versions v where v.id = $1 and v.body is not null and v.version_number = 1", [d1])).rowCount).toBe(1);
    expect((await a.e.kr.query("select k.wrap_id from item_data_keys k where k.dek_id = (select $1::text)", [(await pool().query("select dek_id from item_versions where id = $1", [d1])).rows[0].dek_id])).rowCount).toBe(1);

    // One delete, one record of what it hid, and neither says how many on the first one.
    const records = await audited();
    expect(records.map((r) => [r.action, r.actor_kind])).toEqual([["version.delete", "person"], ["version.withhold", "system"]]);
    expect(new Set(records.map((r) => r.action_id)).size).toBe(1);
    expect(records[0].refs).toEqual(expect.arrayContaining([["version", v, "deleted"]]));
    expect(JSON.stringify(records[0])).not.toContain("withheld");
    expect(records[1].refs.map((r: string[]) => r[1]).sort()).toEqual([d1, d2, d3, old].sort());
    // The event of a hidden version names nobody, no agent and no version, so its stewards do not learn who deleted what.
    expect((await pool().query("select event, actor_handle, agent_client_id, channel from version_events where version_id = $1", [d1])).rows).toEqual([{ event: "withhold", actor_handle: null, agent_client_id: null, channel: "system" }]);
    expect((await pool().query("select event, actor_handle, channel from version_events where version_id = $1", [v])).rows).toEqual([{ event: "delete", actor_handle: w().carol, channel: "approval_page" }]);
    expect((await pool().query("select kind, state from actions_in_progress")).rows).toEqual([{ kind: "version.delete", state: "complete" }]);
  });

  it("a version that names it only in its chain is hidden too but not counted, one that is hidden already is passed over, and the version it replaced stays replaced", async () => {
    const before = await shared("Version one", { status: "superseded" });
    const v = await shared("Version two", { supersedes: before });
    await a.e.source(v, before, "observed", fin());
    const between = await shared("Between them");
    const far = await shared("Knows it by the chain");
    await a.e.source(far, v, "chain", fin(), between);
    const hidden = await builtOn(await shared("Hidden before", { status: "withheld" }), v);
    const behind = await builtOn(await shared("Brought back since"), hidden);
    expect(await affected(v)).toMatchObject({ hidden: 0, returned: 0 });
    expect(await remove(v)).toEqual(DONE);
    expect(await status(before)).toBe("superseded");
    expect(await status(between)).toBe("published");
    expect(await status(far)).toBe("withheld");
    expect(await status(hidden)).toBe("withheld");
    expect(await status(behind)).toBe("withheld");
    expect((await audited()).map((r) => r.action)).toEqual(["version.delete", "version.withhold"]);
  });

  describe("a note that was built on it through another one, which was deleted before (REQ-SEC-059)", () => {
    hanaStewardsTheCompany();

    it("published: it is hidden, and the page does not count it", async () => {
      const { f, z, y } = await through();
      expect(await remove(z, { person: a.hana })).toEqual(DONE);
      expect((await propose("bob", y)).isError).toBe(false);
      expect((await approveAs(a.hana, y)).statusCode).toBeLessThan(400);
      expect(await status(y)).toBe("published");
      // Carol can read Y, but nobody can see any more how it hangs together with F.
      expect(await affected(f)).toMatchObject({ hidden: 0, returned: 0 });
      expect(await remove(f)).toEqual(DONE);
      expect(await status(y)).toBe("withheld");
      expect(await a.e.call("brain_get", { item_id: y }, { person: w().alice })).toEqual(NOT_FOUND);
    });

    it("waiting: it goes back, and proposed again it waits for a steward of the place of the note that is gone", async () => {
      const { f, z, y } = await through();
      expect(await remove(z, { person: a.hana })).toEqual(DONE);
      expect((await propose("bob", y)).isError).toBe(false);
      expect(await affected(f)).toMatchObject({ hidden: 0, returned: 0 });
      expect(await remove(f)).toEqual(DONE);
      expect(await status(y)).toBe("private");
      expect((await propose("bob", y)).isError).toBe(false);
      expect(await requiredOf(y)).toEqual([{ state: "required", scope: fin() }]);
    });

    it("control, the one between is still there: both are hidden", async () => {
      const { f, z, y } = await through();
      expect((await propose("bob", y)).isError).toBe(false);
      expect((await approveAs(a.hana, y)).statusCode).toBeLessThan(400);
      expect(await affected(f)).toMatchObject({ hidden: 2 });
      expect(await remove(f)).toEqual(DONE);
      expect([await status(z), await status(y)]).toEqual(["withheld", "withheld"]);
    });
  });

  describe("a note built on it through a proposal that went back (REQ-SEC-059)", () => {
    hanaStewardsTheCompany();
    const goesBack = async (how: string, z: string) => {
      if (how !== "rejected") return void (await withdraw(w().alice, z));
      const b = await a.browserFor(a.hana);
      expect((await b.req("POST", `/approvals/${z}/reject`, formFields((await b.req("GET", `/approvals/${z}`)).body, `/approvals/${z}/reject`))).statusCode).toBeLessThan(400);
    };
    const publish = async (person: string, id: string, state = "published") => {
      expect((await approveAs(person, id)).statusCode).toBeLessThan(400);
      expect(await status(id)).toBe(state);
    };
    const forFinance = () => [{ state: "required", scope: fin() }];

    it.each(["withdrawn", "rejected", "waiting again"])("published, the proposal was %s: it is hidden", async (how) => {
      const { f, z, y } = await throughProposal();
      await goesBack(how, z);
      await offer(a.hana, y);
      await publish(a.hana, y);
      if (how === "waiting again") await offer(w().alice, z);
      expect(await remove(f)).toEqual(DONE);
      expect([await status(y), await status(z)]).toEqual(["withheld", "private"]);
      expect(await a.e.call("brain_get", { item_id: y }, { person: w().bob })).toEqual(NOT_FOUND);
    });

    it.each(["withdrawn", "rejected"])("waiting, the proposal was %s: it goes back, and proposed again it waits for Finance", async (how) => {
      const { f, z, y } = await throughProposal();
      await goesBack(how, z);
      await offer(a.hana, y);
      expect(await remove(f)).toEqual(DONE);
      expect(await status(y)).toBe("private");
      await offer(a.hana, y);
      expect(await requiredOf(y)).toEqual(forFinance());
    });

    it("private, proposed after the delete: it waits for Finance, whose page shows and records the source that is gone", async () => {
      const { f, z, y } = await throughProposal();
      await goesBack("withdrawn", z);
      expect(await remove(f)).toEqual(DONE);
      await offer(a.hana, y);
      expect(await requiredOf(y)).toEqual(forFinance());
      const request = (await pool().query("select id from declassifications where proposal_version_id = $1 and state = 'required'", [y])).rows[0].id;
      await pool().query("delete from readlog.entries where person_handle = $1", [w().carol]);
      const page = await (await a.browserFor(w().carol)).req("GET", `/declassifications/${request}`);
      expect(page.body.match(/is removed or that you cannot read/g)).toHaveLength(1);
      expect((await pool().query("select kind from readlog.entries where person_handle = $1 and version_id = $2", [w().carol, f])).rows).toEqual([{ kind: "request" }]);
    });

    it("private, proposed after the delete: it waits for Finance, also when the proposal was published in Finance since", async () => {
      const { f, z, y } = await throughProposal();
      await goesBack("withdrawn", z);
      expect(await remove(f)).toEqual(DONE);
      await offer(w().alice, z, fin());
      await publish(w().carol, z);
      await offer(a.hana, y);
      expect(await requiredOf(y)).toEqual(forFinance());
    });

    it("control: the source is still there, nobody is asked", async () => {
      const { z, y } = await throughProposal();
      await goesBack("withdrawn", z);
      await offer(a.hana, y);
      expect(await requiredOf(y)).toEqual([]);
      await publish(a.hana, y);
    });

    it("control: Finance confirmed the proposal again after the delete, nobody is asked twice", async () => {
      const { f, z, y } = await throughProposal();
      await goesBack("withdrawn", z);
      expect(await remove(f)).toEqual(DONE);
      await offer(w().alice, z);
      await confirmForFinance(z);
      await publish(a.hana, z);
      await offer(a.hana, y);
      expect(await requiredOf(y)).toEqual([]);
      await publish(a.hana, y);
    });

    it("a waiting note behind a deleted one goes back with the proposal it knows by its chain", async () => {
      // Alice's own note is private when she builds the proposal on it, and is published in Finance later. So hana's and bob's notes do not name it.
      const n = await tool("brain_remember", { title: "Alice's note", content: "c" }, w().alice);
      const p = await tool("brain_remember", { title: "Alice's proposal", content: "c" }, w().alice);
      await offer(w().alice, n, fin());
      await publish(w().carol, n);
      await offer(w().alice, p);
      expect((await (await a.browserFor(a.hana)).req("GET", `/approvals/${p}`)).statusCode).toBe(200);
      const z = await tool("brain_remember", { title: "Hana's note", content: "c" }, a.hana);
      await withdraw(w().alice, p);
      await offer(a.hana, z);
      await publish(a.hana, z);
      await tool("brain_get", { item_id: z }, w().bob);
      const y = await tool("brain_remember", { title: "Bob's note", content: "c" }, w().bob);
      expect((await pool().query("select source_version_id as id, kind, via_version_id as via from version_sources where version_id = $1 order by kind desc", [y])).rows).toEqual([{ id: z, kind: "observed", via: null }, { id: p, kind: "chain", via: z }]);
      expect(await remove(z, { person: a.hana })).toEqual(DONE);
      await offer(w().bob, y);
      await offer(w().alice, p);
      expect([await status(p), await status(y)]).toEqual(["pending", "pending"]);
      expect(await remove(n)).toEqual(DONE);
      expect([await status(p), await status(y)]).toEqual(["private", "private"]);
    });
  });

  describe("who has to agree after a delete (REQ-SEC-036, 059)", () => {
    hanaStewardsTheCompany();
    // Alice proposes to People too.
    const peopleAnd = "(select group_id from scope_groups where scope_id = $1)";
    beforeAll(() => pool().query(`insert into group_members (group_id, person_id) select ${peopleAnd}, id from persons where person_handle = $2`, [people(), w().alice]));
    afterAll(() => pool().query(`delete from group_members where group_id = ${peopleAnd} and person_id = (select id from persons where person_handle = $2)`, [people(), w().alice]));
    const note = (person: string, title: string) => tool("brain_remember", { title, content: `Words of ${title}` }, person);
    const openAs = async (person: string, id: string) => expect((await (await a.browserFor(person)).req("GET", `/approvals/${id}`)).statusCode).toBe(200);
    const publish = async (person: string, id: string) => {
      expect((await approveAs(person, id)).statusCode).toBeLessThan(400);
      expect(await status(id)).toBe("published");
    };
    const asked = async (id: string) => (await requiredOf(id)).map((r) => `${r.scope} ${r.state}`);

    it.each([
      ["hidden from everyone", 0],
      ["published", 0],
      ["published, and the clock is set back before the second approval", 5],
    ] as const)("a yes for a group is no yes for the Company: the note between was approved again after the one built on it was written; that one is %s", async (middle, back) => {
      // Forward first: a server whose last key check lies in the future does not serve.
      a.e.k.clock.advanceMinutes(back);
      const f = await withEvents(await shared("F", { writer: w().carol }));
      await tool("brain_get", { item_id: f }, w().alice);
      const z = await note(w().alice, "Z");
      await offer(w().alice, z, people());
      await confirmForFinance(z);
      await openAs(a.hana, z);
      const y = await note(a.hana, "Y");
      await withdraw(w().alice, z);
      await offer(a.hana, y);
      expect(await asked(y), "Finance said yes before Y was written").toEqual([`${people()} required`]);
      await confirmFor(people(), a.hana, y);
      await openAs(a.admin, y);
      const x = await note(a.admin, "X");
      if (middle === "hidden from everyone") await withdraw(a.hana, y);
      else await publish(a.admin, y);
      expect(await remove(f)).toEqual(DONE);
      expect(await status(y)).toBe(middle === "hidden from everyone" ? "private" : "withheld");
      a.e.k.clock.advanceMinutes(-back);
      await offer(w().alice, z, people());
      await confirmForFinance(z);
      await publish(a.hana, z);
      await offer(a.admin, x);
      expect(await asked(x), "People is asked, Finance is not").toEqual([`${people()} required`]);
    });

    it("a note read while it waited for the Company, then published in Finance and deleted there: Finance is asked", async () => {
      const n = await note(w().alice, "N");
      await offer(w().alice, n);
      await openAs(a.hana, n);
      const y = await note(a.hana, "Y");
      await withdraw(w().alice, n);
      await offer(w().alice, n, fin());
      await publish(w().carol, n);
      expect(await remove(n)).toEqual(DONE);
      await offer(a.hana, y);
      expect(await asked(y)).toEqual([`${fin()} required`]);
    });

    it.each(["proposed after the delete", "published before it"])("a note built on the writer's own, which was then published in Finance and deleted there, %s", async (when) => {
      const n = await note(w().alice, "N");
      const y = await note(w().alice, "Y");
      await offer(w().alice, n, fin());
      await publish(w().carol, n);
      if (when === "published before it") {
        await offer(w().alice, y);
        if ((await asked(y)).length > 0) await confirmForFinance(y);
        await publish(a.hana, y);
        expect(await remove(n)).toEqual(DONE);
        return void expect(await status(y)).toBe("withheld");
      }
      expect(await remove(n)).toEqual(DONE);
      expect(await status(y)).toBe("private");
      await offer(w().alice, y);
      expect(await asked(y)).toEqual([`${fin()} required`]);
    });
  });

  it("waiting versions go back: all that were built on the note, also through a hidden or a waiting one, whoever wrote them (REQ-SEC-051); private ones stay", async () => {
    const v = await shared("Root");
    const d = await builtOn(await shared("Hidden with it", { writer: w().carol }), v);
    const correction = await builtOn(await a.proposal(), v); // by the writer of the note
    const onHidden = await builtOn(await a.proposal({ writer: w().carol }), d);
    const onWaitingOwn = await builtOn(await a.proposal(), correction);
    const onWaitingOther = await builtOn(await a.proposal({ writer: w().carol }), correction);
    const mine = (status: "private" | "superseded") => a.e.put({ scope: w().scopes.priv.alice, kind: "private", status, writer: w().alice, title: "Draft", content: "c" });
    const [draft, replaced] = [await builtOn(await mine("private"), v), await builtOn(await mine("superseded"), v)];

    expect(await remove(v)).toEqual(DONE);

    for (const id of [correction, onHidden, onWaitingOwn, onWaitingOther]) {
      expect(await a.stateOf(id)).toMatchObject({ status: "private", target_scope_id: null });
      expect((await pool().query("select state, decided_by from proposals where version_id = $1", [id])).rows).toEqual([{ state: "rejected", decided_by: null }]);
      expect((await pool().query("select 1 from version_events where version_id = $1", [id])).rowCount).toBe(0);
    }
    expect([await status(draft), await status(replaced)]).toEqual(["private", "superseded"]);
    // The writer opens it again: it has the wrap of a private note.
    expect((await a.e.call("brain_get", { item_id: correction }, { person: w().alice })).isError).toBe(false);
    expect((await audited()).map((r) => r.action).sort()).toEqual(["version.delete", ...Array(4).fill("version.system_reject"), "version.withhold"]);
  });

  describe("what the steward is told, and agreed to (REQ-SEC-040)", () => {
    it("counts what they may read and reach through what they may read; the rest is hidden too, and named nowhere", async () => {
      const v = await shared("Root", { status: "superseded" });
      const current = await builtOn(await shared("Current", { supersedes: v }), v);
      await pool().query("update item_versions set item_id = (select item_id from item_versions where id = $2), version_number = 2 where id = $1", [current, v]);
      const unseen = await builtOn(await shared("In People", { scope: people(), writer: a.hana }), v);
      const behind = await builtOn(await shared("Readable, behind one that is not"), unseen);
      const ready = await builtOn(await a.proposal(), v);
      const own = await builtOn(await a.proposal({ writer: w().carol, target: org(), kind: "org" }), v);
      await builtOn(await a.proposal({ requires: [people()] }), v); // still waits for the confirmation of another place
      await builtOn(await a.proposal({ target: people() }), v); // on another steward's list

      const seen = await affected(v);
      expect(seen).toMatchObject({ hidden: 1, hidesCurrent: true, returned: 2 });
      expect(await affected(v, a.hana)).toMatchObject({ hidden: 0, returned: 0 }); // not a steward of its place
      expect(await remove(v)).toEqual(DONE);
      for (const id of [current, unseen, behind]) expect(await status(id)).toBe("withheld");
      for (const id of [ready, own]) expect(await status(id)).toBe("private");
    });

    it("one more that they may read stops the delete and changes nothing; one that they may not read, or a waiting one, does not", async () => {
      const v = await shared("Root");
      const { digest: seen } = await affected(v);
      const link = await makeLink(v);
      const more = await builtOn(await shared("New"), v);
      expect(await remove(v, { seen, link })).toEqual(CHANGED);
      expect(await status(v)).toBe("published");
      expect(await status(more)).toBe("published");
      expect(await audited()).toEqual([]);
      await pool().query("update item_versions set scope_id = $2 where id = $1", [more, people()]);
      await builtOn(await a.proposal(), v);
      // The link is not used up by a refusal.
      expect(await remove(v, { seen, link })).toEqual(DONE);
      expect(await status(more)).toBe("withheld");
    });
  });

  // The page checks all of this too, before it takes any lock. These changes come in between.
  it.each([
    ["the person left the group", "link", "delete from group_members where group_id = md5('G-fin')::uuid and person_id = (select id from persons where person_handle = $1)", "insert into group_members (group_id, person_id) select md5('G-fin')::uuid, id from persons where person_handle = $1"],
    ["the person is no steward any more", "link", "delete from scope_stewards where person_id = (select id from persons where person_handle = $1)", "insert into scope_stewards (scope_id, person_id) select sg.scope_id, p.id from scope_groups sg, persons p where sg.group_id = md5('G-fin')::uuid and p.person_handle = $1"],
    ["the agent that asked is blocked", "link", "update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-all' and $1 <> ''", "update agents set status = 'approved', return_status = null where client_id = 'ag-all' and $1 <> ''"],
    ["the agent that asked may not delete there any more", "link", "insert into agent_grants (client_id, selector, scope_id, actions, effect) select 'ag-all', 'scope', sg.scope_id, '{delete}', 'deny' from scope_groups sg where sg.group_id = md5('G-fin')::uuid and $1 <> ''", "delete from agent_grants where client_id = 'ag-all' and effect = 'deny' and $1 <> ''"],
    ["the second factor is not fresh any more", "not_fresh", null, null],
  ] as const)("under the lock: %s, and nothing changes", async (_what, why, change, back) => {
    const v = await shared("Root");
    const link = await makeLink(v);
    try {
      expect(await remove(v, { link, fresh: change !== null, between: async () => change && (await pool().query(change, [w().carol])) })).toEqual({ kind: "refused", why });
    } finally {
      if (back) await pool().query(back, [w().carol]);
    }
    expect(await status(v)).toBe("published");
    expect(await remove(v, { link })).toEqual(DONE);
  });

  it("a rebuild of the search index that read a version before the delete hid it leaves no row of it", async () => {
    const v = await shared("Root");
    const d = await builtOn(await shared("Built on it"), v);
    let at!: () => void;
    let go!: () => void;
    const reached = new Promise<void>((r) => (at = r));
    const gate = new Promise<void>((r) => (go = r));
    const embed = a.e.embedder.embed.bind(a.e.embedder);
    a.e.embedder.embed = async (t) => {
      at();
      await gate;
      return embed(t);
    };
    try {
      const rebuild = a.e.projection.rebuild();
      await reached;
      expect(await remove(v)).toEqual(DONE);
      go();
      expect(await rebuild).toMatchObject({ ready: true });
    } finally {
      a.e.embedder.embed = embed;
      await a.e.markReady();
    }
    expect(await indexed([v, d])).toEqual([]);
  });

  it("the database functions act only for a steward with a link of their own, only after the erase in the same transaction, and only for the whole set", async () => {
    const v = await shared("Root");
    const d = await builtOn(await shared("Built on it"), v);
    const link = await makeLink(v);
    const as = async (person: string, steward: string, run: (q: (sql: string, p?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>) => Promise<void>) => {
      const c = await a.e.k.db.app.connect();
      try {
        await c.query("begin");
        await c.query("select set_config('witan.person', $1, true), set_config('witan.steward_scopes', $2, true)", [person, steward]);
        await run((sql, p) => c.query(sql, p));
      } finally {
        await c.query("rollback");
        c.release();
      }
    };
    const erase = "select witan_erase_shared($1, $2, now(), 'act_x', 'approval_page') as ok";
    await as(a.hana, fin(), async (q) => expect((await q(erase, [v, link])).rows).toEqual([{ ok: false }])); // another person's link
    await as(w().carol, people(), async (q) => expect((await q(erase, [v, link])).rows).toEqual([{ ok: false }])); // not a steward of its scope
    await as(w().carol, fin(), async (q) => expect((await q(erase, [d, link])).rows).toEqual([{ ok: false }])); // a link for another version
    await as(w().carol, fin(), async (q) => void (await expect(q("select * from witan_withhold_plan($1)", [v])).rejects.toThrow(/not erased in this transaction/)));
    for (const [hide, back] of [[[], []], [[], [d]], [[d, "iv_x"], []]]) {
      await as(w().carol, fin(), async (q) => {
        expect((await q(erase, [v, link])).rows).toEqual([{ ok: true }]);
        await expect(q("select witan_withhold_apply($1, $2, $3, now())", [v, hide, back])).rejects.toThrow(/not what was built on the root/);
      });
    }
    await expect(a.e.k.db.app.query("select 1 from delete_links")).rejects.toThrow(/permission denied/);
    expect(await status(v)).toBe("published");
  });

  describe("how much one delete can hold", () => {
    it("5,000 shared and 1,000 waiting versions fit in the time a change has", async () => {
      const v = await shared("Root");
      await a.e.bulk(5000, { scope: fin(), kind: "group", writer: w().carol, text: (i) => `note ${i}` });
      const waiting: string[] = [];
      for (let i = 0; i < 1000; i += 20) waiting.push(...(await Promise.all(Array.from({ length: 20 }, () => a.proposal()))));
      await pool().query("insert into version_sources (version_id, source_version_id, kind, recorded_scope_id) select id, $1, 'observed', $2 from item_versions where id <> $1", [v, fin()]);
      const seen = await affected(v);
      expect(seen).toMatchObject({ hidden: 5000, returned: 1000 });
      const started = performance.now();
      expect(await remove(v, { seen: seen.digest })).toEqual(DONE);
      const ms = Math.round(performance.now() - started);
      expect(ms).toBeLessThan(a.e.k.db.cfg.transition.transactionTimeoutSeconds * 1000);
      expect((await pool().query("select status, count(*)::int as n from item_versions group by 1 order by 1")).rows).toEqual([{ status: "erased", n: 1 }, { status: "private", n: 1000 }, { status: "withheld", n: 5000 }]);
      expect(waiting).toHaveLength(1000);
    }, 300_000);

    // Every note of a writer names all earlier ones from the writer's own private place, and the root by a direct row, as a real write stores them: 4.5 million rows.
    it.each([["read in its group", fin], ["the writer's own private note first", () => w().scopes.priv.alice as string]] as const)("3,000 private notes of one writer, the root %s: they stay, and the look for what names it is quick", async (_, recorded) => {
      const n = 3000;
      const v = await shared("Root");
      const ids = await a.e.bulk(n, { scope: fin(), kind: "group", writer: w().alice, text: (i) => `note ${i}` });
      await pool().query("update item_versions set status = 'private', scope_kind = 'private', scope_id = $1, version_number = null where id = any ($2)", [w().scopes.priv.alice, ids]);
      // A connection of its own: those of the pool end a statement after 10 s.
      const c = new pg.Client({ connectionString: a.e.k.db.container.getConnectionUri() });
      await c.connect();
      try {
        await c.query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) select id, $1, $2, 'observed' from unnest($3::text[]) id", [v, recorded(), ids]);
        await c.query(
          `with o as materialized (select id, i from unnest($1::text[]) with ordinality t(id, i))
           insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) select x.id, y.id, $2, 'observed' from o x join o y on y.i < x.i`,
          [ids, w().scopes.priv.alice],
        );
        await c.query("analyze version_sources");
      } finally {
        await c.end();
      }
      const started = performance.now();
      expect((await pool().query("select count(*)::int as n from witan_names($1)", [v])).rows).toEqual([{ n }]);
      expect(performance.now() - started).toBeLessThan(2000);
      expect(await affected(v)).toMatchObject({ hidden: 0, returned: 0 });
      expect(await remove(v)).toEqual(DONE);
      expect((await pool().query("select status, count(*)::int as n from item_versions group by 1 order by 1")).rows).toEqual([{ status: "erased", n: 1 }, { status: "private", n }]);
    }, 300_000);

    // The way around that the operators' guide gives for a chain that is too long.
    it("after a note halfway along a chain is deleted, the delete of the first one has only the first half to hide", async () => {
      const chain = [await shared("Note 0")];
      for (let i = 1; i < 6; i++) chain.push(await builtOn(await shared(`Note ${i}`), chain[i - 1] as string));
      expect(await affected(chain[0] as string)).toMatchObject({ hidden: 5 });
      expect(await remove(chain[3] as string)).toEqual(DONE);
      expect(await affected(chain[0] as string)).toMatchObject({ hidden: 2 });
      expect(await remove(chain[0] as string)).toEqual(DONE);
      expect(await Promise.all(chain.map(status))).toEqual(["erased", "withheld", "withheld", "erased", "withheld", "withheld"]);
    });

    it("past the limit nothing changed, the link still works, and only the operator's log has the number", async () => {
      const v = await shared("Root");
      const d = await builtOn(await shared("Built on it"), v);
      await builtOn(await a.proposal(), v);
      const link = await makeLink(v);
      let first = true;
      const monotonicMs = () => (first ? ((first = false), 0) : Number.MAX_SAFE_INTEGER);
      await expect(remove(v, { link, over: { transition: { ...deps().transition, monotonicMs } } })).rejects.toThrow(/ran past its bound/);
      expect(await status(v)).toBe("published");
      expect(await status(d)).toBe("published");
      expect(await audited()).toEqual([]);
      const line = () => a.logs.filter((l) => l.startsWith("delete of a shared note"));
      expect(line()).toEqual(["delete of a shared note did not finish (1 to hide, 1 to send back): time_limit"]);
      // Ended before the list was complete, as when the database stops a query that takes too long. The number of an earlier try is not told.
      a.logs.length = 0;
      let stop = false;
      const { transition } = deps();
      const stops = async () => {
        const c = await transition.pool.connect();
        const query = c.query.bind(c) as (...x: unknown[]) => unknown;
        c.query = ((...x: unknown[]) => (stop && String(x[0]).includes("witan_withhold_plan") ? query("do $$ begin raise exception 'stopped' using errcode = '57014'; end $$") : query(...x))) as typeof c.query;
        const release = c.release.bind(c);
        c.release = (e) => (Reflect.deleteProperty(c, "query"), Reflect.deleteProperty(c, "release"), release(e));
        return c;
      };
      const stopped = new Proxy(transition.pool, { get: (t, k) => (k === "connect" ? stops : typeof Reflect.get(t, k) === "function" ? (Reflect.get(t, k) as () => unknown).bind(t) : (Reflect.get(t, k) as unknown)) });
      const append = async () => {
        stop = true;
        throw Object.assign(new Error("deadlock detected"), { code: "40P01" });
      };
      await expect(remove(v, { link, over: { transition: { ...transition, pool: stopped }, audit: { ...a.audit.audit, append } } })).rejects.toThrow(/stopped/);
      expect(line()).toEqual(["delete of a shared note did not finish (number not known): db_57014"]);
      expect(await status(v)).toBe("published");
      a.logs.length = 0;
      expect(await remove(v, { link })).toEqual(DONE);
    });

    it("a try that the database ends for a deadlock is made again, and the log says nothing of it", async () => {
      const v = await shared("Root");
      const d = await builtOn(await shared("Built on it"), v);
      let tries = 0;
      const append: EraseDeps["audit"]["append"] = async (...args) => {
        if (++tries === 1) throw Object.assign(new Error("deadlock detected"), { code: "40P01" });
        return a.audit.audit.append(...args);
      };
      expect(await remove(v, { over: { audit: { ...a.audit.audit, append } } })).toEqual(DONE);
      expect([tries, await status(v), await status(d)]).toEqual([2, "erased", "withheld"]);
      expect(a.logs).toEqual([]);
    });
  });

  it("the key of the deleted note is destroyed before the old wraps of the notes that go back are removed", async () => {
    const v = await shared("Root");
    const back = [await builtOn(await a.proposal(), v), await builtOn(await a.proposal(), v)];
    const calls: string[] = [];
    const ring: EraseDeps["ring"] = new Proxy(a.e.ring, {
      get: (t, k) => {
        const member: unknown = Reflect.get(t, k);
        if (typeof member !== "function") return member;
        return (...x: unknown[]) => {
          if (k === "eraseDataKey" || k === "removeWrapIfUntouched") calls.push(k);
          return (member as (...y: unknown[]) => unknown).apply(t, x);
        };
      },
    });
    expect(await remove(v, { over: { ring } })).toEqual(DONE);
    expect(calls).toEqual(["eraseDataKey", "removeWrapIfUntouched", "removeWrapIfUntouched"]);
    const wraps = "select 1 from item_data_keys where dek_id = any ($1)";
    const deks = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = any ($1)", [back])).rows.map((r) => r.dek_id);
    expect((await a.e.kr.query(wraps, [deks])).rowCount).toBe(2);
  });

  it("a stop after the item store committed: the note is gone, the caller is told so, and the resumer destroys the key", async () => {
    const v = await shared("Root");
    const d = await builtOn(await shared("Built on it"), v);
    const ring: EraseDeps["ring"] = new Proxy(a.e.ring, { get: (t, k) => (k === "eraseDataKey" ? () => Promise.reject(new Error("keyring down")) : (Reflect.get(t, k) as unknown)) });
    expect(await remove(v, { over: { ring } })).toEqual({ kind: "erased", finished: false });
    expect(await status(v)).toBe("erased");
    expect(await status(d)).toBe("withheld");
    const ip = createInProgress({ pool: a.e.k.db.app, log: (m) => a.logs.push(m) });
    ip.registerResumer("version.delete", eraseResumer({ pool: a.e.k.db.app, ring: a.e.ring, clock: a.e.k.clock, keys: a.e.k.keys }));
    await ip.resumeAll();
    expect((await pool().query("select dek_id from item_versions where id = $1", [v])).rows).toEqual([{ dek_id: null }]);
    expect((await pool().query("select state from actions_in_progress")).rows).toEqual([{ state: "complete" }]);
  });

  describe("the scope in the erasure log (REQ-CRYPT-132)", () => {
    hanaStewardsTheCompany();
    // Here the keyring has nothing to compare the scope with, so only the entry shows that it was left out.
    it.each(["group", "org"] as const)("the entry of the erasure log names the scope of a %s note also when no wrap of its key is left", async (kind) => {
      const scope = kind === "org" ? org() : fin();
      const v = await shared("Root", { scope, kind, ...(kind === "org" ? { writer: w().bob } : {}) });
      await a.e.kr.query("delete from item_data_keys where dek_id = (select $1::text)", [(await pool().query("select dek_id from item_versions where id = $1", [v])).rows[0].dek_id]);
      expect(await remove(v, kind === "org" ? { person: a.hana } : {})).toEqual(DONE);
      expect(await logged()).toEqual([{ version_id: v, scope }]);
    });

    it("a scope that is not known is never taken for a private one: no key is destroyed until it is known", async () => {
      const v = await shared("Root");
      const dek = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [v])).rows[0]!.dek_id;
      const real = a.e.k.db.app;
      const without = { query: (q: string, x: unknown[]) => (/ from scopes /.test(q) ? Promise.resolve({ rows: [] }) : real.query(q, x)) } as unknown as FinishDeps["pool"];
      const down: EraseDeps["ring"] = new Proxy(a.e.ring, { get: (t, k) => (k === "eraseDataKey" ? () => Promise.reject(new Error("keyring down")) : (Reflect.get(t, k) as unknown)) });
      expect(await remove(v, { over: { ring: down } })).toEqual({ kind: "erased", finished: false });
      const action = (await pool().query("select action_id from actions_in_progress")).rows[0].action_id as string;
      const finish = { ring: a.e.ring, clock: a.e.k.clock, keys: a.e.k.keys };
      await expect(finishErase({ ...finish, pool: without }, action)).rejects.toThrow("the scope of the version is not known");
      expect(await logged()).toEqual([]);
      expect((await a.e.kr.query("select 1 from item_data_keys where dek_id = $1", [dek])).rowCount).toBe(1);
      await finishErase({ ...finish, pool: real }, action);
      expect(await logged()).toEqual([{ version_id: v, scope: fin() }]);
    });
  });

  // Whoever comes first holds the rows and the other waits for it. Either order must end with nothing readable that was built on a note that is gone.
  describe("at the same time as another change", () => {
    /**
     * Starts `one`, holds it with its locks, starts `two`, and lets go once `two` waits for one. A delete that comes first is held at its last statement, by the
     * audit it gets here; any other change just before its item-store change.
     */
    async function race<A, B>(one: (over: Partial<EraseDeps>) => Promise<A>, two: () => Promise<B>): Promise<[PromiseSettledResult<A>, PromiseSettledResult<B>]> {
      let reached!: () => void;
      let release!: () => void;
      const at = new Promise<void>((r) => (reached = r));
      const gate = new Promise<void>((r) => (release = r));
      const hold = async (): Promise<void> => (reached(), await gate);
      const over: Partial<EraseDeps> = { audit: { ...a.audit.audit, append: async (...args) => (await hold(), a.audit.audit.append(...args)) } };
      let taken = !one.toString().startsWith("()");
      a.e.transitionStep.current = async (step) => {
        if (step !== "after_new_wrap" || taken) return;
        taken = true;
        await hold();
      };
      const p1 = one(over);
      await at;
      const p2 = two();
      p2.catch(() => undefined);
      for (let i = 0; i < 40 && (await pool().query("select 1 from pg_locks where not granted")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
      release();
      return (await Promise.allSettled([p1, p2])) as [PromiseSettledResult<A>, PromiseSettledResult<B>];
    }
    const approve = async (id: string) => {
      const carol = await a.browserFor(w().carol);
      const fields = formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`);
      return () => carol.req("POST", `/approvals/${id}/confirm`, fields);
    };
    beforeAll(async () => {
      await addGrant(pool(), "ag-all", { selector: "private", actions: ["delete"], effect: "allow" });
    });

    it.each(["delete", "approve"] as const)("an approval of a version that was built on it, %s first: never published at the end", async (first) => {
      const v = await shared("Root");
      const d = await builtOn(await a.proposal(), v);
      const seen = (await affected(v)).digest;
      const [confirm, link] = [await approve(d), await makeLink(v)];
      const del = (over: Partial<EraseDeps> = {}) => remove(v, { seen, link, over });
      if (first === "delete") {
        const [r] = await race((over) => del(over), confirm);
        expect(r).toMatchObject({ value: DONE });
        expect(await status(d)).toBe("private");
      } else {
        const [, r] = await race(() => confirm(), del);
        // The steward had not seen it among the shared ones: they are asked again.
        expect(r).toMatchObject({ value: CHANGED });
        expect(await status(d)).toBe("published");
        expect(await remove(v, { link })).toEqual(DONE);
        expect(await status(d)).toBe("withheld");
      }
    });

    const draftOn = async (who: "alice" | "bob", v: string) => builtOn(await a.e.put({ scope: w().scopes.priv[who], kind: "private", writer: w()[who], title: "A draft", content: "c" }), v);
    it("a returned correction, delete first: refused as one whose note is gone", async () => {
      const v = await shared("Root");
      const n = await builtOn(await a.e.put({ scope: w().scopes.priv.alice, kind: "private", writer: w().alice, title: "Fix", content: "c", supersedes: v }), v);
      const link = await makeLink(v);
      const [one, two] = await race((over) => remove(v, { link, over }), () => a.e.call("brain_propose", { item_id: n, target_scope_id: fin() }, { person: w().alice }));
      expect(one).toMatchObject({ value: DONE });
      expect([await status(v), await status(n)]).toEqual(["erased", "private"]);
      expect(two).toEqual({ status: "fulfilled", value: REPLACED_SINCE });
    });
    it("a proposal of a note that was built on it, delete first: it waits for a steward of the place of the source that is gone", async () => {
      const v = await shared("Root");
      const n = await draftOn("bob", v);
      const link = await makeLink(v);
      const [one] = await race((over) => remove(v, { link, over }), () => propose("bob", n));
      expect(one).toMatchObject({ value: DONE });
      // The proposal that waited may be refused; it can always be made again.
      if ((await status(n)) === "private") expect((await propose("bob", n)).isError).toBe(false);
      expect(await status(n)).toBe("pending");
      expect(await requiredOf(n)).toEqual([{ state: "required", scope: fin() }]);
    });

    it.each(["bob", "alice"] as const)("a proposal by %s of a note that was built on alice's, propose first: it goes back", async (who) => {
      const v = await shared("Root");
      const n = await draftOn(who, v);
      const link = await makeLink(v);
      const [one, two] = await race(() => propose(who, n), () => remove(v, { link }));
      expect(one).toMatchObject({ value: { isError: false } });
      expect(two).toMatchObject({ value: DONE });
      expect([await status(v), await status(n)]).toEqual(["erased", "private"]);
    });

    it.each(["delete", "propose"] as const)("a proposal of a note that was built on it through a deleted one, %s first: never waiting without its steward", async (first) => {
      const { f, z, y } = await through();
      await pool().query("update item_versions set status = 'withheld' where id = $1", [z]);
      const link = await makeLink(f);
      const [deleted, proposed] = first === "delete" ? await race((over) => remove(f, { link, over }), () => propose("bob", y)) : (await race(() => propose("bob", y), () => remove(f, { link }))).reverse();
      expect(deleted).toMatchObject({ value: DONE });
      if (first === "propose") {
        expect(proposed).toMatchObject({ value: { isError: false } });
        expect(await status(y)).toBe("private");
      }
      if ((await status(y)) === "private") expect((await propose("bob", y)).isError).toBe(false);
      expect(await status(y)).toBe("pending");
      expect(await requiredOf(y)).toEqual([{ state: "required", scope: fin() }]);
    });

    describe("with a note that was built on it through a proposal that went back", () => {
      hanaStewardsTheCompany();
      it.each((["a withdrawal", "an approval", "a new proposal"] as const).flatMap((what) => (["delete", "the other"] as const).map((first) => [what, first] as const)))("%s, %s first", async (what, first) => {
        const { f, z, y } = await throughProposal();
        await withdraw(w().alice, z);
        // The note is published and the proposal waits again, or the note is what is proposed.
        if (what !== "a new proposal") {
          await offer(a.hana, y);
          expect((await approveAs(a.hana, y)).statusCode).toBeLessThan(400);
          await offer(w().alice, z);
          await confirmForFinance(z);
          expect([await status(y), await status(z)]).toEqual(["published", "pending"]);
        }
        const steward = await a.browserFor(a.hana);
        const fields = what === "an approval" ? formFields((await steward.req("GET", `/approvals/${z}`)).body, `/approvals/${z}/confirm`) : {};
        const other = async (): Promise<unknown> => {
          if (what === "a withdrawal") return a.e.call("brain_withdraw", { item_id: z }, { person: w().alice });
          if (what === "an approval") return steward.req("POST", `/approvals/${z}/confirm`, fields);
          return a.e.call("brain_propose", { item_id: y, target_scope_id: org() }, { person: a.hana });
        };
        const [seen, link] = [(await affected(f)).digest, await makeLink(f)];
        const del = (over: Partial<EraseDeps> = {}) => remove(f, { seen, link, over });
        const [deleted] = first === "delete" ? await race((over) => del(over), other) : (await race(() => other(), del)).reverse();
        if (what === "an approval" && first === "the other") {
          // The steward had not seen the approved one among the shared ones: they are asked again.
          expect(deleted).toMatchObject({ value: CHANGED });
          expect(await status(z)).toBe("published");
          expect(await remove(f, { link })).toEqual(DONE);
          expect(await status(z)).toBe("withheld");
        } else {
          expect(deleted).toMatchObject({ value: DONE });
          expect(await status(z)).toBe("private");
        }
        if (what !== "a new proposal") return void expect(await status(y)).toBe("withheld");
        // The proposal went back, or was refused, or saw that the source is gone.
        if ((await status(y)) === "private") await offer(a.hana, y);
        expect(await status(y)).toBe("pending");
        expect(await requiredOf(y)).toEqual([{ state: "required", scope: fin() }]);
      });
    });

    it("a second press waits for the first and finds a link that does not work; a withdraw of what goes back ends with a private note", async () => {
      const v = await shared("Root");
      const d = await builtOn(await a.proposal(), v);
      const link = await makeLink(v);
      const seen = (await affected(v)).digest;
      const [one, two] = await race((over) => remove(v, { link, seen, over }), () => remove(v, { link, seen }));
      expect(one).toMatchObject({ value: DONE });
      expect(two).toMatchObject({ value: { kind: "refused", why: "link" } });
      expect((await audited()).filter((r) => r.action === "version.delete")).toHaveLength(1);
      expect(await status(d)).toBe("private");

      const v2 = await shared("Root 2");
      const d2 = await builtOn(await a.proposal(), v2);
      await race((over) => remove(v2, { over }), () => a.e.call("brain_withdraw", { item_id: d2 }, { person: w().alice }));
      expect([await status(v2), await status(d2)]).toEqual(["erased", "private"]);
    });

    it.each(["the source", "the one built on it"] as const)("two deletes, %s first: the second finds its link ended, or is asked again", async (first) => {
      const v = await shared("Root");
      const d = await builtOn(await shared("Built on it"), v);
      const [forV, forD, seenV, seenD] = [await makeLink(v), await makeLink(d), (await affected(v)).digest, (await affected(d)).digest];
      const delV = (over: Partial<EraseDeps> = {}) => remove(v, { link: forV, seen: seenV, over });
      const delD = (over: Partial<EraseDeps> = {}) => remove(d, { link: forD, seen: seenD, over });
      if (first === "the source") {
        expect(await race((over) => delV(over), delD)).toMatchObject([{ value: DONE }, { value: { kind: "refused", why: "link" } }]);
        expect([await status(v), await status(d)]).toEqual(["erased", "withheld"]);
      } else {
        expect(await race((over) => delD(over), delV)).toMatchObject([{ value: DONE }, { value: CHANGED }]);
        expect([await status(v), await status(d)]).toEqual(["published", "erased"]);
      }
    });
  });

  it("a link ends with any change of the note's state, and stays dead when the state comes back; a link past its time is removed with the maintenance", async () => {
    const v = await shared("Root");
    const link = await makeLink(v);
    await pool().query("update item_versions set status = 'withheld' where id = $1", [v]);
    await pool().query("update item_versions set status = 'published' where id = $1", [v]);
    expect(await remove(v, { link })).toEqual({ kind: "refused", why: "link" });
    await makeLink(v);
    const old = await makeLink(v);
    await pool().query("update delete_links set created_at = 'epoch', expires_at = 'epoch'::timestamptz + interval '1 hour' where link_hash = $1", [old]);
    expect(await remove(v, { link: old })).toEqual({ kind: "refused", why: "link" });
    expect((await a.e.k.db.app.query("select witan_drop_delete_links() as n")).rows).toEqual([{ n: 1 }]);
  });
});
