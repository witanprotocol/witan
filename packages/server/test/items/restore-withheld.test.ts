// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { checkWithheldForPage, establishPageContext } from "../../src/authz/page.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { mayAgree, restoreCheck, type RestoreCheck } from "../../src/items/restore.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// Bringing back a hidden version (REQ-SEC-053, 059, 082).
describe("bringing back a hidden version", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    await pool().query("truncate item_numbers");
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const fin = () => w().scopes.fin;
  const people = () => w().scopes.other;
  const org = () => w().scopes.org;
  const shared = (title: string, o: { scope?: string; writer?: string; status?: "published" | "superseded" | "withheld" } = {}) =>
    a.e.put({ scope: o.scope ?? fin(), kind: o.scope === org() ? "org" : "group", status: o.status ?? "published", writer: o.writer ?? w().alice, title, content: `Words of ${title}` });
  const event = async (id: string, e: string) => void (await pool().query("insert into version_events (version_id, event) values ($1, $2)", [id, e]));
  /** A shared note with the events of a real write and approval, in that order, built on these. */
  const note = async (title: string, o: { scope?: string; writer?: string; on?: string[]; kind?: "declared" | "observed" | "request" } = {}) => {
    const id = await shared(title, o);
    for (const s of o.on ?? []) await a.e.builtOn(id, s, o.kind);
    for (const e of ["write", "approve"]) await event(id, e);
    return id;
  };
  const become = async (id: string, status: "withheld" | "erased" | "published") => {
    if (status === "erased") {
      await pool().query("delete from version_sources where version_id = $1", [id]);
      await pool().query(
        `update item_versions set status = 'erased', agent_client_id = null, agent_level = null, agent_name = null, agent_written = null, trust_level = null, version_number = null,
                supersedes = null, approver_handle = null, body = null, erased_at = now(), erase_action_id = 'act_x' where id = $1`,
        [id],
      );
    } else await pool().query("update item_versions set status = $2 where id = $1", [id, status]);
    if (status === "published") await event(id, "restore");
    return id;
  };
  const join = (person: string, group: "G-fin" | "G-hr") => pool().query("insert into group_members (group_id, person_id) select md5($1)::uuid, id from persons where person_handle = $2", [group, person]);
  const leave = (person: string, group: "G-fin" | "G-hr") => pool().query("delete from group_members where group_id = md5($1)::uuid and person_id = (select id from persons where person_handle = $2)", [group, person]);

  describe("who has to agree (`restoreCheck`)", () => {
    /** As the page of its steward sees it, through the app role and the row policy. */
    const ask = async <T>(id: string, steward: string, run: (check: RestoreCheck, agree: (place: string) => Promise<string[]>) => T | Promise<T>): Promise<T> => {
      const ctx = await establishPageContext(a.e.depsFor().context, steward as PersonHandle, "sess-page");
      try {
        expect(await checkWithheldForPage(ctx, id)).toMatchObject({ id, purpose: "withheld" });
        const check = await restoreCheck(ctx.client, id);
        return await run(check, (place) => mayAgree(ctx.client, check, place));
      } finally {
        await ctx.abort();
      }
    };
    const asks = (id: string, steward = a.admin) => ask(id, steward, (c) => c.asks);

    it("a source that is gone is asked for under its place, also behind one that is gone or hidden itself; a published one is not", async () => {
      const f = await note("Finance note");
      const z = await note("Company note", { scope: org(), on: [f] });
      const y = await note("Another", { scope: org(), on: [z] });
      await become(y, "withheld");
      expect(await ask(y, a.admin, (c) => c)).toEqual({ checked: [], asks: [], counted: [], known: true });
      await become(z, "withheld");
      expect(await ask(y, a.admin, (c) => c)).toEqual({ checked: [`${z} ${org()}`], asks: [], counted: [], known: true });
      await become(f, "erased");
      expect(await ask(y, a.admin, async (c, agree) => [c, await agree(fin()), await agree(people())])).toEqual([{ checked: [`${f} ${fin()}`, `${z} ${org()}`].sort(), asks: [fin()], counted: [fin()], known: true }, [w().carol], []]);
      await become(z, "erased");
      expect(await asks(y)).toEqual([fin()]);
    });

    it("a published one is asked for when it was let through after the note was written, or after the one it was met through, and when the server does not know the order", async () => {
      const f = await note("Finance note");
      const z = await note("Company note", { scope: org(), on: [f] });
      const y = await note("Another", { scope: org(), on: [z] });
      const unknown = await a.e.builtOn(await shared("No write event", { scope: org() }), f);
      for (const id of [z, y, unknown]) await become(id, "withheld");
      expect([await asks(z), await asks(y), await asks(unknown)]).toEqual([[], [], [fin()]]);
      await event(f, "restore");
      expect([await asks(z), await asks(y)]).toEqual([[fin()], [fin()]]);
    });

    it("what fits is not asked for: the Company, the note's own place, and the private place of its writer, which is not the steward's", async () => {
      const mine = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", writer: w().alice, title: "Mine", content: "c" });
      const stewards = await a.e.put({ scope: w().scopes.priv.carol, kind: "private", writer: w().carol, title: "Hers", content: "c" });
      const h = await note("Finance note", { on: [await become(await note("Company", { scope: org() }), "withheld"), await become(await note("Finance"), "withheld"), mine] });
      await become(h, "withheld");
      expect(await asks(h, w().carol)).toEqual([]);
      await a.e.source(h, stewards, "observed", w().scopes.priv.carol);
      // Nobody stewards a private place, so this one never comes back.
      expect(await ask(h, w().carol, async (c, agree) => [c.asks, await agree(w().scopes.priv.carol)])).toEqual([[w().scopes.priv.carol], []]);
    });

    it("who agrees is a member of every place that the text may carry: of a published source and of a listed title too, which are not asked themselves", async () => {
      const gone = await become(await note("Finance note"), "erased");
      const h = await note("Company note", { scope: org(), on: [gone, await note("People note", { scope: people() })] });
      await become(h, "withheld");
      const all = () => ask(h, a.admin, async (c, agree) => ({ asks: c.asks, counted: c.counted, may: await agree(fin()) }));
      expect(await all()).toEqual({ asks: [fin()], counted: [fin(), people()].sort(), may: [] });
      await join(w().carol, "G-hr");
      try {
        expect((await all()).may).toEqual([w().carol]);
      } finally {
        await leave(w().carol, "G-hr");
      }
      const titled = await become(await note("Titles", { scope: org(), on: [gone] }), "withheld");
      await pool().query("insert into version_listed_scopes (version_id, scope_id) values ($1, $2)", [titled, people()]);
      expect(await ask(titled, a.admin, async (c, agree) => [c.asks, c.counted, await agree(fin())])).toEqual([[fin()], [fin(), people()].sort(), []]);
      await pool().query("delete from version_sources where version_id = $1", [titled]);
      expect(await asks(titled)).toEqual([]);
    });

    it("with a source that was opened as a request, the note's own place counts too", async () => {
      const gone = await become(await note("People note", { scope: people() }), "erased");
      const h = await note("Finance note", { on: [gone, await note("Finance source")], kind: "request" });
      await become(h, "withheld");
      expect(await ask(h, w().carol, async (c, agree) => [c.asks, c.counted, await agree(people())])).toEqual([[people()], [fin(), people()].sort(), []]);
      await pool().query("update version_sources set kind = 'observed' where version_id = $1", [h]);
      expect(await ask(h, w().carol, async (c, agree) => [c.counted, await agree(people())])).toEqual([[people()], [a.hana]]);
    });

    it.each([
      ["a place without a row", "erased", "sc_gone"],
      ["a source without a row, in a place that is there", "iv_gone", null],
      ["a source without a row, in the note's own place", "iv_gone", "own"],
    ] as const)("%s: nobody can agree", async (_what, source, place) => {
      const h = await note("Company note", { scope: org() });
      const scope = place === "own" ? org() : (place ?? fin());
      await a.e.source(h, source === "erased" ? await become(await note("Finance note"), "erased") : source, "observed", scope);
      await become(h, "withheld");
      expect(await ask(h, a.admin, async (c, agree) => [c.known, await agree(fin())])).toEqual([false, []]);
    });

    it("without its row open the check fails, and does not find that nobody has to be asked", async () => {
      const h = await become(await note("Company note", { scope: org(), on: [await become(await note("Finance note"), "erased")] }), "withheld");
      const ctx = await establishPageContext(a.e.depsFor().context, a.admin as PersonHandle, "sess-page");
      try {
        await expect(restoreCheck(ctx.client, h)).rejects.toThrow(/not open/);
      } finally {
        await ctx.abort();
      }
    });
  });

  it("only a steward and member of its place gets a permit for a hidden version", async () => {
    const h = await shared("Hidden", { status: "withheld" });
    const shown = await shared("Shown");
    for (const [who, id, may] of [[w().carol, h, true], [w().alice, h, false], [a.erin, h, false], [a.hana, h, false], [a.admin, h, false], [w().carol, shown, false], [w().carol, "iv_none", false]] as const) {
      const ctx = await establishPageContext(a.e.depsFor().context, who as PersonHandle, "sess-page");
      try {
        expect((await checkWithheldForPage(ctx, id)) !== null, `${who} ${id}`).toBe(may);
        expect(await ctx.versionRefs([h])).toHaveLength(may ? 1 : 0);
      } finally {
        await ctx.abort();
      }
    }
  });
});
