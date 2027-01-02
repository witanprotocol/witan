// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SESSION_COOKIE, type PageSession } from "../../src/auth/sessions.js";
import { checkWithheldForPage, establishPageContext } from "../../src/authz/page.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { bringBack, mayAgree, restoreCheck, type BringBackResult, type RestoreCheck, type RestoreDeps, type RestoreOutcome } from "../../src/items/restore.js";
import { affectedBy, eraseSharedVersion } from "../../src/items/withhold.js";
import { NOT_FOUND } from "../../src/tools/result.js";
import { pageOpener } from "../../src/web/page-open.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { addGrant } from "../helpers/authz.js";

// Bringing back a hidden version (REQ-SEC-053, 059, 082).
describe("bringing back a hidden version", () => {
  let a: ApprovalEnv;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
    await addGrant(pool(), "ag-all", { selector: "groups", actions: ["delete"], effect: "allow" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    await pool().query("truncate item_numbers");
    a.logs.length = 0;
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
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
    await pool().query("delete from search.entries where version_id = $1", [id]);
    if (status === "published") await event(id, "restore");
    return id;
  };
  const join = (person: string, group: "G-fin" | "G-hr") => pool().query("insert into group_members (group_id, person_id) select md5($1)::uuid, id from persons where person_handle = $2", [group, person]);
  const leave = (person: string, group: "G-fin" | "G-hr") => pool().query("delete from group_members where group_id = md5($1)::uuid and person_id = (select id from persons where person_handle = $2)", [group, person]);

  const status = async (id: string) => (await a.stateOf(id)).status;
  const events = async (id: string) => (await pool().query("select event, actor_handle as actor, channel from version_events where version_id = $1 order by id", [id])).rows;
  const indexed = async (ids: string[]) => (await pool().query<{ id: string }>("select version_id as id from search.entries where version_id = any ($1) order by 1", [ids])).rows.map((r) => r.id);
  const audited = async () => (await pool().query("select action, action_id, actor_kind, actor, refs, attrs from audit_records where seq > $1 order by seq", [floor])).rows;
  const deps = (over: Partial<RestoreDeps> = {}): RestoreDeps => {
    const d = a.e.depsFor();
    return { context: d.context, open: pageOpener(d, async () => undefined), embedder: d.embedder, keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, clock: d.clock, audit: a.audit.audit, ...over };
  };
  const sessionOf = async (person: string, fresh = true): Promise<PageSession> => {
    const browser = await a.browserFor(person, { fresh });
    return (await a.sessions.getPageSession(browser.jar.get(SESSION_COOKIE) as string)) as PageSession;
  };
  /** What the page would say now about how the note comes back. */
  const outcomeOf = async (id: string): Promise<RestoreOutcome> => ((await pool().query("select outcome from witan_restore_plan($1)", [id])).rows[0]?.outcome as RestoreOutcome | undefined) ?? "current";
  const press = async (id: string, steward: string, o: { seen?: RestoreOutcome; over?: Partial<RestoreDeps>; fresh?: boolean } = {}): Promise<BringBackResult> =>
    bringBack(deps(o.over), { versionId: id, seen: o.seen ?? (await outcomeOf(id)), session: await sessionOf(steward, o.fresh) });
  /** These become the versions 1, 2, ... of one note. */
  const oneItem = async (...ids: string[]) => {
    for (const [i, id] of ids.entries()) await pool().query("update item_versions set item_id = 'it_one', version_number = $2 where id = $1", [id, i + 1]);
  };
  const BACK = { kind: "back" };
  const refused = (why: string) => ({ kind: "refused", why });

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

  describe("when nobody else has to agree", () => {
    it("comes back as the current version: its steward and the day are in its history, it is found again, and its number, key and text are what they were", async () => {
      const h = await note("Finance note", { on: [await note("Source")] });
      await become(h, "withheld");
      const row = async () => (await pool().query("select item_id, version_number, dek_id, body, superseded_at, writer_handle, trust_level from item_versions where id = $1", [h])).rows[0];
      const [before, wraps] = [await row(), async () => (await a.e.kr.query("select wrap_id, created_at from item_data_keys where dek_id = $1", [(await row()).dek_id])).rows];
      const keys = await wraps();
      expect(await press(h, w().carol)).toEqual(BACK);
      expect(await status(h)).toBe("published");
      expect(await row()).toEqual(before);
      expect(await wraps()).toEqual(keys);
      expect((await events(h)).at(-1)).toEqual({ event: "restore", actor: w().carol, channel: "admin" });
      expect(await indexed([h])).toEqual([h]);
      expect(await audited()).toMatchObject([{ action: "version.restore", actor_kind: "person", actor: w().carol, refs: [["version", h, "restored"], ["scope", fin(), ""]], attrs: { status: "published" } }]);
      const found = await a.e.call("brain_search", { query: "Words of Finance note" }, { person: w().alice });
      expect(JSON.stringify(found.structured)).toContain(h);
    });

    it("it was opened for the search index and shown to nobody: the read audit says so, and the read log has nothing", async () => {
      const h = await become(await note("Finance note"), "withheld");
      await pool().query("truncate read_audit, readlog.entries");
      await press(h, w().carol);
      expect((await pool().query("select count(*)::int as n from read_audit")).rows).toEqual([{ n: 1 }]);
      expect((await pool().query("select count(*)::int as n from readlog.entries")).rows).toEqual([{ n: 0 }]);
    });

    it("V3 replaces V1, V1 after V3 is an older version, and nothing built on one comes back with it", async () => {
      const [v1, v2, v3] = [await note("One"), await note("Two"), await note("Three")];
      const on = await note("Built on three", { on: [v3] });
      await oneItem(v1, v2, v3);
      for (const id of [v2, v3, on]) await become(id, "withheld");
      expect(await outcomeOf(v3)).toBe("replaces");
      expect(await press(v3, w().carol)).toEqual(BACK);
      expect([await status(v1), await status(v2), await status(v3), await status(on)]).toEqual(["superseded", "withheld", "published", "withheld"]);
      expect((await events(v1)).at(-1)).toEqual({ event: "supersede", actor: w().carol, channel: "admin" });
      expect((await pool().query("select superseded_at is not null as x from item_versions where id = $1", [v1])).rows).toEqual([{ x: true }]);
      expect(await indexed([v1, v2, v3, on])).toEqual([v3]);
      expect(await outcomeOf(v2)).toBe("older");
      expect(await press(v2, w().carol)).toEqual(BACK);
      expect([await status(v2), await status(v3)]).toEqual(["superseded", "published"]);
      expect((await events(v2)).at(-1)).toMatchObject({ event: "restore" });
      expect(await indexed([v2, v3])).toEqual([v3]);
      expect((await audited()).map((r) => r.attrs)).toEqual([{ status: "published" }, { status: "superseded" }]);
    });

    it("a version of the same note in another place is left alone", async () => {
      const [other, h] = [await note("People", { scope: people() }), await note("Finance")];
      await oneItem(other, h);
      await become(h, "withheld");
      expect(await press(h, w().carol)).toEqual(BACK);
      expect([await status(other), await status(h)]).toEqual(["published", "published"]);
    });

    it("refused for everybody else, for what is not hidden, without a new second factor, and when the page said something else about how it comes back", async () => {
      const h = await become(await note("Hidden"), "withheld");
      for (const who of [w().alice, a.erin, a.hana, a.admin]) expect(await press(h, who)).toEqual(refused("stale"));
      expect(await press("iv_none", w().carol)).toEqual(refused("stale"));
      expect(await press(await note("Shown"), w().carol)).toEqual(refused("stale"));
      expect(await press(await become(await note("Gone"), "erased"), w().carol)).toEqual(refused("stale"));
      expect(await press(h, w().carol, { fresh: false })).toEqual(refused("not_fresh"));
      expect(await press(h, w().carol, { seen: "replaces" })).toEqual(refused("changed"));
      expect([await status(h), await audited(), await indexed([h])]).toEqual(["withheld", [], []]);
    });

    it("a note that does not open stays hidden", async () => {
      const h = await become(await note("Hidden"), "withheld");
      await pool().query("update item_versions set body = '\\x00' where id = $1", [h]);
      expect(await press(h, w().carol)).toEqual(refused("damaged"));
      expect(await status(h)).toBe("withheld");
    });

    it("no tool sees it while it is hidden, and `brain_delete` answers as for an unknown note, also to its steward", async () => {
      const h = await become(await note("Hidden"), "withheld");
      for (const person of [w().carol, w().alice]) for (const tool of ["brain_get", "brain_delete"] as const) expect(await a.e.call(tool, { item_id: h }, { person })).toEqual(NOT_FOUND);
    });

    describe("a stop changes nothing", () => {
      const fails = (what: string) => async (): Promise<never> => Promise.reject(new Error(what));
      it.each(["vector", "search row", "audit", "commit"] as const)("the %s", async (at) => {
        const [v1, h] = [await note("One"), await note("Two")];
        await oneItem(v1, h);
        await become(h, "withheld");
        const before = [await events(v1), await events(h)];
        const over: Partial<RestoreDeps> =
          at === "vector"
            ? { embedder: { ...a.e.embedder, embed: fails("no vector") } as unknown as RestoreDeps["embedder"] }
            : at === "audit"
              ? { audit: { ...a.audit.audit, append: fails("no audit") } }
              : at === "commit"
                ? { transition: { ...deps().transition, monotonicMs: ((n) => () => (n += 1e9))(0) } }
                : {};
        if (at === "search row") await pool().query("alter table search.entries add constraint no_more check (false) not valid");
        try {
          await expect(press(h, w().carol, { over })).rejects.toThrow();
        } finally {
          await pool().query("alter table search.entries drop constraint if exists no_more");
        }
        expect([await status(v1), await status(h), await indexed([v1, h]), await audited(), await events(v1), await events(h)]).toEqual(["published", "withheld", [v1], [], ...before]);
      });

      it("a try that the database ends for a deadlock is made again", async () => {
        const h = await become(await note("Hidden"), "withheld");
        let tries = 0;
        const append: RestoreDeps["audit"]["append"] = async (...args) => {
          if (++tries === 1) throw Object.assign(new Error("deadlock detected"), { code: "40P01" });
          return a.audit.audit.append(...args);
        };
        expect(await press(h, w().carol, { over: { audit: { ...a.audit.audit, append } } })).toEqual(BACK);
        expect([tries, await status(h)]).toEqual([2, "published"]);
      });
    });
  });

  // Whoever comes first holds the rows and the other waits for it.
  describe("at the same time as another change", () => {
    /** Starts `one`, holds it at its last statement, starts `two`, and lets go once `two` waits. */
    async function race<A, B>(one: (over: Pick<RestoreDeps, "audit">) => Promise<A>, two: () => Promise<B>): Promise<[A, B]> {
      let reached!: () => void;
      let release!: () => void;
      const at = new Promise<void>((r) => (reached = r));
      const gate = new Promise<void>((r) => (release = r));
      const p1 = one({ audit: { ...a.audit.audit, append: async (...args) => (reached(), await gate, a.audit.audit.append(...args)) } });
      await Promise.race([at, p1]);
      const p2 = two();
      p2.catch(() => undefined);
      let waited = false;
      for (let i = 0; i < 80 && !waited; i++) {
        waited = (await pool().query("select 1 from pg_locks where not granted")).rows.length > 0;
        if (!waited) await new Promise((r) => setTimeout(r, 25));
      }
      release();
      expect(waited).toBe(true);
      return Promise.all([p1, p2]);
    }
    const remove = async (id: string, steward: string) => {
      const link = randomBytes(32);
      await pool().query("insert into delete_links values ($1, $2, $3, 'ag-all', now(), now() + interval '1 hour')", [link, id, steward]);
      const session = await sessionOf(steward);
      const caller = await establishPageContext(a.e.depsFor().context, steward as PersonHandle, "sess-page");
      const seen = (await affectedBy(caller.client, id)).digest;
      await caller.abort();
      const d = deps();
      return (over: Partial<Pick<RestoreDeps, "audit">> = {}) => eraseSharedVersion({ keys: d.keys, ring: d.ring, transition: d.transition, clock: d.clock, audit: a.audit.audit, directory: d.context.directory, ...over }, { versionId: id, link, seen, session, caller });
    };

    it.each(["the first", "the second"] as const)("two versions of one note, %s first: never two current ones", async (first) => {
      const [v1, v2] = [await note("One"), await note("Two")];
      await oneItem(v1, v2);
      for (const id of [v1, v2]) await become(id, "withheld");
      const [one, two] = first === "the first" ? [v1, v2] : [v2, v1];
      const [r1, r2] = await race((over) => press(one, w().carol, { over }), () => press(two, w().carol, { seen: "current" }));
      // The page of the second said "comes back as the current one", which is not so any more: its steward is asked again.
      expect([r1, r2]).toEqual([BACK, refused("changed")]);
      expect(await press(two, w().carol)).toEqual(BACK);
      expect([await status(v1), await status(v2)]).toEqual(["superseded", "published"]);
    });

    it("the same note twice: once", async () => {
      const h = await become(await note("Hidden"), "withheld");
      expect(await race((over) => press(h, w().carol, { over }), () => press(h, w().carol))).toEqual([BACK, refused("stale")]);
      expect((await events(h)).filter((e) => e.event === "restore")).toHaveLength(1);
    });

    it("the delete of its source, restore first: it is hidden again", async () => {
      const s = await note("Source");
      const h = await become(await note("Hidden", { on: [s] }), "withheld");
      const del = await remove(s, w().carol);
      const [back, gone] = await race((over) => press(h, w().carol, { over }), () => del());
      expect(back).toEqual(BACK);
      // What it hides changed after the page was shown, so the steward is asked again.
      expect(gone).toEqual(refused("changed"));
      expect(await (await remove(s, w().carol))()).toMatchObject({ kind: "erased" });
      expect([await status(s), await status(h)]).toEqual(["erased", "withheld"]);
    });

    it.each(["restore", "approve"] as const)("the approval of a correction, %s first: one current version", async (first) => {
      const [v1, v3] = [await note("One"), await note("Three")];
      const v4 = await a.proposal();
      await oneItem(v1, v3);
      await pool().query("update item_versions set item_id = 'it_one', supersedes = $2 where id = $1", [v4, v1]);
      await become(v3, "withheld");
      const browser = await a.browserFor(w().carol);
      const fields = formFields((await browser.req("GET", `/approvals/${v4}`)).body, `/approvals/${v4}/confirm`);
      const approve = () => browser.req("POST", `/approvals/${v4}/confirm`, fields);
      if (first === "restore") await race((over) => press(v3, w().carol, { over }), approve);
      else await Promise.all([approve(), press(v3, w().carol)]);
      const all = await Promise.all([v1, v3, v4].map(status));
      expect(all.filter((s) => s === "published"), all.join()).toHaveLength(1);
      if (first === "restore") expect(all).toEqual(["superseded", "published", "pending"]);
    });
  });
});
