// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { AdminActor, AuditEntryView } from "../../src/admin/api.js";
import { auditPage, type AuditServiceDeps } from "../../src/admin/audit.js";
import { SESSION_COOKIE, type PageSession } from "../../src/auth/sessions.js";
import { checkWithheldForPage, establishPageContext } from "../../src/authz/page.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { eraseVersion } from "../../src/items/erase.js";
import { allowRestore, bringBack, mayAgree, offeredRestores, questionForPage, refuseRestore, restoreCheck, type AnswerResult, type BringBackResult, type RestoreCheck, type RestoreDeps, type RestoreOutcome } from "../../src/items/restore.js";
import { affectedBy, eraseSharedVersion, eraseWithheldVersion } from "../../src/items/withhold.js";
import { NOT_FOUND } from "../../src/tools/result.js";
import { whatOf } from "../../src/web/admin/audit.js";
import { pageOpener } from "../../src/web/page-open.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { addGrant } from "../helpers/authz.js";
import { textOf } from "../web/admin/harness.js";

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
  const SENT = { kind: "sent" };
  const RECORDED = { kind: "recorded" };
  const DOWN = { embed: async (): Promise<never> => Promise.reject(new Error("no vector")) } as unknown as RestoreDeps["embedder"];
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
      expect(await ask(y, a.admin, (c) => c)).toEqual({ checked: [], compared: [], stored: [], asks: [], counted: [], known: true });
      await become(z, "withheld");
      expect(await ask(y, a.admin, (c) => c)).toEqual({ checked: [`${z} ${org()}`], compared: [`${z} ${org()}`, `${z} ${org()} gone ?`], stored: [`${z} gone ?`, `${z} ${org()}`].sort(), asks: [], counted: [], known: true });
      await become(f, "erased");
      expect(await ask(y, a.admin, async (c, agree) => [c, await agree(fin()), await agree(people())])).toEqual([{ checked: [`${f} ${fin()}`, `${z} ${org()}`].sort(), compared: [f, z].flatMap((id) => [`${id} ${id === f ? fin() : org()}`, `${id} ${id === f ? fin() : org()} gone ?`]).sort(), stored: [`${f} ${fin()}`, `${f} gone ?`, `${z} ${org()}`, `${z} gone ?`].sort(), asks: [fin()], counted: [fin()], known: true }, [w().carol], []]);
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

  const requests = async () => (await pool().query("select version_id, open, asked_by, checked, counted from restore_requests order by 1")).rows;
  const confirmations = async (id: string) => (await pool().query("select scope_id, confirmed_by from restore_confirmations where version_id = $1 order by scope_id", [id])).rows;
  const questionId = async (id: string, place: string) => (await pool().query<{ id: string }>("select id from restore_confirmations where version_id = $1 and scope_id = $2", [id, place])).rows[0]?.id as string;
  /** What the page of a question gives its form: the set that it showed. Null when the page does not open for this person. */
  const seenBy = async (question: string, person: string): Promise<string | null> => {
    const ctx = await establishPageContext(a.e.depsFor().context, person as PersonHandle, "sess-page");
    try {
      return (await questionForPage(ctx, question))?.seen ?? null;
    } finally {
      await ctx.abort();
    }
  };
  const allow = async (id: string, place: string, person: string, o: { seen?: string; over?: Partial<RestoreDeps>; fresh?: boolean; question?: string } = {}): Promise<AnswerResult> => {
    const question = o.question ?? (await questionId(id, place));
    return allowRestore(deps(o.over), { questionId: question, seen: o.seen ?? (await seenBy(question, person)) ?? "", session: await sessionOf(person, o.fresh) });
  };
  const refuse = async (id: string, place: string, person: string, o: { fresh?: boolean } = {}): Promise<AnswerResult> => refuseRestore(deps(), { questionId: await questionId(id, place), session: await sessionOf(person, o.fresh) });
  /** A hidden note of the Company that was built on a deleted note of each of these places. Its steward is the admin. */
  const waiting = async (...places: string[]) => {
    const on: string[] = [];
    for (const p of places) on.push(await become(await note(`Gone in ${p}`, { scope: p }), "erased"));
    return become(await note("Company note", { scope: org(), on }), "withheld");
  };
  const stewards = (scope: string, person: string) => pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [scope, person]);
  const noSteward = (scope: string, person: string) => pool().query("delete from scope_stewards where scope_id = $1 and person_id = (select id from persons where person_handle = $2)", [scope, person]);

  const account = (person: string, to: "active" | "disabled") => pool().query("update users set status = $2 where person_id = (select id from persons where person_handle = $1)", [person, to]);

  describe("when somebody else has to agree", () => {
    // Who agrees has to be in both places, so for the notes of two places Carol and Hana are in both.
    const both = async (run: () => Promise<void>) => {
      await join(w().carol, "G-hr");
      await join(a.hana, "G-fin");
      try {
        await run();
      } finally {
        await leave(w().carol, "G-hr");
        await leave(a.hana, "G-fin");
      }
    };

    it("stays hidden until the steward of the other place agrees; then the server brings it back, and its history does not name that steward", async () => {
      const h = await waiting(fin());
      expect(await press(h, a.admin)).toEqual(SENT);
      expect([await status(h), await indexed([h]), (await events(h)).length]).toEqual(["withheld", [], 2]);
      expect(await requests()).toMatchObject([{ version_id: h, open: true, asked_by: a.admin, counted: [fin()] }]);
      expect(await confirmations(h)).toEqual([{ scope_id: fin(), confirmed_by: null }]);
      expect(await allow(h, fin(), w().carol)).toEqual(RECORDED);
      expect([await status(h), await indexed([h])]).toEqual(["published", [h]]);
      expect((await events(h)).at(-1)).toEqual({ event: "restore", actor: null, channel: "system" });
      expect([await requests(), await confirmations(h)]).toEqual([[], []]);
      const [asked, agreed, back] = await audited();
      expect(asked).toMatchObject({ action: "version.restore_request", actor: a.admin, refs: [["version", h, "withheld"], ["scope", org(), ""]], attrs: {} });
      expect(agreed).toMatchObject({ action: "version.declassify", actor: w().carol, refs: [["version", h, "withheld"], ["scope", fin(), "source"]], attrs: {} });
      expect(back).toMatchObject({ action: "version.restore", actor_kind: "system", actor: "", refs: [["version", h, "restored"], ["scope", org(), ""]], attrs: { status: "published" } });
      expect(back.action_id).toBe(asked.action_id);
      expect(agreed.action_id).not.toBe(asked.action_id);
    });

    it("an admin who can read the note but not the place of its source reads the same line as for a proposal (REQ-AUD-051)", async () => {
      const h = await waiting(fin());
      await press(h, a.admin);
      await allow(h, fin(), w().carol);
      const { id, handle } = await sessionOf(a.admin);
      const d = { pool: a.e.k.db.app, audit: a.audit.audit, accounts: a.store, ring: a.e.ring, keys: a.e.k.keys, clock: a.e.k.clock, records: a.store, totpDisabled: (x) => a.guard.totpDisabled(x), sessions: a.sessions, cfg: a.e.k.db.cfg, directory: w().directory } as AuditServiceDeps;
      const entry = async (action: string): Promise<AuditEntryView> => {
        const p = await auditPage(d, { handle, pageSessionId: id } as AdminActor, { filters: { group: "versions" } });
        return (p.kind === "page" ? p.entries.find((e) => e.actions[0]?.action === action && e.refs.some((r) => r.type === "other" && r.id === h)) : undefined) as AuditEntryView;
      };
      const line = (e: AuditEntryView) => e.actions.map((x) => textOf(whatOf(e, x).value));
      const answer = await entry("version.declassify");
      // She reads the note, so only the place of its source is hidden.
      expect(answer).toMatchObject({ hasHidden: true, refs: [{ role: "withheld" }] });
      expect(line(answer)).toEqual(["declassified versions or scopes you cannot see"]);
      expect(line(await entry("version.restore_request"))).toEqual([expect.stringMatching(/^asked to restore a withheld version in /), expect.stringMatching(/^Witan later restored a version in /)]);
      await join(a.admin, "G-fin");
      try {
        expect(line(await entry("version.declassify"))).toEqual([expect.stringMatching(/^agreed, for .+, to restore a withheld version$/)]);
      } finally {
        await leave(a.admin, "G-fin");
      }
    });

    it("the record says so when who agrees wrote the note, and a version that it replaces has no name in its history either", async () => {
      const [v1, v2] = [await note("One", { scope: org() }), await note("Two", { scope: org(), writer: w().carol, on: [await become(await note("Gone"), "erased")] })];
      await oneItem(v1, v2);
      await become(v2, "withheld");
      expect(await press(v2, a.admin)).toEqual(SENT);
      // Who answers stewards the note's own place too: it is still an answer, and the server that brings it back.
      const admin = (on: boolean) => pool().query("update users set is_admin = $2 where person_id = (select id from persons where person_handle = $1)", [w().carol, on]);
      await admin(true);
      try {
        expect(await allow(v2, fin(), w().carol)).toEqual(RECORDED);
      } finally {
        await admin(false);
      }
      expect((await audited())[1]).toMatchObject({ action: "version.declassify", attrs: { self: "true" } });
      expect([await status(v1), (await events(v1)).at(-1)]).toEqual(["superseded", { event: "supersede", actor: null, channel: "system" }]);
    });

    it("two places: both have to agree, the first answer looks like the last one, and an embedder that fails does so at both", async () => {
      await both(async () => {
        const h = await waiting(fin(), people());
        await expect(press(h, a.admin, { over: { embedder: DOWN } })).rejects.toThrow("no vector");
        expect(await press(h, a.admin)).toEqual(SENT);
        await expect(allow(h, fin(), w().carol, { over: { embedder: DOWN } })).rejects.toThrow("no vector");
        expect(await allow(h, fin(), w().carol)).toEqual(RECORDED);
        expect(await status(h)).toBe("withheld");
        await expect(allow(h, people(), a.hana, { over: { embedder: DOWN } })).rejects.toThrow("no vector");
        expect(await allow(h, people(), a.hana)).toEqual(RECORDED);
        expect(await status(h)).toBe("published");
      });
    });

    it("the newest steward who asks is the one who asks; what was agreed stays, and each time has its record", async () => {
      await both(async () => {
        const other = await a.e.k.db.pool.query<{ id: string }>("select id from persons where person_handle = $1", [a.erin]);
        await pool().query("update users set is_admin = true where person_id = $1", [other.rows[0]?.id]);
        try {
          const h = await waiting(fin(), people());
          await press(h, a.admin);
          await allow(h, fin(), w().carol);
          expect(await press(h, a.erin)).toEqual(SENT);
          expect(await confirmations(h)).toEqual(expect.arrayContaining([{ scope_id: fin(), confirmed_by: w().carol }, { scope_id: people(), confirmed_by: null }]));
          expect(await requests()).toMatchObject([{ asked_by: a.erin }]);
          await allow(h, people(), a.hana);
          const log = await audited();
          const asked = log.filter((r) => r.action === "version.restore_request");
          expect(asked.map((r) => r.actor)).toEqual([a.admin, a.erin]);
          expect(log.at(-1)).toMatchObject({ action: "version.restore", action_id: asked[1].action_id });
          expect(asked[0].action_id).not.toBe(asked[1].action_id);
        } finally {
          await pool().query("update users set is_admin = false where person_id = $1", [other.rows[0]?.id]);
        }
      });
    });

    it("a refusal ends the request and what was agreed, needs no new second factor, and a later request starts from nothing", async () => {
      await both(async () => {
        const h = await waiting(fin(), people());
        await press(h, a.admin);
        await allow(h, fin(), w().carol);
        expect(await refuse(h, people(), a.hana, { fresh: false })).toEqual(RECORDED);
        expect([await status(h), await confirmations(h)]).toEqual(["withheld", []]);
        expect(await requests()).toMatchObject([{ version_id: h, open: false }]);
        const log = await audited();
        expect(log.at(-1)).toMatchObject({ action: "version.declassify_reject", actor: a.hana, refs: [["version", h, "withheld"], ["scope", people(), "source"]] });
        expect(log.at(-1).action_id).not.toBe(log[0].action_id);
        expect(log.map((r) => r.action)).not.toContain("action.failed");
        await press(h, a.admin);
        expect((await confirmations(h)).map((c) => c.confirmed_by)).toEqual([null, null]);
      });
    });

    it("a source that is gone since ends what was agreed; one that came back ends nothing, and its steward is not asked any more", async () => {
      await both(async () => {
        const [s1, s2, s3] = [await note("Finance source"), await note("People source", { scope: people() }), await note("Later")];
        const h = await note("Company note", { scope: org(), on: [s1, s2, s3] });
        for (const s of [s1, s2, h]) await become(s, "withheld");
        await press(h, a.admin);
        await allow(h, fin(), w().carol);
        await become(s3, "erased");
        // Hana agrees to the new set, so Carol, who did not know of it, is asked again.
        expect(await allow(h, people(), a.hana)).toEqual(RECORDED);
        expect(await confirmations(h)).toEqual(expect.arrayContaining([{ scope_id: fin(), confirmed_by: null }, { scope_id: people(), confirmed_by: a.hana }]));
        expect(await status(h)).toBe("withheld");
      });
      await a.e.reset();
      await both(async () => {
        const [f, p] = [await note("Finance source"), await note("People source", { scope: people() })];
        const h = await note("Company note", { scope: org(), on: [f, p] });
        for (const s of [f, p, h]) await become(s, "withheld");
        await press(h, a.admin);
        const question = await questionId(h, people());
        await allow(h, fin(), w().carol);
        // As if it had been let through before the note was written: it is readable again and there is nothing new about it.
        await pool().query("update item_versions set status = 'published' where id = $1", [p]);
        expect(await seenBy(question, a.hana)).toBeNull();
        expect(await allow(h, people(), a.hana)).toEqual(refused("stale"));
        expect(await confirmations(h)).toEqual(expect.arrayContaining([{ scope_id: fin(), confirmed_by: w().carol }]));
        expect(await press(h, a.admin)).toEqual(BACK);
      });
    });

    it("an answer for an older set records nothing; who may not see the new place reads what everybody else reads", async () => {
      const [gone, later, far] = [await become(await note("Gone"), "erased"), await note("Later"), await become(await note("Far", { scope: people() }), "erased")];
      const h = await become(await note("Company note", { scope: org(), on: [gone, later] }), "withheld");
      await press(h, a.admin);
      const seen = (await seenBy(await questionId(h, fin()), w().carol)) as string;
      await become(later, "erased");
      expect(await allow(h, fin(), w().carol, { seen, fresh: false })).toEqual(refused("not_fresh"));
      expect(await allow(h, fin(), w().carol, { seen })).toEqual(refused("changed"));
      expect([await status(h), await confirmations(h)]).toEqual(["withheld", [{ scope_id: fin(), confirmed_by: null }]]);
      await a.e.source(h, far, "observed", people());
      expect(await allow(h, fin(), w().carol, { seen })).toEqual(refused("stale"));
      expect(await refuse(h, fin(), w().carol)).toEqual(refused("stale"));
      expect((await audited()).map((r) => r.action)).toEqual(["version.restore_request"]);
    });

    it("looking which requests somebody may answer leaves no hidden note open to the connection", async () => {
      const [h, other] = [await waiting(fin()), await waiting(people())];
      for (const id of [h, other]) await press(id, a.admin);
      const ctx = await establishPageContext(a.e.depsFor().context, w().carol as PersonHandle, "sess-page");
      try {
        expect(await offeredRestores(ctx)).toMatchObject([{ id: await questionId(h, fin()), sourcePlace: fin(), place: org() }]);
        expect(await ctx.versionRefs([h, other])).toEqual([]);
      } finally {
        await ctx.abort();
      }
    });

    it("nobody else may answer, and the steward who asked has to keep the role: losing it ends the request, also when it comes back", async () => {
      const h = await waiting(fin());
      await press(h, a.admin);
      const question = await questionId(h, fin());
      for (const who of [a.admin, a.erin, a.hana, w().alice]) {
        expect(await allow(h, fin(), who), who).toEqual(refused("stale"));
        expect(await refuse(h, fin(), who), who).toEqual(refused("stale"));
      }
      expect(await allow(h, fin(), w().carol, { question: "00000000-0000-4000-8000-000000000000" })).toEqual(refused("stale"));
      await account(a.admin, "disabled");
      await account(a.admin, "active");
      expect([await requests(), await confirmations(h)]).toMatchObject([[{ open: false }], []]);
      expect(await allow(h, fin(), w().carol, { question })).toEqual(refused("stale"));
      expect(await status(h)).toBe("withheld");
    });

    it.each([
      ["the steward role", () => noSteward(fin(), w().carol), () => stewards(fin(), w().carol)],
      ["the membership", () => leave(w().carol, "G-fin"), () => join(w().carol, "G-fin")],
      ["the group of the place", () => pool().query("delete from scope_groups where scope_id = $1", [fin()]), () => pool().query("insert into scope_groups values ($1, md5('G-fin')::uuid)", [fin()])],
    ] as const)("who asked loses %s: the request ends, and one of somebody else stays", async (_what, lose, back) => {
      const mine = await become(await note("Finance note", { on: [await become(await note("People note", { scope: people() }), "erased")] }), "withheld");
      const others = await waiting(people());
      await press(mine, w().carol);
      await press(others, a.admin);
      try {
        await lose();
        expect(Object.fromEntries((await requests()).map((r) => [r.version_id, r.open]))).toEqual({ [mine]: false, [others]: true });
        expect([(await confirmations(mine)).length, (await confirmations(others)).length]).toEqual([0, 1]);
      } finally {
        await back();
      }
    });

    it("whatever takes the note out of hiding ends its request", async () => {
      for (const to of ["published", "erased"] as const) {
        const h = await waiting(fin());
        await press(h, a.admin);
        await become(h, to);
        expect(await requests()).toEqual([]);
      }
    });

    it.each([
      ["a place without a row", "sc_gone"],
      ["a source without a row", null],
    ] as const)("%s: its steward reads the same answer, the request is kept and nobody is asked", async (_what, place) => {
      const h = await note("Company note", { scope: org() });
      await a.e.source(h, place ? await become(await note("Gone"), "erased") : "iv_gone", "observed", place ?? fin());
      await become(h, "withheld");
      expect(await press(h, a.admin)).toEqual(SENT);
      expect([await requests(), await confirmations(h), await status(h)]).toMatchObject([[{ open: true }], [], "withheld"]);
      expect((await audited()).map((r) => r.action)).toEqual(["version.restore_request"]);
    });

    it("the database itself refuses to bring a note back while an answer is missing, for who did not answer, and for who is not its steward", async () => {
      const h = await waiting(fin());
      await press(h, a.admin);
      const c = await a.e.k.db.app.connect();
      try {
        for (const [who, answering] of [[a.admin, false], [a.admin, true], [w().carol, false], [w().carol, true], [a.hana, true]] as const) {
          const ctx = await establishPageContext(a.e.depsFor().context, who as PersonHandle, "sess-page");
          try {
            await expect(ctx.client.query("select witan_restore_apply($1, $2, now(), '', null)", [h, answering]), who).rejects.toMatchObject({ code: "42501" });
          } finally {
            await ctx.abort();
          }
        }
        for (const t of ["restore_requests", "restore_confirmations"]) await expect(c.query(`select 1 from ${t}`)).rejects.toThrow(/permission denied/);
      } finally {
        c.release();
      }
    });
  });

  // Whoever comes first holds the rows and the other waits for it.
  /** The delete for good of a hidden version, as its page does it. */
  const destroy = async (id: string, steward: string, o: { fresh?: boolean; over?: Partial<Pick<RestoreDeps, "audit">> } = {}) => {
    const session = await sessionOf(steward, o.fresh);
    const caller = await establishPageContext(a.e.depsFor().context, steward as PersonHandle, "sess-page");
    await caller.abort();
    const d = deps();
    return eraseWithheldVersion({ keys: d.keys, ring: d.ring, transition: d.transition, clock: d.clock, audit: a.audit.audit, directory: d.context.directory, ...o.over }, { versionId: id, session, caller });
  };

  /** The delete of a shared version, as its page does it. What it gives back makes the change. */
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

  // REQ-SEC-053, TC-POIS-033. The note is built on a deleted source of Finance and on one of People, and the steward of People agrees first.
  describe("a source that leaves after somebody agreed", () => {
    beforeAll(async () => {
      await join(w().carol, "G-hr");
      await join(a.hana, "G-fin");
    });
    afterAll(async () => {
      await leave(w().carol, "G-hr");
      await leave(a.hana, "G-fin");
    });
    const setup = async (source: "hidden" | "readable") => {
      const p = await note("People source", { scope: people() });
      const h = await note("Company note", { scope: org(), on: [await become(await note("Finance source"), "erased"), p] });
      // Readable: it was let through after the note was written, so its steward is asked all the same.
      if (source === "readable") await event(p, "restore");
      else await hideWithEvent(p);
      await hideWithEvent(h);
      return { h, p };
    };
    const hideWithEvent = async (id: string) => (await become(id, "withheld"), await event(id, "withhold"), id);
    type Made = Awaited<ReturnType<typeof setup>>;
    const back = async (id: string) => expect(await press(id, a.hana)).toEqual(BACK);
    const deleted = async (id: string) => expect(await (await remove(id, a.hana))()).toMatchObject({ kind: "erased" });
    let mine = "";

    it.each([
      ["hidden, brought back, deleted", "hidden", async (m: Made) => (await back(m.p), await deleted(m.p)), true],
      ["hidden, brought back, hidden again", "hidden", async (m: Made) => {
        // Only the source itself is recorded for the note, not what it was built on.
        const under = await note("Under the source", { scope: people() });
        await a.e.builtOn(m.p, under);
        await back(m.p);
        await deleted(under);
        expect(await status(m.p)).toBe("withheld");
      }, true],
      ["readable, deleted", "readable", async (m: Made) => deleted(m.p), true],
      ["readable and recorded in two places, deleted", "readable", async (m: Made) => deleted(m.p), true, async (m: Made) => a.e.source(m.h, m.p, "observed", w().scopes.priv.alice)],
      ["readable, gone without an event", "readable", async (m: Made) => void (await become(m.p, "erased")), true],
      ["hidden, brought back", "hidden", async (m: Made) => back(m.p), false],
      ["hidden, and the writer deletes a private note of their own that it was built on too", "hidden", async () => {
        const caller = await a.e.ctxFor(w().alice);
        await caller.abort();
        const d = deps();
        expect(await eraseVersion({ keys: d.keys, ring: d.ring, transition: d.transition, clock: d.clock, audit: a.audit.audit, directory: d.context.directory }, { versionId: mine, caller })).toMatchObject({ kind: "erased" });
      }, false, async (m: Made) => {
        mine = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", status: "private", writer: w().alice, title: "Mine", content: "c" });
        await a.e.source(m.h, mine, "observed", w().scopes.priv.alice);
      }],
      ["hidden, deleted for good", "hidden", async (m: Made) => void expect(await destroy(m.p, a.hana)).toMatchObject({ kind: "erased" }), false],
    ] as Array<[string, "hidden" | "readable", (m: Made) => Promise<void>, boolean, ((m: Made) => Promise<void>)?]>)("%s", async (_what, source, then, ends, first) => {
      const m = await setup(source);
      await first?.(m);
      expect(await press(m.h, a.admin)).toEqual(SENT);
      expect(await allow(m.h, people(), a.hana)).toEqual(RECORDED);
      await then(m);
      expect(await allow(m.h, fin(), w().carol)).toEqual(RECORDED);
      expect(await status(m.h)).toBe(ends ? "withheld" : "published");
      if (!ends) return;
      expect(await confirmations(m.h)).toEqual(expect.arrayContaining([{ scope_id: fin(), confirmed_by: w().carol }, { scope_id: people(), confirmed_by: null }]));
      expect(await allow(m.h, people(), a.hana)).toEqual(RECORDED);
      expect(await status(m.h)).toBe("published");
    });

    /** Three notes, each built on the one before it, and a note of the Company built on the last one and on a deleted one of Finance. The first one is deleted, so the rest is hidden. */
    const line = async (middle = people()) => {
      const n1 = await note("First", { scope: people() });
      const n2 = await note("Second", { scope: middle, on: [n1] });
      const n3 = await note("Third", { scope: people(), on: [n2] });
      const h = await note("Company note", { scope: org(), on: [await become(await note("Finance source"), "erased"), n3] });
      await deleted(n1);
      expect([await status(n2), await status(n3), await status(h)]).toEqual(["withheld", "withheld", "withheld"]);
      return { n2, n3, h };
    };

    it.each([["still gone", true], ["back too", false]] as const)("behind a note that came back, %s", async (_what, ends) => {
      const { n2, n3, h } = await line();
      await press(h, a.admin);
      expect(await allow(h, people(), a.hana)).toEqual(RECORDED);
      await back(n2);
      if (ends) await deleted(n2);
      await back(n3);
      expect(await allow(h, fin(), w().carol)).toEqual(RECORDED);
      expect(await status(h)).toBe(ends ? "withheld" : "published");
    });

    it("behind a note that came back, in a place that nobody asks about any more: the next press does not bring the note back", async () => {
      const { n2, n3, h } = await line(fin());
      await pool().query("delete from version_sources where version_id = $1 and source_version_id not in ($2, $3) and kind <> 'chain'", [h, n2, n3]);
      await press(h, a.admin);
      expect(await allow(h, people(), a.hana)).toEqual(RECORDED);
      // The note of Finance was built on one of People, and the third one on that of Finance: each comes back with the yes of the other place.
      expect(await press(n2, w().carol)).toEqual(SENT);
      expect(await allow(n2, people(), a.hana)).toEqual(RECORDED);
      expect(await (await remove(n2, w().carol))()).toMatchObject({ kind: "erased" });
      expect(await press(n3, a.hana)).toEqual(SENT);
      expect(await allow(n3, fin(), w().carol)).toEqual(RECORDED);
      expect(await status(n3)).toBe("published");
      expect(await press(h, a.admin)).toEqual(SENT);
      expect([await status(h), await confirmations(h)]).toEqual(["withheld", [{ scope_id: people(), confirmed_by: null }]]);
    });

    it("that an open page is not about: the answer from that page counts, and the older one ends", async () => {
      const { n2, n3, h } = await line();
      for (const id of [n2, n3]) await back(id);
      await press(h, a.admin);
      expect(await allow(h, people(), a.hana)).toEqual(RECORDED);
      const seen = (await seenBy(await questionId(h, fin()), w().carol)) as string;
      await deleted(n2);
      await back(n3);
      expect(await allow(h, fin(), w().carol, { seen })).toEqual(RECORDED);
      expect([await status(h), await confirmations(h)]).toEqual(["withheld", expect.arrayContaining([{ scope_id: fin(), confirmed_by: w().carol }, { scope_id: people(), confirmed_by: null }])]);
    });

    it("between the page and the answer: nothing is recorded and the page is shown again", async () => {
      const m = await setup("readable");
      await press(m.h, a.admin);
      const seen = (await seenBy(await questionId(m.h, people()), a.hana)) as string;
      await deleted(m.p);
      expect(await allow(m.h, people(), a.hana, { seen })).toEqual(refused("changed"));
      expect((await confirmations(m.h)).map((c) => c.confirmed_by)).toEqual([null, null]);
    });
  });

  describe("deleting one for good (REQ-SEC-038, 053)", () => {
    const ERASED = { kind: "erased", finished: true };
    const hide = async (id: string) => (await become(id, "withheld"), await event(id, "withhold"), id);

    it("what was brought back or proposed after it was hidden stays; what has no event after that is hidden, and a waiting one goes back", async () => {
      const h = await note("Root");
      const back = await note("Brought back", { on: [h] });
      const proposed = async (title: string) => {
        const id = await a.proposal({ title });
        await a.e.builtOn(id, h);
        return id;
      };
      const early = await proposed("Proposed before");
      await event(early, "propose");
      for (const id of [h, back]) await hide(id);
      await become(back, "published");
      const unknown = await shared("No event");
      await a.e.builtOn(unknown, h);
      const before = await note("Only old events", { on: [h] });
      await pool().query("alter table version_events disable trigger user");
      await pool().query("delete from version_events where version_id = $1", [before]);
      await pool().query("alter table version_events enable trigger user");
      const late = await proposed("Proposed after");
      await event(late, "propose");
      expect(await destroy(h, w().carol)).toEqual(ERASED);
      expect([await status(h), await status(back), await status(late), await status(early), await status(unknown), await status(before)]).toEqual(["erased", "published", "pending", "private", "withheld", "withheld"]);
      const [gone, ...rest] = await audited();
      expect(gone).toMatchObject({ action: "version.delete", actor: w().carol, refs: [["scope", fin(), ""], ["version", h, "deleted"]] });
      expect(rest.map((x) => x.action)).toEqual(["version.withhold", "version.system_reject"]);
      expect((await events(h)).at(-1)).toEqual({ event: "delete", actor: w().carol, channel: "admin" });
    });

    it("a note that is not hidden any more when it is deleted: everything built on it is hidden, also what was brought back while it was", async () => {
      const h = await note("Root");
      const d = await note("Built on it", { on: [h] });
      for (const id of [h, d]) await hide(id);
      for (const id of [h, d]) await become(id, "published");
      // The delete that a restore of a backup repeats asks without the rule, and with it the answer is the same here: the note was let through last.
      for (const keep of [true, false]) expect((await pool().query("select id from witan_withhold_set($1, $2)", [h, keep])).rows).toEqual([{ id: d }]);
      const link = randomBytes(32);
      await pool().query("insert into delete_links values ($1, $2, $3, 'ag-all', now(), now() + interval '1 hour')", [link, h, w().carol]);
      const caller = await establishPageContext(a.e.depsFor().context, w().carol as PersonHandle, "sess-page");
      const seen = (await affectedBy(caller.client, h)).digest;
      await caller.abort();
      const x = deps();
      await eraseSharedVersion({ keys: x.keys, ring: x.ring, transition: x.transition, clock: x.clock, audit: a.audit.audit, directory: x.context.directory }, { versionId: h, link, seen, session: await sessionOf(w().carol), caller });
      expect([await status(h), await status(d)]).toEqual(["erased", "withheld"]);
    });

    it("refused for everybody else, for what is not hidden, and without a new second factor", async () => {
      const h = await hide(await note("Hidden"));
      const open = await note("Published");
      for (const [id, person] of [[h, w().alice], [h, a.hana], [h, a.admin], [open, w().carol], ["iv_none", w().carol]] as const) expect(await destroy(id, person), person).toEqual(refused("stale"));
      // Still on the list of stewards, and not a member any more.
      await leave(w().carol, "G-fin");
      try {
        expect(await destroy(h, w().carol)).toEqual(refused("stale"));
      } finally {
        await join(w().carol, "G-fin");
      }
      expect(await destroy(h, w().carol, { fresh: false })).toEqual(refused("not_fresh"));
      expect([await status(h), await status(open), await audited()]).toEqual(["withheld", "published", []]);
    });
  });

  describe("at the same time as another change", () => {
    const somebodyWaits = async (): Promise<boolean> => {
      for (let i = 0; i < 80; i++) {
        if ((await pool().query("select 1 from pg_locks where not granted")).rows.length > 0) return true;
        await new Promise((r) => setTimeout(r, 25));
      }
      return false;
    };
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
      const waited = await somebodyWaits();
      release();
      expect(waited).toBe(true);
      return Promise.all([p1, p2]);
    }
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

    it.each(["the restore", "the delete"] as const)("bringing it back and deleting it for good, %s first: only the first happens", async (first) => {
      const h = await become(await note("Hidden"), "withheld");
      const restore = (over: Partial<RestoreDeps> = {}) => press(h, w().carol, { over, seen: "current" });
      const erase = (over: Partial<Pick<RestoreDeps, "audit">> = {}) => destroy(h, w().carol, { over });
      const [won, lost] = first === "the restore" ? await race(restore, () => erase()) : await race(erase, () => restore());
      expect([won, lost]).toMatchObject([{ kind: first === "the restore" ? "back" : "erased" }, refused("stale")]);
      expect(await status(h)).toBe(first === "the restore" ? "published" : "erased");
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

    it("the delete of its source, delete first: the steward of its place is asked", async () => {
      const s = await note("Source");
      const h = await become(await note("Hidden", { scope: org(), on: [s] }), "withheld");
      const del = await remove(s, w().carol);
      expect(await race((over) => del(over), () => press(h, a.admin))).toMatchObject([{ kind: "erased" }, SENT]);
      expect(await status(h)).toBe("withheld");
    });

    it.each(["the note", "its source"] as const)("the note and its source brought back, %s first: nobody is passed over", async (first) => {
      const s = await become(await note("Source"), "withheld");
      const h = await become(await note("Hidden", { scope: org(), on: [s] }), "withheld");
      const [r1, r2] =
        first === "the note" ? await race((over) => press(h, a.admin, { over }), () => press(s, w().carol)) : await race((over) => press(s, w().carol, { over }), () => press(h, a.admin));
      // Let through again only now, after the note was written, so its steward is asked either way.
      expect([r1, r2]).toEqual(first === "the note" ? [SENT, BACK] : [BACK, SENT]);
      expect([await status(s), await status(h), await confirmations(h)]).toEqual(["published", "withheld", [{ scope_id: fin(), confirmed_by: null }]]);
    });

    it.each(["the answer", "the loss"] as const)("the last answer and the loss of the role of who asked, %s first", async (first) => {
      const h = await become(await note("Finance note", { on: [await become(await note("People note", { scope: people() }), "erased")] }), "withheld");
      await press(h, w().carol);
      const question = await questionId(h, people());
      const seen = (await seenBy(question, a.hana)) as string;
      try {
        if (first === "the answer") {
          const [r] = await race((over) => allow(h, people(), a.hana, { over, question, seen }), () => noSteward(fin(), w().carol));
          expect([r, await status(h)]).toEqual([RECORDED, "published"]);
        } else {
          const c = await pool().connect();
          try {
            await c.query("begin");
            await c.query("delete from scope_stewards where scope_id = $1 and person_id = (select id from persons where person_handle = $2)", [fin(), w().carol]);
            const late = allow(h, people(), a.hana, { question, seen });
            const waited = await somebodyWaits();
            await c.query("commit");
            expect(waited).toBe(true);
            expect([await late, await status(h)]).toEqual([refused("stale"), "withheld"]);
          } finally {
            c.release();
          }
        }
      } finally {
        await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2 on conflict do nothing", [fin(), w().carol]);
      }
    });

    it.each([
      ["the role", () => noSteward(fin(), w().carol), () => stewards(fin(), w().carol)],
      ["the membership", () => leave(w().carol, "G-fin"), () => join(w().carol, "G-fin")],
      ["the account", () => account(w().carol, "disabled"), () => account(w().carol, "active")],
    ] as const)("a press that waits while its steward loses %s changes nothing", async (_what, lose, back) => {
      const h = await become(await note("Hidden"), "withheld");
      const c = await pool().connect();
      try {
        await c.query("begin");
        await c.query("select 1 from item_versions where id = $1 for update", [h]);
        const late = press(h, w().carol);
        const waited = await somebodyWaits();
        await lose();
        await c.query("commit");
        expect(waited).toBe(true);
        expect([await late, await status(h), await requests(), await audited()]).toEqual([refused("stale"), "withheld", [], []]);
      } finally {
        c.release();
        await back();
      }
    });

    it("a second steward asks while the first loses the role: the request of the second stays open", async () => {
      const h = await become(await note("Finance note", { on: [await become(await note("People note", { scope: people() }), "erased")] }), "withheld");
      await press(h, w().carol);
      await stewards(fin(), a.erin);
      try {
        await race((over) => press(h, a.erin, { over }), () => noSteward(fin(), w().carol));
        expect([await requests(), await confirmations(h)]).toMatchObject([[{ open: true, asked_by: a.erin }], [{ scope_id: people() }]]);
      } finally {
        await noSteward(fin(), a.erin);
        await stewards(fin(), w().carol);
      }
    });

    it.each(["the answer", "the delete"] as const)("the last answer and the delete of another source, %s first", async (first) => {
      const s = await note("Later");
      const h = await become(await note("Hidden", { scope: org(), on: [await become(await note("Gone"), "erased"), s] }), "withheld");
      await press(h, a.admin);
      const question = await questionId(h, fin());
      const seen = (await seenBy(question, w().carol)) as string;
      const del = await remove(s, w().carol);
      if (first === "the answer") {
        const [r] = await race((over) => allow(h, fin(), w().carol, { over, question, seen }), () => del());
        expect([r, await status(h)]).toEqual([RECORDED, "published"]);
      } else {
        const [, r] = await race((over) => del(over), () => allow(h, fin(), w().carol, { question, seen }));
        expect([r, await status(h)]).toEqual([refused("changed"), "withheld"]);
      }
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
