// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { formFields, overtakeReads, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import type { Browser } from "../helpers/factors.js";

// The pages for hidden notes (REQ-SEC-053, 082, REQ-WRT-029 item 7). What a restore changes and who has to agree is in `test/items/restore-withheld.test.ts`.
describe("the pages for hidden notes", () => {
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
    await settleAllAlerts();
    await pool().query("delete from integrity_alerts");
    a.logs.length = 0;
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const fin = () => w().scopes.fin;
  const org = () => w().scopes.org;
  const event = async (id: string, e: string) => void (await pool().query("insert into version_events (version_id, event) values ($1, $2)", [id, e]));
  /** A shared note, or a hidden one, with the events of a real write, approval and delete of a source. */
  const note = async (title: string, o: { scope?: string; writer?: string; on?: string[]; hidden?: boolean; content?: string } = {}) => {
    const id = await a.e.put({ scope: o.scope ?? fin(), kind: o.scope === org() ? "org" : "group", status: "published", writer: o.writer ?? w().alice, title, content: o.content ?? `Words of ${title}` });
    for (const s of o.on ?? []) await a.e.builtOn(id, s);
    for (const e of ["write", "approve"]) await event(id, e);
    if (o.hidden) await hide(id);
    return id;
  };
  const hidden = (title: string, o: Parameters<typeof note>[1] = {}) => note(title, { ...o, hidden: true });
  const hide = async (id: string) => {
    await pool().query("update item_versions set status = 'withheld' where id = $1", [id]);
    await pool().query("delete from search.entries where version_id = $1", [id]);
    await event(id, "withhold");
    return id;
  };
  /** A hidden Company note built on a hidden note of Finance: its steward is the admin, and Carol has to agree. */
  const asksFinance = async (o: { title?: string; source?: string; writer?: string } = {}) => hidden(o.title ?? "Company note", { scope: org(), on: [o.source ?? (await hidden("Finance source"))], writer: o.writer ?? w().alice });
  const status = async (id: string) => (await a.stateOf(id)).status;
  const carol = () => a.browserFor(w().carol);
  const logged = async (person: string) =>
    (await pool().query<{ row: string }>("select version_id || ' ' || recorded_scope_id || ' ' || kind as row from readlog.entries where person_handle = $1 order by 1", [person])).rows.map((r) => r.row);
  const read = async (b: Browser, path: string) => {
    const r = await b.req("GET", path);
    return { status: r.statusCode, body: r.body };
  };
  const post = (b: Browser, body: string, action: string, over: Record<string, string> = {}) => b.req("POST", action, { ...formFields(body, action), ...over });
  /** The title of the page and its text, without the band and the values of the forms. */
  const title = (body: string) => /<title>(.*?) - Witan<\/title>/.exec(body)?.[1];
  const textOf = (body: string) => (/<main[^>]*>([\s\S]*)<\/main>/.exec(body)?.[1] ?? "").replace(/<[^>]+>/g, "").replace(/^\s*Witan\n/, "");
  const noId = () => `/hidden/${mintId(ID_PREFIXES.version)}`;
  const noRequest = "/restore-requests/00000000-0000-4000-8000-000000000000";
  const requestOf = async (id: string) => `/restore-requests/${(await pool().query<{ id: string }>("select id from restore_confirmations where version_id = $1", [id])).rows[0]?.id}`;
  /** One byte of its content is changed: its data key still opens. */
  const damage = (id: string) => pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [id]);
  /** This note gets the key ID of another one; no two rows can hold the same. What it returns gives the other its own ID back, so that this one has a key ID that nobody knows. */
  const swapKey = async (id: string, other: string) => {
    const key = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [other])).rows[0]?.dek_id as string;
    const set = (v: string, to: string) => pool().query("update item_versions set dek_id = $2 where id = $1", [v, to]);
    await set(other, mintId(ID_PREFIXES.dataKey));
    await set(id, key);
    return async () => {
      await set(id, mintId(ID_PREFIXES.dataKey));
      await set(other, key);
    };
  };
  const join = (person: string, group: "G-fin" | "G-hr") => pool().query("insert into group_members (group_id, person_id) select md5($1)::uuid, id from persons where person_handle = $2", [group, person]);
  const leave = (person: string, group: "G-fin" | "G-hr") => pool().query("delete from group_members where group_id = md5($1)::uuid and person_id = (select id from persons where person_handle = $2)", [group, person]);
  // The server never waits for an alert that it records.
  const alerts = async () => (await settleAllAlerts(), await pool().query<{ kind: string }>("select kind from integrity_alerts")).rows.map((r) => r.kind);
  const ask = async (id: string) => {
    const admin = await a.browserFor(a.admin);
    const shown = await read(admin, `/hidden/${id}`);
    return post(admin, shown.body, `/hidden/${id}/restore`);
  };

  describe("the list", () => {
    it("names the hidden notes of the places that this person stewards, oldest first, and records each title as listed", async () => {
      const second = await hidden("Second <b>");
      const first = await hidden("First");
      const company = await hidden("Company one", { scope: org() });
      await note("Published");
      await pool().query("update item_versions set created_at = '2026-01-02T00:00:00Z' where id = $1", [first]);
      const page = await read(await carol(), "/hidden");
      expect([page.status, title(page.body)]).toEqual([200, "Hidden notes"]);
      expect([...page.body.matchAll(/href="\/hidden\/([^"]+)"/g)].map((m) => m[1])).toEqual([first, second]);
      expect(page.body).toContain("Second &#60;b&#62;");
      expect(textOf(page.body)).toMatch(/First[^<]*, written 2\u00a0January, hidden \d+\u00a0[A-Z]/);
      for (const s of ["Nobody finds or reads them until a steward brings them back.", "start there: fewer people may have to agree."]) expect(page.body).toContain(s);
      expect(page.body).not.toMatch(/Company one|Published/);
      expect(await logged(w().carol)).toEqual([`${first} ${fin()} listed`, `${second} ${fin()} listed`].sort());
      expect((await read(await a.browserFor(a.admin), "/hidden")).body).toContain(`/hidden/${company}`);
      for (const person of [w().alice, a.hana]) {
        const none = (await read(await a.browserFor(person), "/hidden")).body;
        expect(none).toContain("No note of your places is hidden.");
        expect(none).not.toMatch(/First|start there/);
        expect(await logged(person)).toEqual([]);
      }
      const steward = (await read(await carol(), "/approvals")).body;
      expect(steward).toContain('<a href="/hidden">Hidden notes</a>');
      expect((await read(await a.browserFor(w().alice), "/approvals")).body).not.toContain("/hidden");
    });

    it("shows 25 a page, and its links go on and back from there", async () => {
      for (let i = 0; i < 27; i++) await hidden(`Note ${String(i).padStart(2, "0")}`);
      const b = await carol();
      const titles = (body: string) => [...body.matchAll(/>(Note \d\d)</g)].map((m) => m[1]);
      const link = (body: string, name: string) => new RegExp(`href="([^"]+)">${name}<`).exec(body)?.[1] as string;
      const one = (await read(b, "/hidden")).body;
      const two = (await read(b, link(one, "Next page"))).body;
      expect([titles(one).length, titles(two)]).toEqual([25, ["Note 25", "Note 26"]]);
      expect(titles((await read(b, link(two, "Previous page"))).body)).toEqual(titles(one));
      expect((await read(b, "/hidden?cursor=x")).body).toContain("This page of the list is out of date.");
    });

    it("opens for a person only: not for a link on another site, a preload, a script or a browser that does not say", async () => {
      await hidden("First");
      const b = await carol();
      for (const [headers, to] of [
        [{ "sec-fetch-site": "cross-site", "sec-fetch-dest": "document" }, 303],
        [{ "sec-fetch-site": "same-site" }, 303],
        [{}, 403],
        [{ "sec-fetch-site": "same-origin", "sec-purpose": "prefetch;prerender" }, 403],
        [{ "sec-fetch-site": "same-origin", "sec-fetch-dest": "empty" }, 403],
      ] as Array<[Record<string, string>, number]>) {
        const r = await b.req("GET", "/hidden", undefined, headers);
        expect([r.statusCode, r.headers["location"]], JSON.stringify(headers)).toEqual([to, to === 303 ? "/brain?from=hidden-link" : undefined]);
        expect(r.body).not.toContain("First");
      }
      expect((await b.req("GET", "/hidden", undefined, {})).body).toContain("<h1>This browser cannot open the list of hidden notes</h1>");
      const line = 'The list of hidden notes does not open from a link on another site. <a href="/hidden">Open the list of hidden notes</a>';
      expect((await read(b, "/brain?from=hidden-link")).body).toContain(line);
      expect((await read(await a.browserFor(w().alice), "/brain?from=hidden-link")).body).not.toContain(line);
      expect(await logged(w().carol)).toEqual([]);
    });
  });

  describe("one note", () => {
    it("shows the text, the sources that its steward may read, and how it comes back; the press brings it back", async () => {
      const source = await note("Open source");
      const gone = await hidden("Gone source");
      const h = await hidden("The <i>note", { on: [source, gone] });
      const b = await carol();
      const page = await read(b, `/hidden/${h}`);
      expect([page.status, title(page.body)]).toEqual([200, "Hidden note"]);
      for (const s of ["<h1>Bring this note back?</h1>", "The &#60;i&#62;note", '<pre class="content written">Words of The &#60;i&#62;note</pre>', "Words of Open source", "Bring it back</button>", 'href="/hidden">Leave it hidden</a>']) expect(page.body).toContain(s);
      expect(textOf(page.body)).toMatch(/Only stewards of .+ can open this page\.[\s\S]+As things are now, people in .+ will find it again\. If it has to wait, this can change: it then comes back as the current version or as an older one\.[\s\S]+They can read this note to decide, also when they are not in .+\./);
      expect(page.body).not.toMatch(/Gone source|A steward asked/);
      expect(await logged(w().carol)).toEqual([`${h} ${fin()} read`, `${source} ${fin()} read`].sort());
      const done = await post(b, page.body, `/hidden/${h}/restore`);
      expect([done.statusCode, title(done.body)]).toEqual([200, "Note is back"]);
      expect(textOf(done.body)).toMatch(/^\s*The note is backPeople in .+ can find it again\.Back to Hidden notes/);
      expect(await status(h)).toBe("published");
      // The second press, and the address later: only to a steward of its place.
      const again = await post(b, page.body, `/hidden/${h}/restore`);
      expect([again.statusCode, textOf(again.body)]).toEqual([404, expect.stringContaining("This note is no longer hidden hereIt is back, or it was deleted.")]);
      expect((await read(b, `/hidden/${h}`)).body).toBe(again.body);
      expect((await read(await a.browserFor(a.hana), `/hidden/${h}`)).body).not.toContain("no longer hidden");
      // Still on the list of stewards, and not a member any more.
      await leave(w().carol, "G-fin");
      try {
        expect(await read(b, `/hidden/${h}`)).toEqual(await read(b, noId()));
      } finally {
        await join(w().carol, "G-fin");
      }
    });

    it("everybody else gets the page of a random reference, for the page and for the form, before a code is asked; nothing is recorded", async () => {
      const h = await hidden("Secret title");
      const shared = await note("Shared");
      const form = { seen: "current" };
      for (const person of [w().alice, a.erin, a.hana, a.admin]) {
        const b = await a.browserFor(person, { fresh: false });
        await b.req("GET", "/account/factors"); // the anti-forgery token
        const none = await read(b, noId());
        expect(none.status).toBe(404);
        for (const path of [`/hidden/${h}`, "/hidden/x", `/hidden/${shared}`]) expect(await read(b, path), `${person} ${path}`).toEqual(none);
        for (const path of [noId(), `/hidden/${h}`]) {
          const r = await b.req("POST", `${path}/restore`, form);
          expect({ status: r.statusCode, body: r.body }, `${person} ${path}`).toEqual(none);
        }
        expect(await logged(person)).toEqual([]);
      }
      const b = await carol();
      const none = await read(b, noId());
      for (const path of ["/hidden/x", `/hidden/${shared}`]) expect(await read(b, path)).toEqual(none);
      for (const seen of ["", "gone"]) expect(textOf((await b.req("POST", `/hidden/${h}/restore`, { seen })).body)).not.toContain("is back");
      expect((await b.req("GET", `/hidden/${h}`, undefined, { "sec-fetch-site": "none", purpose: "prefetch" })).body).not.toContain("Secret title");
      expect([await status(h), await logged(w().carol)]).toEqual(["withheld", []]);
    });

    it("an older second factor goes to the code page and back, and the form is not sent again", async () => {
      const h = await hidden("First");
      const b = await a.browserFor(w().carol, { fresh: false });
      const page = await read(b, `/hidden/${h}`);
      const r = await post(b, page.body, `/hidden/${h}/restore`);
      expect([r.statusCode, r.headers["location"]]).toEqual([303, `/stepup?return_to=${encodeURIComponent(`/hidden/${h}`)}`]);
      expect((await read(b, String(r.headers["location"]))).body).toContain("Confirm it is you before you bring back or delete a hidden note.");
      expect((await read(b, `/hidden/${h}?stepped=1`)).body).toContain("You confirmed it is you. Now choose what to do with this note.");
      expect(await status(h)).toBe("withheld");
    });

    it("when it would come back in another way than the page said, nothing is done and the page is shown again", async () => {
      const h = await hidden("First");
      const b = await carol();
      const page = await read(b, `/hidden/${h}`);
      const newer = await note("Second");
      for (const [i, id] of [h, newer].entries()) await pool().query("update item_versions set item_id = 'it_one', version_number = $2 where id = $1", [id, i + 1]);
      const r = await post(b, page.body, `/hidden/${h}/restore`);
      expect(r.statusCode).toBe(409);
      expect(textOf(r.body)).toMatch(/^\s*Something changed since you opened this page\. Nothing was done\.[\s\S]+As things are now, it comes back as an older version, and the newer one stays the current version\. If it has to wait, this can change: it then comes back as the current version or as an older one\./);
      expect(await status(h)).toBe("withheld");
      expect(textOf((await post(b, r.body, `/hidden/${h}/restore`)).body)).toContain("The note is back as an older version");
      expect(await status(h)).toBe("superseded");
    });

    it("a note of the Company says nothing about people who are not in it", async () => {
      const page = textOf((await read(await a.browserFor(a.admin), `/hidden/${await hidden("First", { scope: org() })}`)).body);
      expect(page).toContain("They can read this note to decide. You see which");
    });

    it("a delete that overtakes the read: no word of the note is sent, and nothing is recorded", async () => {
      const h = await hidden("First");
      const b = await carol();
      const met = overtakeReads(() =>
        pool().query("update item_versions set status = 'erased', body = null, dek_id = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null, approver_handle = null, supersedes = null, erased_at = now(), erase_action_id = 'act_x' where id = $1", [h]),
      );
      try {
        const page = await read(b, `/hidden/${h}`);
        expect([page.status, met.tries()]).toEqual([404, 1]);
        expect(textOf(page.body)).toContain("This note is no longer hidden here");
      } finally {
        met.restore();
      }
      expect(await logged(w().carol)).toEqual([]);
    });
  });

  describe("delete for good", () => {
    const erased = async () => (await pool().query<{ refs: string[][] }>("select refs from audit_records where action = 'version.delete' order by seq")).rows;
    beforeEach(async () => void (await pool().query("truncate actions_in_progress")));
    /** As the keyring holds it: the wraps of the data key of a note. */
    const wraps = async (dek: string) => (await a.e.kr.query("select 1 from item_data_keys where dek_id = $1", [dek])).rowCount;
    const keyOf = async (id: string) => (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id as string;
    const question = async (b: Browser, id: string) => {
      const link = /href="(\/hidden\/[^"]+\/delete)">Delete for good</.exec((await read(b, `/hidden/${id}`)).body)?.[1] as string;
      return read(b, link);
    };

    it("asks first; then the note and its key are gone, a request for it ends, and what was built on it does not change", async () => {
      const h = await asksFinance({ title: "Company <b>" });
      await ask(h);
      const back = await note("Brought back", { scope: org(), on: [h] });
      await event(back, "restore");
      const b = await a.browserFor(a.admin);
      await pool().query("delete from readlog.entries");
      const q = await question(b, h);
      expect([q.status, title(q.body)]).toEqual([200, "Delete a hidden note"]);
      expect(textOf(q.body)).toMatch(/^\s*Delete this note\?\s+The noteCompany &#60;b&#62;\s+Nobody can read it or bring it back after this\. Notes built on it do not change\. Private notes that people wrote with the help of it stay with their writers\. It cannot be undone\.\s+Backups made before now can still hold an encrypted copy, and the key to it for up to 30 days\./);
      expect(q.body).not.toContain("Words of");
      expect(await logged(a.admin)).toContain(`${h} ${org()} read`);
      const key = await keyOf(h);
      expect([await status(h), await wraps(key)]).toEqual(["withheld", 1]);
      const done = await post(b, q.body, `/hidden/${h}/delete`);
      expect([done.statusCode, title(done.body)]).toEqual([200, "Note deleted"]);
      expect([await status(h), await status(back), await wraps(key)]).toEqual(["erased", "published", 0]);
      expect((await pool().query("select 1 from restore_requests")).rowCount).toBe(0);
      expect((await erased()).at(-1)).toEqual({ refs: [["scope", org(), ""], ["version", h, "deleted"]] });
      // Pressed again, and opened again: a steward of its place is told that it is gone.
      for (const r of [await post(b, q.body, `/hidden/${h}/delete`), await b.req("GET", `/hidden/${h}/delete`)]) expect([r.statusCode, textOf(r.body)]).toEqual([404, expect.stringContaining("It is back, or it was deleted.")]);
    });

    it("everybody else gets the page of a random reference, before a code is asked; an older second factor goes to the code page", async () => {
      const h = await hidden("First");
      const shared = await note("Shared");
      for (const person of [w().alice, a.erin, a.hana, a.admin, w().carol]) {
        const b = await a.browserFor(person, { fresh: false });
        await b.req("GET", "/account/factors");
        const none = await read(b, noId());
        for (const id of person === w().carol ? [shared] : [h, shared]) {
          expect(await read(b, `/hidden/${id}/delete`), person).toEqual(none);
          expect((await b.req("POST", `/hidden/${id}/delete`, {})).body, person).toBe(none.body);
        }
      }
      const b = await a.browserFor(w().carol, { fresh: false });
      const r = await post(b, (await question(b, h)).body, `/hidden/${h}/delete`);
      expect([r.statusCode, r.headers["location"]]).toEqual([303, `/stepup?return_to=${encodeURIComponent(`/hidden/${h}`)}`]);
      expect([await status(h), await status(shared)]).toEqual(["withheld", "published"]);
    });

    it("a note whose content does not open can be deleted, and its page says that nobody can repair it after that (TC-CRYPT-047 (c))", async () => {
      const [h, other] = [await hidden("Broken"), await note("Other")];
      const key = await keyOf(h);
      await damage(h);
      const b = await carol();
      expect(textOf((await read(b, `/hidden/${h}`)).body)).toMatch(/You can still delete it for good\.\s+The person who runs Witan may be able to repair it from a backup\. Once you delete it, nobody can\.[\s\S]+Delete this note/);
      const q = await question(b, h);
      expect(q.body).not.toMatch(/Broken|The note</);
      expect(textOf(q.body)).toMatch(/^\s*Delete this note\?\s+Scope.+\s+Written\d.+\s+Hidden\d[\s\S]+It cannot be undone\.\s+The person who runs Witan may be able to repair it from a backup\. Once you delete it, nobody can\.\s+Backups made before now [\s\S]+Dates follow world time/);
      expect(title((await post(b, q.body, `/hidden/${h}/delete`)).body)).toBe("Note deleted");
      expect([await status(h), await wraps(key), await wraps(await keyOf(other))]).toEqual(["erased", 0, 1]);
    });

    it("the key ID of another note, put there after the question or before the last check: nothing is deleted, and the other note still opens (TC-CRYPT-047 (a))", async () => {
      const b = await carol();
      for (const late of [false, true]) {
        const [h, other] = [await hidden("First"), await hidden("Other")];
        const keys = [await keyOf(h), await keyOf(other)] as const;
        const q = await question(b, h);
        const before = (await erased()).length;
        let back: () => Promise<void> = async () => undefined;
        const transition = a.tools.transition as unknown as { pool: { connect: () => Promise<unknown> } };
        const connect = transition.pool.connect;
        // `late`: the checks of the form have passed, and the change is about to lock the row.
        if (late) transition.pool.connect = async function (this: unknown, ...x: unknown[]) {
          transition.pool.connect = connect;
          back = await swapKey(h, other);
          return (connect as (...y: unknown[]) => Promise<unknown>).apply(transition.pool, x);
        } as typeof connect;
        else back = await swapKey(h, other);
        let r;
        try {
          r = await post(b, q.body, `/hidden/${h}/delete`);
        } finally {
          transition.pool.connect = connect;
        }
        expect(r.body, String(late)).toBe((await read(b, noId())).body);
        expect([await status(h), await wraps(keys[0]), await wraps(keys[1]), (await erased()).length], String(late)).toEqual(["withheld", 1, 1, before]);
        await back();
        expect((await read(b, `/hidden/${other}`)).body).toContain("Words of Other");
      }
    });

    it("while the keys cannot be read nothing is deleted", async () => {
      const h = await hidden("First");
      const b = await carol();
      const q = await question(b, h);
      const ring = a.tools.ring as unknown as { getDataKeys: unknown };
      const getDataKeys = ring.getDataKeys;
      ring.getDataKeys = async () => Promise.reject(new Error("no keyring"));
      try {
        const r = await post(b, q.body, `/hidden/${h}/delete`);
        expect([r.statusCode, textOf(r.body)]).toEqual([503, expect.stringContaining("Open the note again. If it is still hidden, you can try once more.")]);
      } finally {
        ring.getDataKeys = getDataKeys;
      }
      expect(await status(h)).toBe("withheld");
    });
  });

  describe("a request", () => {
    it("is offered without a title; its page shows the note, and both answers get the same page", async () => {
      const source = await hidden("Finance source");
      const [one, two] = [await asksFinance({ source, title: "Note one" }), await asksFinance({ source, title: "Note two" })];
      for (const id of [one, two]) expect(textOf((await ask(id)).body)).toMatch(
          /^\s*Your request was sentThe note stays hidden until everybody who has to agree has done so\.[\s\S]+When the note is back, it is no longer under Hidden notes\. It is then the current version or an older one, depending on how things are at that moment\.[\s\S]+You may be one of them: if you are a steward of another place too, look under Approvals\./,
        );
      const b = await carol();
      for (const list of ["/approvals", "/restore-requests"]) {
        const body = (await read(b, list)).body;
        expect(textOf(body)).toMatch(/Requests to bring back a note[\s\S]+A note for .+, built on content of .+, asked for on \d+ [A-Z][a-z]+\s[\s\S]+Dates follow world time \(UTC\)/);
        for (const id of [one, two]) expect(body).toContain(await requestOf(id));
        expect(body).not.toMatch(/Note one|Note two|Finance source/);
      }
      const queue = (await read(b, "/approvals")).body;
      for (const s of ["Waiting for you: 2", '0 to approve, <a href="#restore">2 requests to bring back a note</a>.']) expect(queue).toContain(s);
      expect(textOf((await read(b, "/brain")).body)).toMatch(/Waiting for you\D*2\D/);
      expect(await logged(w().carol)).toEqual([]);
      const path = await requestOf(one);
      const page = await read(b, path);
      expect([page.status, title(page.body)]).toEqual([200, "Request to bring back a note"]);
      const text = textOf(page.body);
      expect(text).toMatch(/Allow this note in .+ again\?[\s\S]+It was built on content of .+, so a steward of .+ is asked\.[\s\S]+Words of Note one[\s\S]+that is removed or that you cannot read\. Its content is not shown\.[\s\S]+Allow it in /);
      expect(text).not.toMatch(/It can go further|it can go further|You wrote this|not in this list/);
      expect(await logged(w().carol)).toEqual([`${one} ${org()} request`, `${source} ${fin()} request`].sort());
      const yes = await post(b, page.body, `${path}/confirm`);
      const no = await post(b, (await read(b, await requestOf(two))).body, `${await requestOf(two)}/refuse`);
      expect([yes.statusCode, title(yes.body)]).toEqual([200, "Answer recorded"]);
      expect(no.body).toBe(yes.body);
      expect([await status(one), await status(two)]).toEqual(["published", "withheld"]);
      // Answered: a random reference.
      expect((await post(b, page.body, `${path}/confirm`)).body).toBe((await read(b, noRequest)).body);
    });

    /** The number of requests for this person: on the list, on Approvals and on Home, which has none at 0. */
    const numbers = async (b: Browser) => {
      const n = [/Requests to bring back a note: (\d+)/.exec((await read(b, "/restore-requests")).body), /Waiting for you: (\d+)/.exec((await read(b, "/approvals")).body), /Waiting for you\D*(\d+)/.exec(textOf((await read(b, "/brain")).body))];
      return n.map((m) => Number(m?.[1]));
    };

    it("is offered only to who may read every place that the note draws on; reading it records the sources that nobody is asked for too", async () => {
      const [gone, open] = [await hidden("Finance source"), await note("People source", { scope: w().scopes.other })];
      const h = await hidden("Company note", { scope: org(), on: [gone, open] });
      await ask(h);
      const b = await carol();
      expect(await numbers(b)).toEqual([0, 0, 0]);
      await join(w().carol, "G-hr");
      try {
        expect(await numbers(b)).toEqual([1, 1, 1]);
        expect((await read(b, "/approvals")).body).toContain('<a href="#restore">1 request to bring back a note</a>.');
        expect((await read(b, await requestOf(h))).status).toBe(200);
        expect(await logged(w().carol)).toEqual([`${h} ${org()} request`, `${gone} ${fin()} request`, `${open} ${w().scopes.other} request`].sort());
      } finally {
        await leave(w().carol, "G-hr");
      }
    });

    it("that nobody has to answer any more is in no list and no number; the next press brings the note back", async () => {
      const middle = await hidden("Middle", { scope: org(), on: [await hidden("Finance source")] });
      const h = await hidden("Newer", { scope: org(), on: [middle] });
      for (const id of [middle, h]) await ask(id);
      const b = await carol();
      expect(await numbers(b)).toEqual([2, 2, 2]);
      const path = await requestOf(h);
      const first = await requestOf(middle);
      await post(b, (await read(b, first)).body, `${first}/confirm`);
      expect([await status(middle), await status(h)]).toEqual(["published", "withheld"]);
      expect(await numbers(b)).toEqual([0, 0, 0]);
      expect(await read(b, path)).toEqual(await read(b, noRequest));
      expect(textOf((await ask(h)).body)).toContain("The note is back");
      expect(await status(h)).toBe("published");
    });

    it.each([
      [21, "1 more source recorded in Finance is not in this list. If you allow the note, your answer counts for every source, also for this one."],
      [23, "3 more sources recorded in Finance are not in this list. If you allow the note, your answer counts for every source, also for these."],
    ])("%i sources of one place: 20 are shown, and a line says how many are not", async (n, line) => {
      const on: string[] = [];
      for (let i = 0; i < n; i++) on.push(await hidden(`Source ${i}`));
      const h = await hidden("Company note", { scope: org(), on });
      await ask(h);
      const text = textOf((await read(await carol(), await requestOf(h))).body);
      expect(text.match(/A source recorded in /g)).toHaveLength(20);
      expect(text).toContain(line);
      expect(text.indexOf(line)).toBeGreaterThan(text.lastIndexOf("A source recorded in "));
    });

    it("who wrote the note reads that nobody else reviews it, and has read it", async () => {
      const h = await asksFinance({ writer: w().carol });
      await ask(h);
      const page = await read(await carol(), await requestOf(h));
      expect(page.body).toContain("You wrote this. No one else will review it.");
      expect(await logged(w().carol)).toContain(`${h} ${org()} read`);
    });

    it("the page of the note says that it was asked for, and is the same while it waits, after a refusal, and when nobody can agree", async () => {
      const [waiting, refused] = [await asksFinance(), await asksFinance()];
      const source = await hidden("Finance source");
      const impossible = await asksFinance({ source });
      await pool().query("insert into version_sources (version_id, source_version_id, recorded_scope_id, kind) select version_id, 'v_unknown', recorded_scope_id, kind from version_sources where version_id = $1", [impossible]);
      for (const id of [waiting, refused, impossible]) await ask(id);
      const b = await carol();
      const path = await requestOf(refused);
      await post(b, (await read(b, path)).body, `${path}/refuse`);
      const admin = await a.browserFor(a.admin);
      const same = async (id: string) => (await read(admin, `/hidden/${id}`)).body.replaceAll(id, "ID").replace(/name="csrf" value="[^"]+"/g, "");
      const page = await same(waiting);
      expect(textOf(page)).toMatch(/A steward asked for this note on .+\. It is still hidden\. Witan does not say why\. If you are a steward of another place too, look under Approvals: your own answer may be needed\.\s+You can ask again\. Who has to agree can change, so asking again can help\. Or have a new note written about this\.\s/);
      expect(await same(refused)).toBe(page);
      expect(await same(impossible)).toBe(page);
    });

    it("everybody else gets the page of a random reference, for the page and both forms, before a code is asked", async () => {
      const h = await asksFinance();
      await ask(h);
      const path = await requestOf(h);
      for (const person of [w().alice, a.erin, a.hana, a.admin]) {
        const b = await a.browserFor(person, { fresh: false });
        await b.req("GET", "/account/factors");
        const none = await read(b, noRequest);
        expect(none.status).toBe(404);
        expect(await read(b, path), person).toEqual(none);
        for (const form of ["confirm", "refuse"]) expect((await b.req("POST", `${path}/${form}`, { seen: "x" })).body, person).toBe(none.body);
        expect((await read(b, "/restore-requests")).body).toContain("Nothing is waiting for you.");
      }
      expect(await status(h)).toBe("withheld");
    });

    it("a yes needs a new second factor and the same set of sources as on the page; a no needs neither", async () => {
      const source = await hidden("Finance source");
      const h = await asksFinance({ source });
      await ask(h);
      const path = await requestOf(h);
      const old = await a.browserFor(w().carol, { fresh: false });
      const page = await read(old, path);
      const r = await post(old, page.body, `${path}/confirm`);
      expect([r.statusCode, r.headers["location"]]).toEqual([303, `/stepup?return_to=${encodeURIComponent(path)}`]);
      expect((await read(old, String(r.headers["location"]))).body).toContain("Confirm it is you before you allow this note again.");
      const b = await carol();
      const shown = await read(b, path);
      const stale = await post(b, shown.body, `${path}/confirm`, { seen: "0".repeat(64) });
      expect(stale.statusCode).toBe(409);
      expect(textOf(stale.body)).toMatch(/^\s*Something changed since you opened this page\. Your answer was not recorded\./);
      expect(await status(h)).toBe("withheld");
      expect(title((await post(old, page.body, `${path}/refuse`)).body)).toBe("Answer recorded");
    });
  });

  describe("a note that does not open", () => {
    it("with a changed content: a row without its title, and a page that says who may repair it; it cannot come back, and nothing is recorded", async () => {
      const [h, other] = [await hidden("Broken"), await hidden("Other")];
      const b = await carol();
      const before = (await read(b, `/hidden/${h}`)).body;
      await pool().query("delete from readlog.entries");
      await damage(h);
      const list = await read(b, "/hidden");
      expect(list.body).toContain(`<a href="/hidden/${h}">A note that cannot be shown now</a>`);
      expect(list.body).toContain("Other");
      expect(await alerts()).toEqual([expect.stringMatching(/^item_/)]);
      const page = await read(b, `/hidden/${h}`);
      expect(textOf(page.body)).toMatch(/^\s*This note cannot be shown now\s+So it cannot be brought back here\. Tell the person who runs Witan\./);
      expect(page.body).not.toMatch(/Broken|Bring it back|Content/);
      expect(textOf((await post(b, before, `/hidden/${h}/restore`)).body)).toContain("This note cannot be shown now");
      expect(await logged(w().carol)).toEqual([`${other} ${fin()} listed`]);
      expect(await status(h)).toBe("withheld");
    });

    it("with the key ID of another note: no row, and the page of a random reference", async () => {
      const [h, other] = [await hidden("Broken"), await hidden("Other")];
      const b = await carol();
      const before = (await read(b, `/hidden/${h}`)).body;
      const back = await swapKey(h, other);
      expect((await read(b, "/hidden")).body).not.toContain(h);
      const none = (await read(b, noId())).body;
      expect((await read(b, `/hidden/${h}`)).body).toBe(none);
      expect((await post(b, before, `/hidden/${h}/restore`)).body).toBe(none);
      expect(await alerts()).not.toEqual([]);
      await back();
      expect((await read(b, `/hidden/${other}`)).body).toContain("Words of Other");
    });

    it("a request for it gets the page of a random reference, for both answers too, and stays open", async () => {
      const h = await asksFinance();
      await ask(h);
      const path = await requestOf(h);
      const b = await carol();
      const before = (await read(b, path)).body;
      await damage(h);
      const none = (await read(b, noRequest)).body;
      expect((await read(b, path)).body).toBe(none);
      for (const form of ["confirm", "refuse"]) expect((await post(b, before, `${path}/${form}`)).body).toBe(none);
      expect((await pool().query("select open from restore_requests where version_id = $1", [h])).rows).toEqual([{ open: true }]);
    });

    it("while the keys cannot be read the whole answer is unavailable: no row is left out", async () => {
      const h = await hidden("First");
      const b = await carol();
      const ring = a.tools.ring as unknown as { getDataKeys: unknown };
      const getDataKeys = ring.getDataKeys;
      ring.getDataKeys = async () => Promise.reject(new Error("no keyring"));
      try {
        for (const path of ["/hidden", `/hidden/${h}`]) expect(await read(b, path), path).toMatchObject({ status: 503, body: expect.stringContaining("Try again in a few minutes.") });
      } finally {
        ring.getDataKeys = getDataKeys;
      }
      expect(await alerts()).toEqual([]);
    });
  });
});
