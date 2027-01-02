// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { formFields, overtakeReads, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import type { Browser } from "../helpers/factors.js";

// The page that confirms the delete of a shared note (REQ-TOOL-902, REQ-WRT-027, REQ-SEC-038, 040). The change itself is in `test/items/withhold.test.ts`, and what
// `brain_delete` answers in `test/tools/delete.test.ts`.
describe("the delete page", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
    await addGrant(pool(), "ag-all", { selector: "groups", actions: ["delete"], effect: "allow" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    await pool().query("truncate actions_in_progress");
    a.logs.length = 0;
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const fin = () => w().scopes.fin;
  const status = async (id: string) => (await a.stateOf(id)).status;
  const shared = (title: string, o: { scope?: string; writer?: string; status?: "published" | "superseded"; supersedes?: string; content?: string; agent?: { clientId: string; level: string; name: string } } = {}) =>
    a.e.put({ scope: o.scope ?? fin(), kind: "group", status: o.status ?? "published", writer: o.writer ?? w().alice, title, content: o.content ?? `Words of ${title}`, ...(o.supersedes ? { supersedes: o.supersedes } : {}), ...(o.agent ? { agent: o.agent } : {}) });
  const builtOn = (id: string, source: string) => a.e.builtOn(id, source);
  /** The path of a link that the person's agent asked for. */
  const link = async (id: string, person = w().carol, agent = "ag-all"): Promise<string> => {
    const out = await a.e.call("brain_delete", { item_id: id }, { person, agent });
    expect(out.isError, JSON.stringify(out.structured)).toBe(false);
    return new URL(String(out.structured.confirmation_url)).pathname;
  };
  const randomLink = () => `/confirm/${mintId(ID_PREFIXES.deleteLink)}`;
  const read = async (b: Browser, path: string) => {
    const r = await b.req("GET", path);
    return { status: r.statusCode, body: r.body };
  };
  const press = async (b: Browser, path: string, shown: string) => b.req("POST", path.split("?")[0] as string, formFields(shown, path.split("?")[0] as string));
  /** The text of the box, a line per heading, row and paragraph. */
  const box = (body: string) =>
    [...(body.split('class="notice consequences"')[1] ?? "").split("</section>")[0]!.matchAll(/<(li|p|h3)>(.*?)<\/\1>/gs)].map((m) => `${m[1] === "h3" ? "# " : ""}${(m[2] as string).replace(/<[^>]+>/g, "")}`);
  const title = (body: string) => /<title>(.*?) - Witan<\/title>/.exec(body)?.[1];
  const reads = async (person: string) => (await pool().query("select 1 from readlog.entries where person_handle = $1", [person])).rowCount;
  const HIDDEN_LINE = "Shared and waiting notes that you cannot see, and notes built on them, are hidden or go back too, if they were built on this one. Witan shows this line every time, whether there are any or not.";

  const STAYS_LINE = "Private notes that people wrote with the help of this note: they stay with their writers. Also notes by people who saw only its title and nothing that was built on it. Witan shows this line every time, whether there are any or not.";

  it("shows the note, who asked, and what a delete does; the confirm deletes it for good and the link is used up", async () => {
    const v = await shared("The wrong <policy>", { content: "Wrong text", agent: { clientId: "ag-all", level: "A3", name: "Writer app" } });
    const d = await builtOn(await shared("Built on it", { writer: w().carol }), v);
    const path = await link(v);
    expect(path).toMatch(/^\/confirm\/c_[0-9a-hjkmnp-tv-z]{26}$/);
    expect(await status(v)).toBe("published");
    const carol = await a.browserFor(w().carol);
    const page = await read(carol, path);
    expect(page.status).toBe(200);
    expect(title(page.body)).toBe("Delete a note");
    for (const s of ["<h1>Delete this note?</h1>", "The wrong &#60;policy&#62;", "Wrong text", "<dt>Version</dt><dd>Current</dd>", "<dt>Asked through</dt>", "Delete for good</button>", `href="/brain/notes/${v}">Keep the note</a>`, "It cannot be undone.</strong> This can take a moment."]) expect(page.body).toContain(s);
    expect(box(page.body)).toEqual([
      "Nothing is deleted yet. If you did not want this, close this page.",
      "# Gone for good",
      expect.stringMatching(/^This note, for every member of .+\. Nobody can read it or find it again, and nobody can bring it back\.$/),
      "# Hidden or sent back, not deleted",
      "1 shared note that you can read was built on this one. It will be hidden until a steward brings it back.",
      HIDDEN_LINE,
      "# What stays",
      "Backups made before now can still hold an encrypted copy, and the key to it for up to 30 days.",
      STAYS_LINE,
      "Copies outside Witan, for example in a chat with an AI app.",
      "Witan does not tell anyone. If people use this note, tell them yourself.",
    ]);
    // Who asks, and from which place, is said before a word of the note, and every fact before the button (REQ-TOOL-902, REQ-WRT-021).
    const order = ["You are asked to delete this version of a note from <strong><bdi>", "<dt>Asked through</dt>", "<dt>The note</dt>", "The wrong &#60;policy&#62;", "<dt>Scope</dt>", "<dt>Agent status now</dt>", "<dt>Agent</dt>", '<pre class="content written">Wrong text</pre>', "Delete for good</button>"].map((s) => page.body.indexOf(s));
    expect(order.every((at, i) => at > (order[i - 1] ?? 0)), String(order)).toBe(true);
    // The page is a read: it is recorded before it is sent (REQ-SEC-070 item 5).
    expect((await pool().query("select version_id from readlog.entries where person_handle = $1", [w().carol])).rows).toEqual([{ version_id: v }]);
    expect((await pool().query("select link_hash from delete_links")).rows).toEqual([{ link_hash: createHash("sha256").update(path.split("/")[2] as string).digest() }]);

    const done = await press(carol, path, page.body);
    expect(done.statusCode).toBe(200);
    expect(title(done.body)).toBe("Note deleted");
    expect(done.body).toContain("<h1>The note is deleted</h1><p>Nobody can read it any more, and it cannot be brought back. Any shared or waiting notes that were built on it went back to their writers, or are hidden until a steward brings them back.</p>");
    expect(done.body).not.toContain("still clearing");
    expect([await status(v), await status(d)]).toEqual(["erased", "withheld"]);
    const again = await read(carol, path);
    expect(again.status).toBe(404);
    expect(again.body).toContain("If you already deleted the note, you are done.");
    expect((await press(carol, path, page.body)).body).toBe(again.body);
  });

  it("a link that does not work gets one page for every reason: random, another person's, expired, ended, or asked for by an agent that may not delete the note any more; nothing is read or used up", async () => {
    const v = await shared("Root");
    const [carol, hana, alice] = [await a.browserFor(w().carol), await a.browserFor(a.hana), await a.browserFor(w().alice)];
    const none = await read(carol, randomLink());
    expect([none.status, title(none.body)]).toEqual([404, "Link does not work"]);
    expect(none.body).toContain("works once, for a limited time, and only for the person who asked for it");
    expect(none.body).not.toMatch(/\d+ (?:hour|minute)/);
    const path = await link(v);
    const good = (await read(carol, path)).body;
    const [before, digest] = [await reads(w().carol), formFields(good, path)["seen"] as string];
    const refused = async (b: Browser, p: string) => {
      expect(await read(b, p)).toEqual(none);
      await b.req("GET", "/account/factors"); // the anti-forgery token
      expect((await b.req("POST", p, { seen: digest })).body).toBe(none.body);
    };
    for (const b of [hana, alice]) await refused(b, path);
    for (const p of [randomLink(), "/confirm/x", `/confirm/${v}`]) await refused(carol, p);
    // The agent that asked needs its grants when the link is opened and when it is confirmed (REQ-AUTHZ-042). It works again when they come back.
    const agent = "ag-asks";
    const standing: Parameters<typeof addGrant>[2] = { selector: "groups", actions: ["read", "delete"], effect: "allow" };
    await addAgent(pool(), w().orgId, agent, "approved");
    await addGrant(pool(), agent, standing);
    const theirs = await link(v, w().carol, agent);
    const sql = (q: string) => () => pool().query(q, [agent]);
    const undeny = sql("delete from agent_grants where client_id = $1 and effect = 'deny'");
    const allowGone = sql("delete from agent_grants where client_id = $1 and selector = 'groups'");
    const deny = (action: string) => () => addGrant(pool(), agent, { selector: "scope", scopeId: fin(), actions: [action], effect: "deny" });
    for (const [what, away, back] of [
      ["blocked", sql("update agents set status = 'blocked', return_status = 'approved' where client_id = $1"), sql("update agents set status = 'approved', return_status = null where client_id = $1")],
      ["set back to New", sql("update agents set status = 'new' where client_id = $1"), sql("update agents set status = 'approved' where client_id = $1")],
      ["a deny on the place", deny("delete"), undeny],
      ["a deny of reading there", deny("read"), undeny],
      ["the allow taken away", allowGone, () => addGrant(pool(), agent, standing)],
    ] as const) {
      await away();
      expect(await read(carol, theirs), `${what}, before opening`).toEqual(none);
      await back();
      const shown = await read(carol, theirs);
      expect(shown.status, `${what}, undone`).toBe(200);
      await away();
      expect((await press(carol, theirs, shown.body)).body, `${what}, between page and confirm`).toBe(none.body);
      await back();
      expect(await status(v)).toBe("published");
    }
    expect((await read(carol, theirs)).status, "nothing used the link up").toBe(200);
    // The six pages that opened are reads; the refused ones are not.
    expect(await reads(w().carol)).toBe((before ?? 0) + 6);
    expect([await reads(a.hana), await reads(w().alice)]).toEqual([0, 0]);
    // Another steward of the same place, who may delete the note with a link of their own.
    await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [fin(), a.erin]);
    try {
      await refused(await a.browserFor(a.erin), path);
      expect((await read(await a.browserFor(a.erin), await link(v, a.erin))).status).toBe(200);
      await pool().query("delete from delete_links where person_handle = $1", [a.erin]);
    } finally {
      await pool().query("delete from scope_stewards where person_id = (select id from persons where person_handle = $1)", [a.erin]);
    }
    expect((await pool().query("select 1 from delete_links")).rowCount).toBe(2);
    expect((await read(carol, path)).status).toBe(200);
    // One hour, to the second.
    await pool().query("update delete_links set created_at = created_at - interval '1 hour', expires_at = expires_at - interval '1 hour'");
    await refused(carol, path);
    const ended = await link(v);
    await pool().query("update item_versions set status = 'superseded' where id = $1", [v]);
    await refused(carol, ended);
    expect(await status(v)).toBe("superseded");
  });

  it("a page the browser fetches on its own gets the same answer as a random link and opens nothing; the link still works", async () => {
    const path = await link(await shared("Root"));
    const carol = await a.browserFor(w().carol);
    for (const headers of [{ "sec-purpose": "prefetch" }, { "sec-purpose": "prefetch;prerender" }, { purpose: "prefetch" }, { "sec-fetch-dest": "empty" }] as Record<string, string>[]) {
      const fetched = async (url: string) => {
        const r = await a.app.inject({ method: "GET", url, headers: { ...headers, cookie: [...carol.jar].map(([k, v]) => `${k}=${v}`).join("; ") } });
        return { status: r.statusCode, body: r.body };
      };
      const mine = await fetched(path);
      expect([mine.status, title(mine.body)]).toEqual([403, "Not opened"]);
      expect(await fetched(randomLink())).toEqual(mine);
    }
    expect(await reads(w().carol)).toBe(0);
    expect((await read(carol, path)).status).toBe(200);
  });

  it("counts only what the steward may see and reach; one that they cannot see changes no byte of the page and does not stop the confirm", async () => {
    const v1 = await shared("Version one", { status: "superseded" });
    const v = await shared("Version two", { status: "superseded", supersedes: v1 });
    const current = await builtOn(await shared("Version three", { supersedes: v }), v);
    for (const [id, n] of [[v, 2], [current, 3], [v1, 1]] as const) await pool().query("update item_versions set item_id = (select item_id from item_versions where id = $1), version_number = $3 where id = $2", [v, id, n]);
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    const page = await read(carol, path);
    expect(page.body).toContain("<dt>Version</dt><dd>Older version</dd>");
    const rows = box(page.body);
    expect(rows).toContain("An earlier version of this note. People can still read it, but it does not become the current one. If it must go too, ask your AI app to delete that version as well.");
    expect(rows).toContain("1 shared note that you can read was built on this one. It will be hidden until a steward brings it back. It is the current version of this note, so people will no longer find this note in a search.");

    const unseen = await builtOn(await shared("In People", { scope: w().scopes.other, writer: a.hana }), v);
    const behind = await builtOn(await shared("Behind it"), unseen);
    await builtOn(await a.e.put({ scope: w().scopes.priv.alice, kind: "private", writer: w().alice, title: "A draft", content: "c" }), v);
    expect(await read(carol, path)).toEqual(page);
    expect((await press(carol, path, page.body)).statusCode).toBe(200);
    for (const id of [current, unseen, behind]) expect(await status(id)).toBe("withheld");
    expect(await status(v1)).toBe("superseded");
  });

  it("the earlier version is only named when it stays readable: not a hidden one, and not the writer's private draft; the days are those of the setting", async () => {
    const draft = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", status: "superseded", writer: w().alice, title: "Alice's draft", content: "c" });
    const hidden = await shared("Hidden before");
    await pool().query("update item_versions set status = 'withheld' where id = $1", [hidden]);
    const carol = await a.browserFor(w().carol);
    for (const before of [draft, hidden]) {
      const page = await read(carol, await link(await shared("Published", { supersedes: before })));
      expect(page.status).toBe(200);
      expect(page.body).not.toContain("An earlier version");
      expect(page.body).not.toContain("Alice's draft");
    }
    const { cfg } = a.e.k.db;
    const days = cfg.erasureBoundDays;
    const path = await link(await shared("Root"));
    try {
      for (const [n, words] of [[7, "7 days"], [1, "1 day"]] as const) {
        cfg.erasureBoundDays = n;
        expect(box((await read(carol, path)).body)).toContain(`Backups made before now can still hold an encrypted copy, and the key to it for up to ${words}.`);
      }
    } finally {
      cfg.erasureBoundDays = days;
    }
  });

  it("says each number in its own words", async () => {
    const v = await shared("Root");
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    const middle = async () => box((await read(carol, path)).body).slice(4, -6);
    expect(await middle()).toEqual(["No shared or waiting note that you can read was built on this one."]);
    await builtOn(await a.proposal(), v);
    expect(await middle()).toEqual(["1 note that you can read and that waits for approval goes back to its writer."]);
    await builtOn(await a.proposal(), v);
    for (const t of ["One", "Two"]) await builtOn(await shared(t), v);
    expect(await middle()).toEqual([
      "2 shared notes that you can read were built on this one. They will be hidden until a steward brings them back.",
      "2 notes that you can read and that wait for approval go back to their writers.",
    ]);
  });

  it("a visible note that came since asks again, with the reason in focus and the new number; a waiting one does not", async () => {
    const v = await shared("Root");
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    const old = (await read(carol, path)).body;
    const d = await builtOn(await shared("New"), v);
    const asked = await press(carol, path, old);
    expect([asked.statusCode, title(asked.body)]).toEqual([409, "Delete a note"]);
    expect(asked.body).toMatch(/<div tabindex="-1" autofocus><p class="warning" role="status"><strong>The notes that this delete affects have changed since you opened this page\.<\/strong> Nothing was deleted\./);
    expect(box(asked.body)[4]).toContain("1 shared note that you can read");
    expect([await status(v), await status(d)]).toEqual(["published", "published"]);
    const waiting = await builtOn(await a.proposal(), v);
    expect((await press(carol, path, asked.body)).body).toContain("The note is deleted");
    expect([await status(v), await status(d), await status(waiting)]).toEqual(["erased", "withheld", "private"]);
  });

  it("a stale session goes to step-up and back, and nothing is deleted before the button is pressed again; without the page's own token nothing happens", async () => {
    const v = await shared("Root");
    const path = await link(v);
    const carol = await a.browserFor(w().carol, { fresh: false });
    const page = (await read(carol, path)).body;
    expect((await carol.req("POST", path, { ...formFields(page, path), csrf: "x" })).statusCode).toBe(403);
    const r = await press(carol, path, page);
    expect([r.statusCode, r.headers["location"]]).toEqual([303, `/stepup?return_to=${encodeURIComponent(path)}`]);
    const stepup = (await carol.req("GET", String(r.headers["location"]))).body;
    expect(stepup).toContain("Confirm it is you before you delete.");
    expect(stepup).toContain(`<input type="hidden" name="return_to" value="${path}">`);
    expect((await read(carol, `${path}?stepped=1`)).body).toMatch(/autofocus><p class="success" role="status">You confirmed it is you\. Now choose Delete for good, or keep the note\./);
    expect(await status(v)).toBe("published");
    const nobody = await a.app.inject({ method: "GET", url: path });
    expect([nobody.statusCode, nobody.headers["location"]]).toEqual([302, `/signin?return_to=${encodeURIComponent(path)}`]);
  });

  it("a steward who lost the role, or the place in the group, since the page opened cannot confirm", async () => {
    const pid = (await pool().query("select id from persons where person_handle = $1", [w().carol])).rows[0].id;
    for (const [take, give] of [
      ["delete from scope_stewards where person_id = $1 and scope_id = $2", "insert into scope_stewards (person_id, scope_id) values ($1, $2)"],
      ["delete from group_members where person_id = $1 and group_id = md5('G-fin')::uuid and $2 <> ''", "insert into group_members (person_id, group_id) select $1, md5('G-fin')::uuid where $2 <> ''"],
    ] as const) {
      const v = await shared("Root");
      const path = await link(v);
      const carol = await a.browserFor(w().carol);
      const page = (await read(carol, path)).body;
      await pool().query(take, [pid, fin()]);
      try {
        const r = await press(carol, path, page);
        expect(r.statusCode).toBe(404);
        expect(r.body).toContain("This link does not work");
      } finally {
        await pool().query(give, [pid, fin()]);
      }
      expect(await status(v)).toBe("published");
    }
  });

  it("a note of a blocked agent, and of a writer who left, can be deleted; the page says what the agent's status and level are now", async () => {
    await addAgent(pool(), w().orgId, "ag-bad", "approved");
    const bad = await shared("Another one", { agent: { clientId: "ag-bad", level: "A1", name: "Bad app" } });
    const [steward, its] = [await a.browserFor(w().carol), await link(bad)];
    for (const [change, status, warning] of [
      ["status = 'approved'", "approved", null],
      ["status = 'new'", "new, never approved", "no admin has ever approved the agent that wrote this"],
      ["status = 'new', reset_at = now()", "new since it was reset", "has not been approved since it was reset"],
      ["status = 'blocked', return_status = 'approved'", "blocked", "The agent that wrote this is blocked. You can still delete the note."],
    ] as const) {
      await pool().query(`update agents set ${change} where client_id = 'ag-bad'`);
      const { body } = await read(steward, its);
      expect(body).toContain(`<dt>Agent status now</dt><dd>${status}</dd>`);
      expect(body).toMatch(/<dt>Agent level when it wrote this<\/dt><dd>A1.*?<\/dd>\n<dt>Agent level now<\/dt><dd>A/);
      expect(body.includes('<p class="warning" role="note">')).toBe(warning !== null);
      if (warning !== null) expect(body).toContain(warning);
    }
    const v = await shared("Bad note", { writer: w().dan, agent: { clientId: "ag-bad", level: "A4", name: "Bad app" } });
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    expect((await press(carol, path, (await read(carol, path)).body)).body).toContain("The note is deleted");
    expect(await status(v)).toBe("erased");
  });

  it("a note that cannot be opened has no button and says whom to tell", async () => {
    const v = await shared("Root");
    await pool().query("update item_versions set body = '\\x00' where id = $1", [v]);
    const page = await read(await a.browserFor(w().carol), await link(v));
    expect(page.body).toContain("<h1>This note cannot be deleted here</h1>");
    expect(title(page.body)).toBe("Note cannot be deleted");
    expect(page.body).toContain("It cannot be shown now. Tell the person who runs Witan.");
    expect(page.body).not.toContain("Delete for good");
    expect(await status(v)).toBe("published");
  });

  it("a change that overtakes the page is met with one more try, on a connection of its own, and nothing of the first is recorded; a second change ends it", async () => {
    const v = await shared("Root");
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    const touch = () => pool().query(`begin; select 1 from item_versions where id = '${v}' for update; update item_versions set status = status where id = '${v}'; commit`);
    const end = async () => {
      await touch();
      await pool().query("update page_sessions set revoked_at = now() where person_id = (select id from persons where person_handle = $1)", [w().carol]);
    };
    const page = (await read(carol, path)).body;
    const old = page.replace(/name="seen" value="[0-9a-f]{64}"/, `name="seen" value="${"0".repeat(64)}"`);
    const open = () => carol.req("GET", path);
    const confirm = () => press(carol, path, old); // of a page that says something else: nothing is deleted, and the page comes again
    const app = a.e.k.db.app;
    const { context } = a.tools;
    for (const [send, ok, before] of [[open, 200, 0], [confirm, 409, 1]] as const) {
      for (const [change, times, answer, recorded] of [[touch, 1, ok, 1], [touch, 2, 503, 0], [end, 1, 302, 0]] as const) {
        await pool().query("delete from readlog.entries");
        const held: number[] = [];
        context.wrapPdp = (pdp) => ({ ...pdp, health: async () => (held.push(app.totalCount - app.idleCount), pdp.health()) });
        const o = overtakeReads(change, times);
        try {
          const res = await send();
          const at = `${res.statusCode} after ${times}`;
          expect([res.statusCode, res.body.includes("Words of Root"), await reads(w().carol)], at).toEqual([answer, recorded === 1, recorded]);
          expect(held, at).toEqual(Array.from({ length: before + (change === end ? 1 : 2) }, () => 1));
        } finally {
          o.restore();
          delete context.wrapPdp;
          await pool().query("update page_sessions set revoked_at = null where person_id = (select id from persons where person_handle = $1)", [w().carol]);
        }
      }
    }
    expect(await status(v)).toBe("published");
    expect((await press(carol, path, page)).statusCode, "the link still works").toBe(200);
  });

  it("as many confirms at once as the server has connections are all answered", async () => {
    const path = await link(await shared("Root"));
    const carol = await a.browserFor(w().carol);
    const old = (await read(carol, path)).body.replace(/name="seen" value="[0-9a-f]{64}"/, `name="seen" value="${"0".repeat(64)}"`);
    const size = a.e.k.db.app.options.max ?? 10;
    const { context } = a.tools;
    let holding = 0;
    let full!: () => void;
    const all = new Promise<void>((r) => (full = r));
    context.wrapPdp = (pdp) => ({ ...pdp, health: async () => (++holding === size && full(), await all, pdp.health()) });
    try {
      const answers = await Promise.all(Array.from({ length: size + 2 }, () => press(carol, path, old)));
      expect(answers.map((r) => r.statusCode)).toEqual(answers.map(() => 409));
    } finally {
      delete context.wrapPdp;
    }
  });

  it("a delete that fails says to open the link again, whatever the cause, and one whose last step is left says that Witan goes on", async () => {
    const v = await shared("Root");
    const path = await link(v);
    const carol = await a.browserFor(w().carol);
    const page = (await read(carol, path)).body;
    a.e.transitionStep.current = async () => Promise.reject(new Error("fault"));
    const failed = await press(carol, path, page);
    a.e.transitionStep.current = undefined;
    expect([failed.statusCode, title(failed.body)]).toEqual([503, "Not finished"]);
    expect(failed.body).toContain("Open the link again. If you see the note, it was not deleted, and you can try once more.");
    expect(failed.body).toContain("If you see this page again, tell the person who runs Witan. More tries may not help.");
    expect(await status(v)).toBe("published");
    await a.e.kr.query("alter table erasure_log rename to erasure_log_away");
    try {
      const done = await press(carol, path, page);
      expect(done.body).toContain("Witan is still clearing the last of it and keeps trying by itself. You do not have to do anything.");
      expect(await status(v)).toBe("erased");
    } finally {
      await a.e.kr.query("alter table erasure_log_away rename to erasure_log");
    }
  });
});
