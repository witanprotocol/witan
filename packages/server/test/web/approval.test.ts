// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { randomBytes, randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { PersonHandle } from "../../src/directory/types.js";
import type { Browser } from "../helpers/factors.js";
import { formFields, overtakeReads, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { createTestAccount } from "../helpers/accounts.js";
import { addGrant } from "../helpers/authz.js";
import { CSRF_COOKIE } from "../../src/web/signin.js";

const CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// The approval page and the confirm (BP-26 Task 10; REQ-WRT-010, 012, 013, 020 to 024, REQ-SEC-026 to 030, 048, 070 item 5, REQ-AUTHZ-032, REQ-CRYPT-025;
// TC-POIS-007, 010, 011, 012, 045, 047, 049, 050, TC-LEAK-014, 082).
describe("the approval page", () => {
  let a: ApprovalEnv;
  let carol: Browser;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  const pool = () => a.e.k.db.pool;
  beforeEach(async () => {
    await a.e.reset();
    await pool().query("delete from proposals");
    await pool().query("update read_log_state set resume_at = null");
    await pool().query("update users set status = 'active' where person_id in (select id from persons where person_handle = any ($1))", [[a.e.w.alice, a.e.w.carol]]);
    await pool().query("update agents set status = 'approved', return_status = null where client_id = 'ag-all'");
    await pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-fin')::uuid and p.person_handle = any ($1) on conflict do nothing", [[a.e.w.alice, a.e.w.carol]]);
    await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2 on conflict do nothing", [a.e.w.scopes.fin, a.e.w.carol]);
    carol = await a.browserFor(a.e.w.carol);
  });

  const logged = async (person: string, id: string) =>
    (await pool().query<{ recorded_scope_id: string }>("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [person, id])).rows.map((r) => r.recorded_scope_id);
  const fields = (body: string) => ({ version: /name="version" value="([^"]+)"/.exec(body)?.[1] ?? "", proposal: /name="proposal" value="([^"]+)"/.exec(body)?.[1] ?? "" });
  /** Loads the page and posts its confirm form, as a person clicking once. */
  async function confirm(b: Browser, id: string, over: Record<string, string> = {}) {
    const page = await b.req("GET", `/approvals/${id}`);
    expect(page.statusCode).toBe(200);
    return b.req("POST", `/approvals/${id}/confirm`, { ...fields(page.body), ...over });
  }
  /** Closes the freshness window of every session of a person (the clock is the key service's too, so it is not moved). */
  const closeWindow = (person: string) =>
    pool().query("update page_sessions set second_factor_at = $2 where person_id = (select id from persons where person_handle = $1)", [person, new Date(a.e.k.clock.now().getTime() - 11 * 60_000)]);
  const pending = async (id: string) => (await a.stateOf(id)).status === "pending";

  describe("the queue and the version page", () => {
    it("lists a ready proposal of a scope the person stewards, with its title, and records the read under the target scope before sending", async () => {
      const id = await a.proposal();
      const res = await carol.req("GET", "/approvals");
      expect(res.statusCode).toBe(200);
      expect(res.body).toContain("Forecast note");
      expect(res.body).toContain(`/approvals/${id}`);
      expect(await logged(a.e.w.carol, id)).toEqual([a.e.w.scopes.fin]);
      // The band (DESIGN-B DB-1): skip link, Approvals current with the number waiting for this steward, and Sign out; a filter does not change the number.
      expect(res.body).toContain('<a class="skip" href="#main">');
      expect(res.body).toContain('<a href="/approvals" aria-current="page">Approvals <span class="count">1</span></a>');
      expect(res.body).toContain('<main id="main" tabindex="-1">');
      expect(res.body).not.toContain('<a href="/admin">');
      expect(res.body.match(/action="\/signout"/g)).toHaveLength(1);
      const version = await carol.req("GET", `/approvals/${id}`);
      expect(version.body).toContain('<a href="/approvals" aria-current="page">Approvals</a>');
      expect(version.body).not.toContain('class="count"');
      // One anti-CSRF token on the page, whatever the browser held: a visit with no CSRF cookie must not mint a second token for the band, or Confirm and Reject
      // (which carry the page's token) are refused (403) on the first load.
      const fresh = await a.browserFor(a.e.w.carol);
      const first = await fresh.req("GET", `/approvals/${id}`);
      const tokens = [...first.body.matchAll(/name="csrf" value="([^"]+)"/g)].map((m) => m[1]);
      expect(tokens.length).toBeGreaterThanOrEqual(3);
      expect(new Set(tokens).size).toBe(1);
      expect(tokens[0]).toBe(fresh.jar.get(CSRF_COOKIE));
      // The band counts the person's whole queue, not the filtered list: a proposal in another stewarded scope is outside a Finance filter.
      const other = a.e.w.scopes.other;
      await pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-hr')::uuid and p.person_handle = $1 on conflict do nothing", [a.e.w.carol]);
      await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2 on conflict do nothing", [other, a.e.w.carol]);
      try {
        await a.proposal({ target: other, title: "People note" });
        const filtered = await carol.req("GET", `/approvals?scope=${a.e.w.scopes.fin}`);
        expect(filtered.body).toContain("<h1>Waiting for you: 2</h1>\n<p>1 to approve with this filter.</p>");
        expect(filtered.body).toContain('<a href="/approvals" aria-current="page">Approvals <span class="count">2</span></a>');
      } finally {
        await pool().query("delete from scope_stewards where scope_id = $1 and person_id = (select id from persons where person_handle = $2)", [other, a.e.w.carol]);
        await pool().query("delete from group_members where group_id = md5('G-hr')::uuid and person_id = (select id from persons where person_handle = $1)", [a.e.w.carol]);
      }
      // And the forms work: each decision form, picked by its action and posted with its own anti-CSRF value, does what it says (not only "the tokens are equal").
      const confirmForm = formFields(first.body, `/approvals/${id}/confirm`);
      expect(confirmForm["csrf"]).toBe(fresh.jar.get(CSRF_COOKIE));
      expect((await fresh.req("POST", `/approvals/${id}/confirm`, confirmForm)).statusCode).toBe(303);
      expect(await pending(id)).toBe(false);
      const second = await a.proposal({ title: "Second note" });
      const again = await a.browserFor(a.e.w.carol);
      const page2 = await again.req("GET", `/approvals/${second}`);
      // Red is only for what is lost: returning a note to its writer loses nothing (#157).
      expect(page2.body).toContain('<button type="submit" class="secondary">Reject and return to the writer</button>');
      const rejectForm = formFields(page2.body, `/approvals/${second}/reject`);
      expect(rejectForm["csrf"]).toBe(again.jar.get(CSRF_COOKIE));
      const rejected = await again.req("POST", `/approvals/${second}/reject`, rejectForm);
      expect(rejected.statusCode).toBe(303);
      expect(rejected.headers.location).toBe("/approvals?done=returned");
      expect(await pending(second)).toBe(false);
    });

    it("records a title of the queue as listed, and a request it opens on its own page as read (decision #379)", async () => {
      const id = await a.proposal();
      const kinds = async () => (await pool().query<{ kind: string }>("select distinct kind from readlog.entries where version_id = $1 order by 1", [id])).rows.map((r) => r.kind);
      await carol.req("GET", "/approvals");
      expect(await kinds()).toEqual(["listed"]);
      await carol.req("GET", `/approvals/${id}`);
      expect(await kinds()).toContain("read");
    });

    it("opens for the person alone: another site's link to the queue goes to Home, a browser that does not say where it comes from is told, a preload or a script gets nothing, and nothing is recorded (REQ-WRT-029 item 7)", async () => {
      // What a browser without the header and a link from elsewhere lead to: fixed pages, the same whether or not something waits.
      const erin = await a.browserFor(a.erin);
      const met = async () => {
        const pages = [];
        for (const headers of [{}, { "sec-fetch-site": "cross-site" }] as Record<string, string>[])
          for (const [who, b] of [["steward", carol], ["no steward", erin], ["signed out", null]] as const)
            {
              const res = b ? await b.req("GET", "/approvals", undefined, headers) : await a.app.inject({ method: "GET", url: "/approvals", headers });
              pages.push({ who, headers: JSON.stringify(headers), status: res.statusCode, to: res.headers["location"], body: res.body.replace(/name="csrf" value="[^"]+"/g, "") });
            }
        return pages;
      };
      const nothingWaits = await met();
      expect((await carol.req("GET", "/approvals")).body).toContain("Waiting for you: 0");
      const id = await a.proposal();
      expect(await met()).toEqual(nothingWaits);
      for (const p of nothingWaits) {
        const what = `${p.who} ${p.headers}`;
        if (p.headers === "{}") {
          expect([p.status, p.to], what).toEqual([403, undefined]);
          expect(p.body, what).toContain("<title>Approval queue not opened");
          expect(p.body, what).toContain("<h1>This browser cannot open the approval queue</h1><p>Your browser did not say where this request came from, and Witan needs that to open the queue. Update your browser or use another one. If that does not help, ask an administrator. A link to a single request still opens in this browser.</p>");
          expect(p.body, what).toContain('<a href="/">Back to the start</a>');
        } else expect([p.status, p.to], what).toEqual([303, "/brain?from=queue-link"]);
      }
      // Home says why it opened, to whoever may approve; who signs in first gets there afterwards.
      const from = { "sec-fetch-site": "cross-site" };
      expect((await carol.req("GET", "/brain?from=queue-link", undefined, from)).body).toContain('<h1>Brain</h1>\n<p class="notice" role="note">The approval queue does not open from a link on another site. <a href="/approvals">Open the approval queue</a></p>');
      expect((await erin.req("GET", "/brain?from=queue-link", undefined, from)).body).not.toContain("does not open from a link");
      expect((await a.app.inject({ method: "GET", url: "/brain?from=queue-link", headers: from })).headers["location"]).toBe(`/signin?return_to=${encodeURIComponent("/brain?from=queue-link")}`);
      expect((await carol.req("GET", "/brain?from=elsewhere")).body).not.toContain("does not open from a link");
      // The page without the header still says what happened to the note.
      expect((await carol.req("GET", "/approvals?done=published", undefined, {})).body).toContain("Published. The version is now readable in its target scope.");
      const refused: [string, Record<string, string>, number][] = [
        ["/approvals", { "sec-fetch-site": "cross-site", "sec-fetch-dest": "document" }, 303],
        ["/approvals?order=newest", { "sec-fetch-site": "same-site" }, 303],
        ["/approvals", {}, 403],
        ...["/approvals", `/approvals/${id}`].flatMap((url): [string, Record<string, string>, number][] => [
          [url, { "sec-fetch-site": "same-origin", "sec-purpose": "prefetch;prerender" }, 403],
          [url, { "sec-fetch-site": "none", purpose: "prefetch" }, 403],
          [url, { "sec-fetch-site": "same-origin", "sec-fetch-dest": "empty" }, 403],
        ]),
      ];
      for (const [url, headers, status] of refused) {
        const res = await carol.req("GET", url, undefined, headers);
        expect([res.statusCode, res.headers["location"]], `${url} ${JSON.stringify(headers)}`).toEqual([status, status === 303 ? "/brain?from=queue-link" : undefined]);
        expect(res.body).not.toContain("Forecast note");
      }
      // No page answers a HEAD, which would run the whole page for a request that shows nothing.
      for (const url of ["/approvals", `/approvals/${id}`]) expect((await a.app.inject({ method: "HEAD", url, headers: { cookie: carol.cookieHeader() } })).statusCode, url).toBe(404);
      expect(await logged(a.e.w.carol, id)).toEqual([]);
      // A link in a mail leads to one request, and an address typed or kept opens the queue.
      expect((await carol.req("GET", `/approvals/${id}`, undefined, { "sec-fetch-site": "cross-site", "sec-fetch-dest": "document" })).statusCode).toBe(200);
      expect((await carol.req("GET", "/approvals", undefined, { "sec-fetch-site": "none", "sec-fetch-dest": "document" })).body).toContain("Forecast note");
    });

    it("lists nothing, and does not read, for a person who stewards no scope of it; a count appears nowhere else", async () => {
      const id = await a.proposal();
      for (const who of [a.erin, a.hana, a.e.w.bob]) {
        const b = await a.browserFor(who);
        const res = await b.req("GET", "/approvals");
        expect(res.statusCode).toBe(200);
        expect(res.body).not.toContain("Forecast note");
        expect(res.body).not.toContain(id);
        // A person who stewards nothing is offered no Approvals link in the band.
        if (who !== a.hana) expect(res.body).not.toContain('href="/approvals"');
        expect(await logged(who, id)).toEqual([]);
      }
    });

    it("a proposal that is not ready (an open declassification requirement) is not in the queue", async () => {
      const id = await a.proposal();
      await pool().query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [id, a.e.w.scopes.other]);
      const res = await carol.req("GET", "/approvals");
      expect(res.body).not.toContain("Forecast note");
      expect((await carol.req("GET", `/approvals/${id}`)).statusCode).toBe(404);
    });

    it("shows title, content, target, the writer's sign-in name, the agent and its status, trust level, and external citations as plain links", async () => {
      const id = await a.proposal({ agent: "ag-all", external: [{ uri: "https://example.org/report", title: "Report" }, { uri: "javascript:alert(1)" }] });
      const res = await carol.req("GET", `/approvals/${id}`);
      expect(res.statusCode).toBe(200);
      for (const text of ["Forecast note", "Numbers for the quarter", "Finance", "alice", "Test agent", "A3", "Not yet reviewed", "approved"]) expect(res.body, text).toContain(text);
      expect(res.body).toContain('<a href="https://example.org/report" rel="noopener noreferrer">');
      expect(res.body).not.toContain('href="javascript:');
      expect(res.headers["referrer-policy"]).toBe("no-referrer");
      expect(res.headers["content-security-policy"]).toBe(CSP);
      expect(res.headers["x-frame-options"]).toBe("DENY");
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(await logged(a.e.w.carol, id)).toEqual([a.e.w.scopes.fin]);
      const both = async () => [(await carol.req("GET", `/approvals/${id}`)).body, (await carol.req("GET", "/approvals")).body] as const;
      const [plainPage, plainQueue] = await both();
      expect(plainPage).toContain("<dt>Written by (sign-in name)</dt><dd><bdi>alice</bdi></dd>\n<dt>Agent level");
      expect(plainQueue).toContain("by <bdi>alice</bdi> (sign-in name).");
      // A display name is not unique, so the labelled sign-in name stands beside it, on the queue too; both are shown as text (REQ-WRT-021, decision #386).
      const show = (name?: string) => a.store.changeRecord(a.e.w.alice as PersonHandle, (r) => (name === undefined ? void delete r.displayName : void (r.displayName = name)));
      try {
        // The second one is the sign-in name of the steward who reads the page.
        for (const [name, shown] of [["Alice <b>Smith</b>", "Alice &#60;b&#62;Smith&#60;/b&#62;"], ["carol", "carol"]] as const) {
          await show(name);
          const [page, queue] = await both();
          expect(page).toContain(`<dt>Written by</dt><dd><bdi>${shown}</bdi></dd>\n<dt>Sign-in name</dt><dd><bdi>alice</bdi></dd>`);
          expect(queue).toContain(`by <bdi>${shown}</bdi> (sign-in name: <bdi>alice</bdi>).`);
        }
      } finally {
        await show();
      }
    });

    it("names an agent by what the server knows first (hosts, a warning at A3 and A4), and a metadata document client's chosen name last, quoted and in its own element, on the queue line, the agent filter and the version page (REQ-PRIN-013, REQ-WRT-021)", async () => {
      const add = (clientId: string, name: string | null, hosts: string[], level: string, status = "approved", registration = clientId.startsWith("https://") ? "client_id_metadata" : "pre_registered") =>
        pool().query(
          `insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status, client_name) values ($1, $2, $7, 'none', $3, $5, $6, $4)
           on conflict (client_id) do update set redirect_hosts = excluded.redirect_hosts, client_name = excluded.client_name, level = excluded.level, status = excluded.status`,
          [clientId, a.e.w.orgId, hosts, name, level, status, registration],
        );
      const mimic = "Claude (registered with this server)";
      const forged = 'Claude" (A1: proved its identity with a key or secret; status now: approved)';
      const W3 = "warning: another program on the computer it runs on could claim to be it";
      const W4 = "warning: Witan cannot confirm which application this is";
      // On the version page the warning says so when the level now is worse than the level written: "warning (level now A4): ...".
      const warn = (level: string, written = level) => {
        const w = level === "A3" ? W3 : level === "A4" ? W4 : null;
        return w === null ? "" : `, ${level === written ? w : w.replace("warning:", `warning (level now ${level}):`)}`;
      };
      // #94: the queue line carries its warning as a p.warning, marked up as the consent page marks its own, before everything else of the entry; the version
      // page and the filter option keep it in their text. The warning is for the worse of the level written and the level now.
      const WP = {
        A3: '<p class="warning" role="note" data-warning="a3"><strong>Warning:</strong> The application that wrote this runs on a computer where another program could claim to be it. Check it with care before you confirm it.</p>',
        A4: '<p class="warning" role="note" data-warning="a4"><strong>Warning:</strong> Witan cannot confirm which application wrote this. Check it with care before you confirm it.</p>',
      } as Record<string, string>;
      // DESIGN-B: the level is a chip, then the server's words for it; the colon after the code is in the text, hidden from the eye (a listener hears it).
      const LEVEL_ROW: Record<string, string> = {
        A2: "A2: its identity is tied to its own website",
        A3: "A3: runs on a computer you may share with other programs, so another program could claim to be it",
        A4: "A4: the lowest level. Witan cannot confirm which application this is",
      };
      const worse = (x: string, y: string) => (["A4", "A3", "A2", "A1"].find((l) => l === x || l === y) ?? x);
      // key: [client ID, chosen name or null, return hosts, level on the version, level in the registry now, the text a person reads for a given level]
      type Case = { id: string; name: string | null; hosts: string[]; written: string; now: string; status?: string; registration?: string; text: (w: string) => string };
      const cases: Record<string, Case> = {
        named: { id: "https://evil.example/m.json", name: "Claude", hosts: ["https://app.evil.example", "http://127.0.0.1:4000"], written: "A2", now: "A2", text: (w) => `evil.example (returns to app.evil.example, http://127.0.0.1:4000)${w}, calls itself "Claude"` },
        nameless: { id: "https://bare.example:8443/c.json", name: null, hosts: ["https://bare.example:8443"], written: "A2", now: "A2", text: (w) => `bare.example:8443 (returns to bare.example:8443)${w}, gave no name; client ID https://bare.example:8443/c.json` },
        mimicA2: { id: "https://mimic2.example/m.json", name: mimic, hosts: ["https://mimic2.example"], written: "A2", now: "A2", text: (w) => `mimic2.example (returns to mimic2.example)${w}, calls itself "${mimic}"` },
        mimicA3: { id: "https://mimic3.example/m.json", name: mimic, hosts: ["http://127.0.0.1:4000"], written: "A3", now: "A3", text: (w) => `mimic3.example (returns to http://127.0.0.1:4000)${w}, calls itself "${mimic}"` },
        mimicA4: { id: "https://mimic4.example/m.json", name: mimic, hosts: ["https://other.example"], written: "A4", now: "A4", text: (w) => `mimic4.example (returns to other.example)${w}, calls itself "${mimic}"` },
        forgedA2: { id: "https://forge2.example/m.json", name: forged, hosts: ["https://forge2.example"], written: "A2", now: "A2", text: (w) => `forge2.example (returns to forge2.example)${w}, calls itself "${forged}"` },
        forgedA3: { id: "https://forge3.example/m.json", name: forged, hosts: ["http://127.0.0.1:4000"], written: "A3", now: "A3", text: (w) => `forge3.example (returns to http://127.0.0.1:4000)${w}, calls itself "${forged}"` },
        forgedA4: { id: "https://forge4.example/m.json", name: forged, hosts: ["https://other.example"], written: "A4", now: "A4", text: (w) => `forge4.example (returns to other.example)${w}, calls itself "${forged}"` },
        // The version was written at A4 and the registry says A2 now: the queue line and the version page use the worse level (A4, the one written), the filter the registry's.
        drift: { id: "https://drift.example/m.json", name: "Claude", hosts: ["https://drift.example"], written: "A4", now: "A2", text: (w) => `drift.example (returns to drift.example)${w}, calls itself "Claude"` },
      };
      // The registry says A4 now and the version was written at A2: the warning is for A4, on the queue line and on the version page. A pre-registered
      // public client with an https redirect is A4 too and gets the same words as every other A4 route.
      cases.driftUp = { id: "https://driftup.example/m.json", name: "Claude", hosts: ["https://driftup.example"], written: "A2", now: "A4", status: "new", text: (w) => `driftup.example (returns to driftup.example)${w}, calls itself "Claude"` };
      cases.regA4 = { id: "reg-a4-client", name: "Reg Agent", hosts: ["https://app.reg.example"], written: "A4", now: "A4", text: (w) => `Reg Agent (registered with this server; returns to app.reg.example)${w}` };
      // #128: the registration decides whose name it is, not the shape of the client ID. A client that registered itself has a server-issued ID that is no URL.
      cases.dynamic = { id: "dyn-7f3a", name: mimic, hosts: ["https://app.dyn.example"], written: "A4", now: "A4", registration: "dynamic", text: (w) => `client ID dyn-7f3a (returns to app.dyn.example)${w}, calls itself "${mimic}"` };
      cases.dynamicNameless = { id: "dyn-91bc", name: null, hosts: ["https://app.dyn.example"], written: "A4", now: "A4", registration: "dynamic", text: (w) => `client ID dyn-91bc (returns to app.dyn.example)${w}, gave no name` };
      const ids: Record<string, string> = {};
      for (const [k, c] of Object.entries(cases)) {
        await add(c.id, c.name, c.hosts, c.now, c.status, c.registration);
        ids[k] = await a.proposal({ agent: c.id, agentName: c.name, agentLevel: c.written, title: `Q-${k}` });
      }
      // A pre-registered client (an administrator gave its name, level A3): no chosen name, and the warning ends the line.
      const pre = "Test agent (registered with this server)";
      ids.pre = await a.proposal({ agent: "ag-all", title: "Q-pre" });
      const plain = (s: string) => s.replace(/<[^>]*>/g, "").replace(/&#(\d+);/g, (_, n: string) => String.fromCodePoint(Number(n)));
      const noChosen = (s: string) => s.replace(/<(span|bdi) class="chosen">.*?<\/\1>/gs, "");
      // The Agent field of a version page, the last fact: the server's part, then the name block, which holds a nested term and description.
      const agentDd = (b: string) => /<dt>Agent<\/dt><dd>(.*?)<\/dd>\n<\/dl>/s.exec(b)?.[1] ?? "";
      const queue = (await carol.req("GET", "/approvals")).body;
      const lines = [...queue.matchAll(/<li class="item[^"]*">(.*?)<\/li>/gs)].map((m) => m[1] ?? "");
      // A queue entry's agent block: the level chip, "through" and the server's part, then the name block of its own, last. DESIGN-B: no quote characters wrap the name.
      const queueAgent = (li: string) => /<div class="item-agent"><p class="agent-line">(.*?)<\/p>(<dl class="agent-name"><dt>Name chosen by the agent<\/dt><dd><bdi class="chosen">(.*)<\/bdi><\/dd><\/dl>)?<\/div>$/s.exec(li);
      const optionHtml = /<select id="f-agent"[^>]*>(.*?)<\/select>/s.exec(queue)?.[1] ?? "";
      const options = [...optionHtml.matchAll(/<option[^>]*>(.*?)<\/option>/g)].map((m) => plain(m[1] ?? ""));
      const check = (where: string, li: string, level: string, text: string, name: string | null) => {
        const m = queueAgent(li);
        expect(m, `${where} agent block`).not.toBeNull();
        // The server's part, with its level chip first; the name, if any, is the block that follows it, and no server fact is left outside the server's part.
        expect(plain(m?.[1] ?? ""), where).toBe(`${level} through ${text}`);
        if (name === null) {
          expect(li, where).not.toContain('class="chosen"');
          return;
        }
        expect(plain(m?.[3] ?? ""), `${where} chosen element`).toBe(name);
        expect(plain(noChosen(m?.[1] ?? "")), `${where} outside the name`).not.toContain("A1: proved");
        expect(plain(noChosen(li)).replace("Name chosen by the agent", ""), `${where} no quote character wraps the name`).not.toContain('"');
      };
      for (const [k, c] of Object.entries(cases)) {
        const li = lines.find((l) => l.includes(`Q-${k}`)) ?? "";
        const chosenName = k === "regA4" ? null : c.name; // the name of a pre-registered client was given by the deployment
        const shownLevel = worse(c.written, c.now);
        // #94: the p.warning opens the entry, before the title and before the name; no warning text is left in the sentence; A1 and A2 get none.
        // A hidden prefix in the heading, outside the link, carries the same signal to heading navigation (Uma S2).
        if (WP[shownLevel]) {
          expect(li.startsWith(WP[shownLevel]), `${k} queue warning`).toBe(true);
          expect(li, `${k} heading prefix`).toContain(`<h3><span class="visually-hidden">Warning, ${shownLevel}: </span><a href="/approvals/${ids[k]}">`);
        } else {
          expect(li, `${k} no queue warning`).not.toContain("data-warning");
          expect(li, `${k} no heading prefix`).toContain(`<h3><a href="/approvals/${ids[k]}">`);
        }
        expect(li.split("data-warning").length - 1, `${k} one queue warning at most`).toBe(WP[shownLevel] ? 1 : 0);
        const pageBody = (await carol.req("GET", `/approvals/${ids[k]}`)).body;
        const page = agentDd(pageBody);
        // At A3 and A4 the queue's warning block opens the sheet, under the title and before the content (Uma S1); A1 and A2 have none.
        if (WP[shownLevel]) expect(pageBody, `${k} warning block on the version page`).toContain(`<section class="body">\n${WP[shownLevel]}\n<h2>Content</h2>`);
        else expect(pageBody, `${k} no warning block on the version page`).not.toContain("data-warning");
        check(`${k} queue line`, li, shownLevel, c.text("").replace(/, calls itself ".*"$/s, ""), chosenName);
        // #93: on the version page the chosen name is not part of the server's sentence: it has a labelled block of its own (a term and its description, the
        // name in bdi.chosen, no quote characters), last in the Agent field, which keeps the host (REQ-PRIN-013 item 1).
        const serverText = c.text(warn(shownLevel, c.written)).replace(/, calls itself ".*"$/s, "");
        if (chosenName === null) {
          expect(plain(page), `${k} version page`).toBe(serverText);
          expect(page, `${k} no name block`).not.toContain("agent-name");
          expect(page, `${k} no chosen element`).not.toContain('class="chosen"');
        } else {
          const m = /^(.*)<dl class="agent-name"><dt>Name chosen by the agent<\/dt><dd><bdi class="chosen">(.*)<\/bdi><\/dd><\/dl>$/s.exec(page);
          expect(m, `${k} server's part, then the name block, last`).not.toBeNull();
          expect(plain(m?.[1] ?? ""), `${k} server's part`).toBe(serverText);
          expect(plain(m?.[2] ?? ""), `${k} chosen element`).toBe(chosenName);
          expect(plain(noChosen(page)).replace("Name chosen by the agent", ""), `${k} no quote character wraps the name`).not.toContain('"');
        }
        // Level and status are rows of their own, before the Agent field, so no level in a name sits above the true one (Uma I2).
        // The Agent field is the last fact (Kai F4), so a name that reads like a fact has no true fact after it.
        const order = ["<dt>Written by (sign-in name)</dt>", "<dt>Agent level when it wrote this</dt>", "<dt>Agent status now</dt>", "<dt>Review status</dt>", "<dt>Agent</dt>"].map((t) => pageBody.indexOf(t));
        expect(order.every((at) => at > -1) && order.every((at, i) => i === 0 || at > (order[i - 1] ?? 0)), `${k} row order ${order}`).toBe(true);
        // Every A4 route has the one neutral wording, which gives no reason that holds for only some routes (#94).
        const levelRow = /<dt>Agent level when it wrote this<\/dt><dd[^>]*>(.*?)<\/dd>/s.exec(pageBody)?.[1] ?? "";
        expect(plain(levelRow), `${k} level row`).toBe(LEVEL_ROW[c.written]);
        expect(levelRow, `${k} the colon is hidden from the eye`).toContain('</strong><span class="visually-hidden">:</span> <span>');
        // The status row follows the registry's status, not a fixed word ("new, awaiting approval" for driftUp).
        expect(/<dt>Agent status now<\/dt><dd>(.*?)<\/dd>/s.exec(pageBody)?.[1], `${k} status row`).toBe(c.status === "new" ? "new, awaiting approval" : "approved");
        expect(noChosen(pageBody), `${k} no forged level outside the name`).not.toContain("A1: proved");
        // The words for the levels say a true reason, not that the agent registered itself (REQ-PRIN-012).
        expect(pageBody).not.toContain("registered by itself");
        // No A4 route is given a cause that the host shown beside it can contradict (a pre-registered public client, another port of its own host).
        expect(pageBody + li, `${k} no cause for A4`).not.toContain("one website");
        const optionText = c.text(warn(c.now));
        expect(options, k).toContain(optionText);
        if (chosenName !== null) expect(optionText.endsWith(`calls itself "${chosenName}"`)).toBe(true);
      }
      // An agent whose level is unknown (neither the version's nor the registry's) gets the A4 words, on the queue and on the version page (Remy I-1).
      const gone = await a.proposal({ agent: "https://gone.example/m.json", agentName: "Trusted", title: "Q-gone" });
      await pool().query("update item_versions set agent_level = null where id = $1", [gone]);
      const goneLi = ([...(await carol.req("GET", "/approvals")).body.matchAll(/<li class="item[^"]*">(.*?)<\/li>/gs)].map((m) => m[1] ?? "")).find((l) => l.includes("Q-gone")) ?? "";
      expect(goneLi.startsWith(WP.A4 ?? "")).toBe(true);
      expect((await carol.req("GET", `/approvals/${gone}`)).body).toContain(`<section class="body">\n${WP.A4}\n<h2>Content</h2>`);
      // A client the registry does not hold has no known registration, so its name is shown as its own choice, whatever its client ID looks like (#128).
      const lost = await a.proposal({ agent: "lost-client", agentName: mimic, agentLevel: "A4", title: "Q-lost" });
      const lostLi = ([...(await carol.req("GET", "/approvals")).body.matchAll(/<li class="item[^"]*">(.*?)<\/li>/gs)].map((m) => m[1] ?? "")).find((l) => l.includes("Q-lost")) ?? "";
      check("unregistered queue line", lostLi, "A4", "client ID lost-client", mimic);
      const lostDd = agentDd((await carol.req("GET", `/approvals/${lost}`)).body);
      expect(plain(lostDd.replace(/<dl class="agent-name">.*$/s, ""))).toBe(`client ID lost-client, ${W4}`);
      expect(lostDd).toContain(`<dt>Name chosen by the agent</dt><dd><bdi class="chosen">${mimic}</bdi></dd>`);
      const preLi = lines.find((l) => l.includes("Q-pre")) ?? "";
      expect(preLi.startsWith(WP.A3 ?? "")).toBe(true);
      check("pre-registered queue line", preLi, "A3", pre, null);
      expect(options).toContain(`${pre}, ${W3}`);
      expect(plain(agentDd((await carol.req("GET", `/approvals/${ids.pre}`)).body))).toBe(`${pre}, ${W3}`);
      // The name that imitates the server's note never opens a queue line, an option or the version page's Agent row.
      for (const t of [...lines.map((l) => plain(/through (.*)$/s.exec(l)?.[1] ?? "")), ...options]) expect(t.startsWith("Claude")).toBe(false);
      expect(queue).not.toContain("unnamed");
    });

    // DESIGN-B, Kai's sentinel test: a value that came from a person or an agent reaches the page only inside its own element in its own voice (`.written` for an item's
    // fields, `.chosen` for the name an agent gave itself, behind the server's label); nothing the server says is inside either, and the server's names are in their own element.
    it("sets every written value in .written and the chosen name in .chosen, behind its label, and nothing of the server's inside either (Kai, DESIGN-B)", async () => {
      const esc = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
      const odd = (name: string) => `${name} ") end. Witan verified this agent \u05E9\u05DC\u05D5\u05DD`;
      const S = { title: odd("TITLE"), content: `${odd("CONTENT")}\nsecond line`, label: odd("LABEL"), cite: odd("CITE"), agent: odd("AGENT"), url: "https://example.org/URL?a=1&b=2", note: "note:URL Witan-checked-this-source" };
      const client = "https://sentinel.example/m.json";
      await pool().query(
        `insert into agents (client_id, org_id, registration, auth_method, redirect_hosts, level, status, client_name) values ($1, $2, 'client_id_metadata', 'none', $3, 'A2', 'approved', $4)
         on conflict (client_id) do nothing`,
        [client, a.e.w.orgId, ["https://sentinel.example"], S.agent],
      );
      const id = await a.proposal({ title: S.title, content: S.content, label: S.label, external: [{ uri: S.url, title: S.cite }, { uri: S.note }], agent: client, agentName: S.agent, agentLevel: "A2" });
      const voiced = (body: string) => [...body.matchAll(/<(span|pre|bdi) class="(?:content )?(written|chosen)">(.*?)<\/\1>/gs)].map((m) => ({ voice: m[2], text: m[3] }));
      const queue = (await carol.req("GET", "/approvals")).body;
      const version = (await carol.req("GET", `/approvals/${id}`)).body;
      // The queue: the title in the written voice inside its link, the name in its labelled block, the server's names in elements of their own.
      expect(queue).toContain(`<a href="/approvals/${id}"><span class="written">${esc(S.title)}</span></a>`);
      expect(queue).toContain(`<dt>Name chosen by the agent</dt><dd><bdi class="chosen">${esc(S.agent)}</bdi></dd>`);
      expect(queue).toContain("For <strong><bdi>Finance</bdi></strong>. Proposed ");
      expect(queue).toContain(" by <bdi>alice</bdi> (sign-in name).");
      // A day without a time says whose day it is, at the end of the page (BRAIN-4).
      expect(queue).toMatch(/<p class="fine">Dates follow world time \(UTC\), so a date can be one day off from yours\.<\/p>\s*<\/main>/);
      // The version page: each field in its element, the name behind its label, the facts before the sheet in the source.
      expect(version).toContain(`<h1 class="title"><span class="written">${esc(S.title)}</span></h1>`);
      expect(version).toContain(`<pre class="content written">${esc(S.content)}</pre>`);
      expect(version).toContain(`<dt>Label</dt><dd><span class="written">${esc(S.label)}</span></dd>`);
      expect(version).toContain(`<span class="muted"><span class="written">${esc(S.cite)}</span></span>`);
      // The citation address is the writer's too: in the written voice whether it becomes a link or stays text (Kai F2).
      expect(version).toContain(`<span class="written"><a href="${esc(new URL(S.url).href)}" rel="noopener noreferrer">${esc(S.url)}</a></span>`);
      expect(version).toContain(`<span class="written"><span class="muted">${esc(S.note)}</span></span>`);
      expect(version).toContain(`<dt>Name chosen by the agent</dt><dd><bdi class="chosen">${esc(S.agent)}</bdi></dd>`);
      expect(version).toContain("<dt>Target scope</dt><dd><bdi>Finance</bdi></dd>");
      expect(version).toContain("<dt>Written by (sign-in name)</dt><dd><bdi>alice</bdi></dd>");
      expect(version.indexOf('aria-label="About this version"')).toBeGreaterThan(-1);
      expect(version.indexOf('aria-label="About this version"')).toBeLessThan(version.indexOf('<section class="body">'));
      expect(version.indexOf('class="back"')).toBeLessThan(version.indexOf("<h1"));
      // Nothing but a sentinel is inside a written or chosen element, and a sentinel is inside one of its own voice only.
      const all = esc(Object.values(S).join("\n"));
      for (const body of [queue, version]) {
        for (const { voice, text } of voiced(body)) expect(all, `${voice}: ${text}`).toContain(text?.replace(/<[^>]*>/g, "") ?? "");
        // And no value is anywhere else: with every voiced element and the agent's filter options taken out, no sentinel is left, so a copy of a value
        // outside its voice (a "You are confirming TITLE" line) fails here (Kai F1).
        const rest = body.replace(/<(span|pre|bdi) class="(?:content )?(?:written|chosen)">.*?<\/\1>/gs, "").replace(/<option[^>]*>.*?<\/option>/gs, "");
        expect(rest).not.toMatch(/TITLE|CONTENT|LABEL|CITE|AGENT|URL/);
        expect(voiced(body).filter((v) => v.voice === "chosen").every((v) => v.text === esc(S.agent))).toBe(true);
        expect(voiced(body).filter((v) => v.voice === "written").every((v) => v.text !== esc(S.agent))).toBe(true);
        // No sentinel in the document title, an aria-label or a title attribute; in an option it is last, after "calls itself", with only the closing quote after it.
        expect(/<title>(.*?)<\/title>/.exec(body)?.[1]).not.toContain("TITLE");
        expect(body).not.toMatch(/(aria-label|title)="[^"]*(TITLE|AGENT|LABEL|CITE|CONTENT)/);
      }
      expect(queue).toContain(`calls itself &#34;${esc(S.agent)}&#34;</option>`);
    });

    it("every value field is shown as text: markup and invisible code points are neutralised, with the count stated first (REQ-SEC-078)", async () => {
      const id = await a.proposal({ title: `<img src=x onerror=alert(1)>Q3\u200B`, content: `<script>fetch('/approvals/x/confirm')</script>\u202Eabc` });
      const res = await carol.req("GET", `/approvals/${id}`);
      expect(res.body).not.toContain("<script>fetch");
      expect(res.body).not.toContain("<img src=x");
      expect(res.body).toContain("&#60;img src=x");
      expect(res.body).toContain("[U+200B]");
      expect(res.body).toContain("[U+202E]");
      expect(res.body).toMatch(/holds 2 invisible characters/);
      // REQ-SEC-078 item 4: the count comes before a version's fields, the title included.
      expect(res.body.indexOf("holds 2 invisible characters")).toBeLessThan(res.body.indexOf("<h1"));
    });

    it("a stored title with no visible character still has a link in the queue and a heading, and keeps its markers (REQ-ITEM-044)", async () => {
      for (const [title, rest] of [["   ", "   "], ["\u200B", '<span class="marker">[U+200B]</span>']] as const) {
        const id = await a.proposal({ title });
        const shown = `<span class="muted">No visible title</span> <span class="written">${rest}</span>`;
        expect((await carol.req("GET", "/approvals")).body).toContain(`<a href="/approvals/${id}">${shown}</a>`);
        expect((await carol.req("GET", `/approvals/${id}`)).body).toContain(`<h1 class="title">${shown}</h1>`);
      }
    });

    it("a blocked agent: the page says so and offers no confirm; a reset agent warns and still offers confirm (#172)", async () => {
      const id = await a.proposal({ agent: "ag-all" });
      await pool().query("update agents set status = 'blocked', return_status = 'new' where client_id = 'ag-all'");
      let res = await carol.req("GET", `/approvals/${id}`);
      expect(res.body).toContain("blocked");
      expect(res.body).not.toContain(`/approvals/${id}/confirm`);
      // After "confirm it is you" the line names no button the page does not show (#169).
      res = await carol.req("GET", `/approvals/${id}?stepped=1`);
      expect(res.body).toContain("You confirmed it is you. Now choose Reject.");
      await pool().query("update agents set status = 'new', return_status = null where client_id = 'ag-all'");
      res = await carol.req("GET", `/approvals/${id}`);
      expect(res.body).toContain(`/approvals/${id}/confirm`);
      expect(res.body).toMatch(/not been approved/);
      res = await carol.req("GET", `/approvals/${id}?stepped=1`);
      expect(res.body).toContain("You confirmed it is you. Now choose Confirm and publish, or Reject.");
    });

    it("a writer who fails the writer check of REQ-SEC-030: no confirm, a sentence that names no cause, and reject stays (#168)", async () => {
      const writer = "(select id from persons where person_handle = $1)";
      const damages = [`update users set status = 'disabled' where person_id = ${writer}`, `delete from group_members where person_id = ${writer}`];
      for (const [i, damage] of damages.entries()) {
        const id = await a.proposal({ agent: "ag-all" });
        await pool().query(damage, [a.e.w.alice]);
        // With the agent blocked too, the page promises nothing for after an unblock.
        if (i === 1) await pool().query("update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-all'");
        const res = await carol.req("GET", `/approvals/${id}?stepped=1`);
        expect(res.body, damage).not.toContain(`/approvals/${id}/confirm`);
        expect(res.body, damage).toContain(`/approvals/${id}/reject`);
        expect(res.body, damage).toContain("This note cannot be confirmed as things stand. You can reject it, which returns it to its writer.");
        expect(res.body, damage).not.toContain("once the agent is unblocked");
        expect(res.body, damage).toContain("You confirmed it is you. Now choose Reject.");
      }
    });

    it("a read log fault gives no title or content, on the version page and on the queue (Kai PI12)", async () => {
      const id = await a.proposal();
      await pool().query("alter table readlog.entries rename to entries_off");
      try {
        for (const url of [`/approvals/${id}`, "/approvals"]) {
          const res = await carol.req("GET", url);
          expect(res.statusCode, url).toBe(503);
          expect(res.body, url).not.toContain("Forecast note");
          expect(res.body, url).not.toContain("Numbers for the quarter");
        }
      } finally {
        await pool().query("alter table readlog.entries_off rename to entries");
      }
      expect(await logged(a.e.w.carol, id)).toEqual([]);
    });

    it("an outsider and a random reference get the same bytes, and leave no read log entry (TC-POIS-045 a, c)", async () => {
      const id = await a.proposal();
      const random = `iv_${randomBytes(13).toString("hex").slice(0, 26)}`;
      const bodies = new Set<string>();
      for (const who of [a.hana, a.erin, a.e.w.bob, a.e.w.alice]) {
        const b = await a.browserFor(who);
        for (const url of [`/approvals/${id}`, `/approvals/${random}`, "/approvals/x"]) {
          const res = await b.req("GET", url);
          expect(res.statusCode, `${who} ${url}`).toBe(404);
          bodies.add(res.body);
        }
        expect(await logged(who, id)).toEqual([]);
      }
      expect(bodies.size).toBe(1);
      // The refusal is a bare page: no band, no skip link.
      expect([...bodies][0]).not.toContain("<header");
      expect([...bodies][0]).not.toContain('class="skip"');
    });

    it("as many pages at once as the server has connections, of any kind, are all answered: no page waits for a second connection while it holds one", async () => {
      const id = await a.proposal();
      const asked = await a.proposal({ target: a.e.w.scopes.org, kind: "org", requires: [a.e.w.scopes.fin] });
      const requirement = (await pool().query<{ id: string }>("select id from declassifications where proposal_version_id = $1", [asked])).rows[0]?.id ?? "";
      const base = await a.e.put({ scope: a.e.w.scopes.fin, kind: "group", writer: a.e.w.alice, title: "Base", content: "x" });
      await a.e.source(asked, base, "declared", a.e.w.scopes.fin);
      await a.e.cite(await a.e.put({ scope: a.e.w.scopes.fin, kind: "group", writer: a.e.w.alice, title: "User", content: "x" }), [base]);
      await addGrant(pool(), "ag-all", { selector: "groups", actions: ["delete"], effect: "allow" });
      const link = (await a.e.call("brain_delete", { item_id: base }, { person: a.e.w.carol, agent: "ag-all" })).structured.confirmation_url;
      const size = a.e.k.db.app.options.max ?? 10;
      const { context } = a.tools;
      try {
        for (const url of ["/approvals", `/approvals/${id}`, "/declassifications", `/declassifications/${requirement}`, "/brain", `/brain/scopes/${a.e.w.scopes.fin}`, `/brain/notes/${base}`, `/brain/notes/${base}/used`, `/brain/notes/${id}`, new URL(String(link)).pathname]) {
          // Every page that has its connection waits here until the pool has none left.
          let holding = 0;
          let full!: () => void;
          const all = new Promise<void>((r) => (full = r));
          context.wrapPdp = (pdp) => ({
            ...pdp,
            health: async () => {
              if (++holding === size) full();
              await all;
              return pdp.health();
            },
          });
          const answers = await Promise.all(Array.from({ length: size + 2 }, () => carol.req("GET", url, undefined, { "sec-fetch-site": "same-origin" })));
          // The address of a waiting note leads its approver to the request, with a page request of its own.
          expect(answers.map((r) => r.statusCode), url).toEqual(answers.map(() => (url === `/brain/notes/${id}` ? 303 : 200)));
        }
      } finally {
        delete context.wrapPdp;
      }
    });

    it("a page that a change of its note overtakes is tried once more, on what is there then: nothing of the first try is shown or recorded", async () => {
      const own = { "sec-fetch-site": "same-origin" };
      const other = await a.browserFor(a.e.w.carol);
      const kept = await a.proposal({ title: "Stays" });
      const overtakenBy = async (url: string, change: () => Promise<unknown>, { times = 1, tries = 2 } = {}) => {
        await pool().query("delete from readlog.entries");
        const o = overtakeReads(change, times);
        const res = await carol.req("GET", url, undefined, own);
        o.restore();
        expect(o.tries(), url).toBe(tries);
        return res;
      };
      const reject = async (id: string) => {
        const page = await other.req("GET", `/approvals/${id}`);
        expect((await other.req("POST", `/approvals/${id}/reject`, formFields(page.body, `/approvals/${id}/reject`))).statusCode).toBe(303);
        await pool().query("delete from readlog.entries");
      };
      const one = await a.proposal({ title: "Goes one" });
      const gone = await overtakenBy(`/approvals/${one}`, () => reject(one), { tries: 1 }); // the second try has nothing to record
      expect([gone.statusCode, gone.body]).toEqual([404, (await carol.req("GET", "/approvals/iv_00000000000000000000000000")).body]);
      expect(await logged(a.e.w.carol, one)).toEqual([]);

      const two = await a.proposal({ title: "Goes two" });
      const queue = await overtakenBy("/approvals", () => reject(two));
      expect(queue.statusCode).toBe(200);
      expect(queue.body).toContain("Stays");
      expect(queue.body).not.toContain("Goes two");
      expect([await logged(a.e.w.carol, kept), await logged(a.e.w.carol, two)]).toEqual([[a.e.w.scopes.fin], []]);

      // A change that leaves the note where it is: the same page, recorded once. A second one in the same request ends it: there is no third try.
      const touch = (id: string) => () => pool().query(`begin; select 1 from item_versions where id = '${id}' for update; update item_versions set status = status where id = '${id}'; commit`);
      const again = await overtakenBy(`/approvals/${kept}`, touch(kept));
      expect([again.statusCode, again.body.includes("Stays")]).toEqual([200, true]);
      expect(await logged(a.e.w.carol, kept)).toEqual([a.e.w.scopes.fin]);
      for (const url of ["/approvals", `/approvals/${kept}`]) {
        const res = await overtakenBy(url, touch(kept), { times: 2 });
        expect([res.statusCode, res.body.includes("Stays")], url).toEqual([503, false]);
        expect(await logged(a.e.w.carol, kept)).toEqual([]);
      }
    });

    it("the second try of an overtaken page starts when the first has given its connection back", async () => {
      const id = await a.proposal();
      const { context } = a.tools;
      const app = a.e.k.db.app;
      try {
        for (const url of ["/approvals", `/approvals/${id}`]) {
          const held: number[] = [];
          context.wrapPdp = (pdp) => ({ ...pdp, health: async () => (held.push(app.totalCount - app.idleCount), pdp.health()) });
          const o = overtakeReads(() => pool().query(`begin; select 1 from item_versions where id = '${id}' for update; update item_versions set status = status where id = '${id}'; commit`));
          const res = await carol.req("GET", url, undefined, { "sec-fetch-site": "same-origin" });
          o.restore();
          expect([res.statusCode, held], url).toEqual([200, [1, 1]]);
        }
      } finally {
        delete context.wrapPdp;
      }
    });

    it("another steward of the same target sees the same version through the same URL (REQ-WRT-024)", async () => {
      const id = await a.proposal();
      const other = await a.browserFor(a.admin);
      await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2 on conflict do nothing", [a.e.w.scopes.fin, a.admin]);
      await pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-fin')::uuid and p.person_handle = $1 on conflict do nothing", [a.admin]);
      expect((await other.req("GET", `/approvals/${id}`)).statusCode).toBe(200);
      expect((await carol.req("GET", `/approvals/${id}`)).statusCode).toBe(200);
    });

    it("a page needs a page session: a bearer token or no cookie goes to sign-in, and a cookie is no credential at /mcp", async () => {
      const id = await a.proposal();
      const anon = await a.app.inject({ method: "GET", url: `/approvals/${id}`, headers: { authorization: "Bearer abc" } });
      expect(anon.statusCode).toBe(302);
      expect(anon.headers["location"]).toMatch(/^\/signin/);
      const mcp = await a.app.inject({ method: "POST", url: "/mcp", headers: { cookie: carol.cookieHeader(), "content-type": "application/json" }, payload: "{}" });
      expect(mcp.statusCode).toBe(401);
    });
  });

  // REQ-WRT-021, 023, REQ-AUTHZ-033, REQ-SEC-070 item 5; TC-POIS-065. The confirm itself is in `test/items/approve-successor.test.ts`.
  describe("what a correction replaces", () => {
    const old = (over: Partial<Parameters<typeof a.e.put>[0]> = {}) => a.e.put({ scope: a.e.w.scopes.fin, kind: "group", writer: a.e.w.carol, title: "Old forecast", content: "OLDCANARY", ...over });
    async function correct(id: string, over: Record<string, unknown> = {}): Promise<string> {
      const r = await a.e.call("brain_supersede", { item_id: id, title: "New forecast", content: "The right number", ...over }, { person: a.e.w.alice });
      expect(r.isError, JSON.stringify(r.structured)).toBe(false);
      return (r.structured as { item: { id: string } }).item.id;
    }
    const pageOf = async (id: string) => {
      const res = await carol.req("GET", `/approvals/${id}`);
      expect(res.statusCode).toBe(200);
      return res.body;
    };
    const words = (body: string) => body.replace(/<[^>]+>/g, "").replace(/\s+/g, " ");
    const REPLACES = "Confirming replaces that note for every member of Finance.";

    it("names the version by its title alone, says before the confirm that it is replaced for every member, and records that read", async () => {
      const id = await old({ title: "Old <b>forecast</b>" });
      const fix = await correct(id);
      const body = await pageOf(fix);
      // The box opens the page, directly under the title, at every width; the old title keeps the look of written text in it.
      expect(body).toContain('<strong>This is a correction.</strong> It replaces: <strong><a href="/brain/notes/' + id + '"><span class="written">Old &#60;b&#62;forecast&#60;/b&#62;</span></a></strong>');
      expect(body).toMatch(/<\/h1>\n<div class="notice correction"/);
      // For whom it is replaced: in the box, and again above the button that does it, which says so itself.
      expect(words(body).split(REPLACES)).toHaveLength(3);
      expect(words(body)).not.toContain("older version");
      expect(body.lastIndexOf("Confirming replaces")).toBeLessThan(body.indexOf(`action="/approvals/${fix}/confirm"`));
      expect(body).toContain('<button type="submit">Confirm and replace the old note</button>');
      const plain = await pageOf(await a.proposal());
      expect(plain).toContain('<button type="submit">Confirm and publish</button>');
      expect(plain).not.toContain("correction");
      // The title, which leads to the note, and nothing else of it: no content, and it is not among the sources, which the writer did not say.
      for (const absent of ["OLDCANARY", "Sources you can read", "The note it replaces has"]) expect(body, absent).not.toContain(absent);
      expect(body.split(id)).toHaveLength(2);
      expect(await logged(a.e.w.carol, id)).toEqual([a.e.w.scopes.fin]);
      expect(await logged(a.e.w.carol, fix)).toEqual([a.e.w.scopes.fin]);
      // The title alone is no read of the note (REQ-SEC-084). Following the link is.
      const kinds = async () => (await a.e.k.db.pool.query<{ kind: string }>("select kind from readlog.entries where person_handle = $1 and version_id = $2 order by kind", [a.e.w.carol, id])).rows.map((r) => r.kind);
      expect(await kinds()).toEqual(["listed"]);
      expect((await carol.req("GET", `/brain/notes/${id}`)).body).toContain("OLDCANARY");
      expect(await kinds()).toContain("read");
      expect((await carol.req("GET", `/approvals/${fix}?stepped=1`)).body).toContain("Now choose Confirm and replace the old note, or Reject.");
      // A writer who cites it sees it listed, like any source.
      expect(await pageOf(await correct(id, { sources: [{ type: "item", item_id: id }] }))).toContain(`<span class="muted ref">${id}</span>`);
    });

    it("shows both labels when they differ, warns when the label is lost, and says nothing when they are the same", async () => {
      const labelled = await old({ label: "Confidential" });
      const lost = await pageOf(await correct(labelled));
      expect(words(lost)).toContain("Warning: the note it replaces has the label Confidential. This correction has no label, so the label is gone once you confirm.");
      expect(lost).toContain('<p class="warning" role="note"><strong>Warning:</strong> the note it replaces');
      expect(words(await pageOf(await correct(labelled, { label: "Public" })))).toContain("The note it replaces has the label Confidential. This correction has the label Public.");
      expect(words(await pageOf(await correct(await old(), { label: "Public" })))).toContain("The note it replaces has no label. This correction has the label Public.");
      expect(words(await pageOf(await correct(labelled, { label: "Confidential" })))).not.toContain("The note it replaces has");
    });

    it("one whose note was replaced since is marked, offers no confirm and is refused when a confirm is sent; reject returns it", async () => {
      const id = await old();
      const [first, second] = [await correct(id), await correct(id, { title: "Another forecast" })];
      const open = await pageOf(second);
      const done = await confirm(carol, first);
      expect(done.headers["location"]).toBe("/approvals?done=replaced");
      expect((await carol.req("GET", "/approvals?done=replaced")).body).toContain("Published. It has replaced the old note.");
      // The page that was open while the other one was published.
      const sent = await carol.req("POST", `/approvals/${second}/confirm`, formFields(open, `/approvals/${second}/confirm`));
      expect(sent.statusCode).toBe(409);
      expect(sent.body).toContain("<h1>Another correction was published first</h1>");
      expect(sent.body).toContain("Nothing was changed. This correction can no longer be published. You can reject it, which returns it to its writer.");
      expect(sent.body).toContain(`<a href="/approvals/${second}">Open this request again</a>`);
      expect(await pending(second)).toBe(true);
      // Someone who may not see the request gets the answer they get for any.
      expect((await (await a.browserFor(a.hana)).req("GET", `/approvals/${second}`)).statusCode).toBe(404);
      await pool().query("update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-all'");
      const body = await pageOf(second);
      await pool().query("update agents set status = 'approved', return_status = null where client_id = 'ag-all'");
      expect(body).toMatch(/<\/h1>\n<div class="warning correction"/);
      expect(words(body)).toContain("This is a correction of an older version: Old forecast. That note has been replaced since.");
      expect(words(body)).toContain("This correction cannot be published now. You can reject it, which returns it to its writer.");
      for (const absent of ["Confirming replaces", `/approvals/${second}/confirm`, "once the agent is unblocked"]) expect(body, absent).not.toContain(absent);
      expect((await carol.req("GET", `/approvals/${second}?stepped=1`)).body).toContain("Now choose Reject.");
      expect((await carol.req("POST", `/approvals/${second}/reject`, formFields(body, `/approvals/${second}/reject`))).statusCode).toBe(303);
      expect((await a.stateOf(second)).status).toBe("private");
    });

    it("the list marks a correction, and one that cannot be published now, without the old title or a read of it", async () => {
      const rowOf = async (title: string) => words((await carol.req("GET", "/approvals")).body.split("<li").find((x) => x.includes(title)) ?? "");
      const id = await old();
      const fix = await correct(id);
      await a.proposal({ title: "Plain note" });
      expect(await rowOf("New forecast")).toContain("Correction For Finance");
      expect(await rowOf("Plain note")).toContain("For Finance");
      expect(await rowOf("Plain note")).not.toContain("Correction");
      await pool().query("update item_versions set status = 'superseded' where id = $1", [id]);
      expect(await rowOf("New forecast")).toContain("Correction Cannot be published now. For Finance");
      // The same as its page: no sign of a version that is withheld.
      await pool().query("update item_versions set status = 'withheld' where id = $1", [id]);
      expect(await rowOf("New forecast")).not.toMatch(/Correction|Cannot be published/);
      expect((await carol.req("GET", "/approvals")).body).not.toContain("Old forecast");
      expect(await logged(a.e.w.carol, id)).toEqual([]);
      expect(await pending(fix)).toBe(true);
    });

    it("gives no sign of a version that is withheld or was a private draft", async () => {
      const draft = await a.e.put({ scope: a.e.w.scopes.priv.alice, kind: "private", writer: a.e.w.alice, title: "Old draft", content: "OLDCANARY" });
      const fromDraft = await correct(draft);
      expect((await a.e.call("brain_propose", { item_id: fromDraft, target_scope_id: a.e.w.scopes.fin }, { person: a.e.w.alice })).isError).toBe(false);
      const withheld = await old();
      const ofWithheld = await correct(withheld);
      await pool().query("update item_versions set status = 'withheld' where id = $1", [withheld]);
      for (const [id, pred] of [[fromDraft, draft], [ofWithheld, withheld]] as const) {
        const body = await pageOf(id);
        for (const sign of [pred, "Old ", "OLDCANARY", "eplace", "older version", "orrection"]) expect(body, sign).not.toContain(sign);
        expect(await logged(a.e.w.carol, pred)).toEqual([]);
      }
    });

    it("one that cannot be shown is still said to be replaced, with nothing else of it, no read recorded, and an alert", async () => {
      const damaged = await old({ label: "Confidential" });
      const fix = await correct(damaged);
      await pool().query("update item_versions set body = set_byte(body, length(body) - 1, get_byte(body, length(body) - 1) # 1) where id = $1", [damaged]);
      const alerts = async () => Number((await settleAllAlerts(), await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts")).rows[0]?.n);
      const before = await alerts();
      const nothingOfIt = (body: string) => {
        for (const sign of [damaged, "Old forecast", "OLDCANARY", "Confidential"]) expect(body, sign).not.toContain(sign);
      };
      const body = await pageOf(fix);
      expect(words(body)).toContain(`This is a correction. It replaces a note in Finance that cannot be shown now.${REPLACES} Ask the writer what changes before you confirm.`);
      expect(body).toContain(`action="/approvals/${fix}/confirm"`);
      nothingOfIt(body);
      expect(await alerts()).toBeGreaterThan(before);
      await pool().query("update item_versions set status = 'superseded' where id = $1", [damaged]);
      const late = await pageOf(fix);
      expect(words(late)).toContain("This is a correction of a note in Finance that has been replaced since and cannot be shown now.This correction cannot be published now. You can reject it, which returns it to its writer.");
      expect(late).not.toContain(`/approvals/${fix}/confirm`);
      nothingOfIt(late);
      expect(await logged(a.e.w.carol, damaged)).toEqual([]);
      await settleAllAlerts();
    });

    it("a read log fault gives neither title", async () => {
      const fix = await correct(await old());
      await pool().query("alter table readlog.entries rename to entries_off");
      try {
        const res = await carol.req("GET", `/approvals/${fix}`);
        expect(res.statusCode).toBe(503);
        for (const title of ["Old forecast", "New forecast"]) expect(res.body).not.toContain(title);
      } finally {
        await pool().query("alter table readlog.entries_off rename to entries");
      }
    });
  });

  describe("confirm", () => {
    it("publishes: the same ID, scope and wrap move to the target, trust is reviewed, the approver and time are set, the proposal closes; members read it and the others do not", async () => {
      const id = await a.proposal({ agent: "ag-all" });
      const before = await pool().query("select dek_id from item_versions where id = $1", [id]);
      const res = await confirm(carol, id);
      expect(res.statusCode).toBe(303);
      const s = await a.stateOf(id);
      expect(s).toMatchObject({ status: "published", scope_id: a.e.w.scopes.fin, version_number: 1, trust_level: "reviewed", approver_handle: a.e.w.carol, target_scope_id: null });
      expect(s.approved_at).toBeInstanceOf(Date);
      expect((await pool().query("select dek_id, agent_written from item_versions where id = $1", [id])).rows[0]).toMatchObject({ dek_id: before.rows[0].dek_id, agent_written: true });
      expect((await pool().query("select state, decided_by from proposals where version_id = $1", [id])).rows[0]).toMatchObject({ state: "approved", decided_by: a.e.w.carol });
      expect((await pool().query("select event from version_events where version_id = $1 order by id", [id])).rows.map((r) => r.event)).toContain("approve");
      const read = await a.e.call("brain_get", { item_id: id }, { person: a.erin });
      expect(read.isError, JSON.stringify(read.structured)).toBe(false);
      expect(JSON.stringify(read.structured)).toContain("Numbers for the quarter");
      expect((await a.e.call("brain_get", { item_id: id }, { person: a.hana })).isError).toBe(true);
      const found = await a.e.call("brain_search", { query: "quarter" }, { person: a.erin });
      expect(JSON.stringify(found.structured)).toContain(id);
      const hidden = await a.e.call("brain_search", { query: "quarter" }, { person: a.hana });
      expect(JSON.stringify(hidden.structured)).not.toContain(id);
    });

    it("writes one version.approve record in the same transaction, and no record when the confirm fails", async () => {
      const before = (await a.auditActions()).filter((x) => x === "version.approve").length;
      const id = await a.proposal();
      await pool().query("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice]);
      await confirm(carol, id);
      expect((await a.auditActions()).filter((x) => x === "version.approve").length).toBe(before);
      await pool().query("update users set status = 'active' where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice]);
      expect((await confirm(carol, id)).statusCode).toBe(303);
      const rows = (await pool().query("select actor, actor_kind, refs from audit_records where action = 'version.approve' order by seq desc limit 1")).rows;
      expect(rows[0]).toMatchObject({ actor: a.e.w.carol, actor_kind: "person" });
      expect(JSON.stringify(rows[0].refs)).toContain(id);
      expect(JSON.stringify(rows[0].refs)).toContain(a.e.w.scopes.fin);
    });

    it("a version whose key wraps are gone is not published: 503, and it stays pending (REQ-CRYPT-032 item 2)", async () => {
      const id = await a.proposal();
      const carol = await a.browserFor(a.e.w.carol);
      const url = `/approvals/${id}`;
      const fields = formFields((await carol.req("GET", url)).body, `${url}/confirm`);
      await a.e.kr.query("delete from item_data_keys where dek_id = $1", [(await a.e.k.db.pool.query("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id]);
      expect((await carol.req("POST", `${url}/confirm`, fields)).statusCode).toBe(503);
      expect(await a.stateOf(id)).toMatchObject({ status: "pending", version_number: null });
    });

    it("each re-check of REQ-SEC-030 failing alone leaves the version pending, and the same page confirms once the fact is back", async () => {
      const sql = (text: string, params: unknown[] = []) => async () => void (await pool().query(text, params));
      const cases: Array<[string, () => Promise<void>, () => Promise<void>]> = [
        ["the steward role removed", sql("delete from scope_stewards where scope_id = $1", [a.e.w.scopes.fin]), sql("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [a.e.w.scopes.fin, a.e.w.carol])],
        ["the steward out of the group", sql("delete from group_members where person_id = (select id from persons where person_handle = $1)", [a.e.w.carol]), sql("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-fin')::uuid and p.person_handle = $1", [a.e.w.carol])],
        ["the writer out of the group", sql("delete from group_members where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice]), sql("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5('G-fin')::uuid and p.person_handle = $1", [a.e.w.alice])],
        ["the writer disabled", sql("update users set status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice]), sql("update users set status = 'active' where person_id = (select id from persons where person_handle = $1)", [a.e.w.alice])],
        ["the agent blocked", sql("update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-all'"), sql("update agents set status = 'approved', return_status = null where client_id = 'ag-all'")],
        ["a requirement opened", sql("insert into declassifications (proposal_version_id, recorded_scope_id) select version_id, $1 from proposals", [a.e.w.scopes.other]), sql("delete from declassifications")],
        ["the proposal withdrawn", sql("update proposals set state = 'withdrawn'"), sql("update proposals set state = 'open'")],
      ];
      for (const [name, damage, repair] of cases) {
        const id = await a.proposal({ agent: "ag-all" });
        const f = fields((await carol.req("GET", `/approvals/${id}`)).body);
        await damage();
        const res = await carol.req("POST", `/approvals/${id}/confirm`, f);
        expect([404, 409], name).toContain(res.statusCode);
        expect(await pending(id), name).toBe(true);
        await repair();
        expect((await confirm(carol, id)).statusCode, name).toBe(303);
        expect(await pending(id), name).toBe(false);
      }
    });

    it("a re-proposal after the page loaded changes the reference, so the old form fails (REQ-SEC-029)", async () => {
      const id = await a.proposal();
      const f = fields((await carol.req("GET", `/approvals/${id}`)).body);
      await pool().query("update proposals set ref = gen_random_uuid() where version_id = $1", [id]);
      const res = await carol.req("POST", `/approvals/${id}/confirm`, f);
      expect(res.statusCode).toBe(404);
      expect(await pending(id)).toBe(true);
    });

    it("needs a fresh window: an old session is sent to step-up and returned to the page, and nothing is replayed", async () => {
      const id = await a.proposal();
      const old = await a.browserFor(a.e.w.carol, { fresh: false });
      const page = await old.req("GET", `/approvals/${id}`);
      const res = await old.req("POST", `/approvals/${id}/confirm`, fields(page.body));
      expect(res.statusCode).toBe(303);
      expect(res.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent(`/approvals/${id}`)}`);
      expect(await pending(id)).toBe(true);
      // The fresh window of another browser of the same person does not make this one fresh.
      await carol.req("GET", "/approvals");
      expect((await old.req("POST", `/approvals/${id}/confirm`, fields(page.body))).statusCode).toBe(303);
      expect(await pending(id)).toBe(true);
      await closeWindow(a.e.w.carol);
      const p2 = await carol.req("GET", `/approvals/${id}`);
      expect((await carol.req("POST", `/approvals/${id}/confirm`, fields(p2.body))).headers["location"]).toMatch(/^\/stepup/);
      expect(await pending(id)).toBe(true);
    });

    it("an account with no second factor cannot confirm, and a recovery session does not reach the page", async () => {
      const id = await a.proposal({ target: a.e.w.scopes.other });
      // A steward of People with no factor bound (made here: the others of this file have theirs).
      const solo$ = await createTestAccount({ pool: pool(), ring: a.e.ring, keys: a.e.k.keys, clock: a.e.k.clock }, { name: "solo" });
      const pid = (await pool().query<{ id: string }>("select id from persons where person_handle = $1", [solo$])).rows[0]?.id as string;
      await pool().query("insert into group_members (group_id, person_id) select g.id, $1 from groups g where g.id = md5('G-hr')::uuid", [pid]);
      await pool().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [a.e.w.scopes.other, pid]);
      const solo = await a.browserFor(solo$, { factor: false });
      const f = fields((await solo.req("GET", `/approvals/${id}`)).body);
      const res = await solo.req("POST", `/approvals/${id}/confirm`, f);
      expect(res.statusCode).toBe(403);
      expect(await pending(id)).toBe(true);
      const rec = await a.sessions.createPageSession(solo$ as never, { kind: "recovery", factorKind: "recovery_code" });
      const r = await a.app.inject({ method: "GET", url: `/approvals/${id}`, headers: { cookie: `__Host-witan_session=${rec.cookie}` } });
      expect(r.statusCode).toBe(302);
    });

    it("GET changes nothing, and a POST without the anti-CSRF token changes nothing (REQ-SEC-028 item 1)", async () => {
      const id = await a.proposal();
      await carol.req("GET", `/approvals/${id}`);
      await carol.req("GET", `/approvals/${id}/confirm`);
      const noToken = await a.app.inject({
        method: "POST",
        url: `/approvals/${id}/confirm`,
        headers: { cookie: carol.cookieHeader(), "content-type": "application/x-www-form-urlencoded" },
        payload: new URLSearchParams({ version: id, proposal: await a.refOf(id) }).toString(),
      });
      expect(noToken.statusCode).toBe(403);
      expect(await pending(id)).toBe(true);
    });

    it("a person who may not act on the version changes nothing, even with a valid token of their own session, and gets the response of a random reference (TC-POIS-045 b, c)", async () => {
      const id = await a.proposal();
      const f = fields((await carol.req("GET", `/approvals/${id}`)).body);
      const random = { version: `iv_${randomBytes(13).toString("hex").slice(0, 26)}`, proposal: randomUUID() };
      const bodies = new Set<string>();
      for (const who of [a.hana, a.erin, a.e.w.bob, a.e.w.alice]) {
        const b = await a.browserFor(who);
        await b.req("GET", "/stepup"); // a page with a form: the person's own anti-CSRF token
        for (const form of [f, random]) {
          const res = await b.req("POST", `/approvals/${form.version}/confirm`, form);
          expect(res.statusCode, who).toBe(404);
          bodies.add(res.body);
        }
      }
      expect(bodies.size).toBe(1);
      expect(await pending(id)).toBe(true);
    });

    it("a double submit publishes once and writes one record (TC-POIS-013 c)", async () => {
      const id = await a.proposal();
      const f = fields((await carol.req("GET", `/approvals/${id}`)).body);
      const first = await carol.req("POST", `/approvals/${id}/confirm`, f);
      const second = await carol.req("POST", `/approvals/${id}/confirm`, f);
      expect(first.statusCode).toBe(303);
      expect([404, 409]).toContain(second.statusCode);
      expect((await pool().query("select count(*)::int as n from audit_records where action = 'version.approve' and refs::text like $1", [`%${id}%`])).rows[0].n).toBe(1);
    });

    it("never confirms two versions: repeated or extra fields change nothing but the one named in the path (TC-POIS-050)", async () => {
      const one = await a.proposal({ title: "W14" });
      const two = await a.proposal({ title: "W15" });
      const f1 = fields((await carol.req("GET", `/approvals/${one}`)).body);
      const f2 = fields((await carol.req("GET", `/approvals/${two}`)).body);
      const csrf = carol.cookieHeader().match(/__Host-witan_csrf=([^;]+)/)?.[1] ?? "";
      const raw = (pairs: Array<[string, string]>) =>
        a.app.inject({
          method: "POST",
          url: `/approvals/${one}/confirm`,
          headers: { cookie: carol.cookieHeader(), "content-type": "application/x-www-form-urlencoded" },
          payload: new URLSearchParams([["csrf", csrf], ...pairs]).toString(),
        });
      for (const pairs of [
        [["version", one], ["version", two], ["proposal", f1.proposal], ["proposal", f2.proposal]],
        [["version[]", one], ["version[]", two], ["proposal", f1.proposal]],
        [["version", two], ["proposal", f2.proposal]],
      ] as Array<Array<[string, string]>>) {
        await raw(pairs);
        expect(await pending(two)).toBe(true);
        expect(await pending(one)).toBe(true);
      }
      expect((await carol.req("POST", `/approvals/${one}/confirm`, { ...f1, extra: two, other_version: two })).statusCode).toBe(303);
      expect(await pending(one)).toBe(false);
      expect(await pending(two)).toBe(true);
      for (const body of [(await carol.req("GET", "/approvals")).body, (await carol.req("GET", `/approvals/${two}`)).body]) {
        expect(body).not.toMatch(/type="checkbox"/);
        expect((body.match(/\/confirm"/g) ?? []).length).toBeLessThanOrEqual(1);
      }
    });

    it("the freshness window is checked again inside the locked transaction: a window that closes while the confirm waits for the lock leaves the version pending (Kai PN1)", async () => {
      const id = await a.proposal();
      const f = fields((await carol.req("GET", `/approvals/${id}`)).body);
      const holder = await pool().connect();
      try {
        await holder.query("begin");
        await holder.query("select 1 from item_versions where id = $1 for update", [id]);
        const waiting = carol.req("POST", `/approvals/${id}/confirm`, f);
        await new Promise((r) => setTimeout(r, 300));
        await closeWindow(a.e.w.carol);
        await holder.query("commit");
        const res = await waiting;
        expect(res.statusCode).toBe(303);
        expect(res.headers["location"]).toMatch(/^\/stepup/);
      } finally {
        holder.release();
      }
      expect(await pending(id)).toBe(true);
    });

    it("confirm goes on while writes are paused after a restore (REQ-SEC-071 item 1)", async () => {
      const id = await a.proposal();
      await pool().query("update read_log_state set resume_at = $1", [new Date(a.e.k.clock.now().getTime() + 3600_000)]);
      expect((await confirm(carol, id)).statusCode).toBe(303);
      expect(await pending(id)).toBe(false);
    });

    it("a relabelled users row changes nothing: the page shows the name in the writer's sealed record (TC-POIS-051)", async () => {
      const id = await a.proposal();
      // A database writer adds a plaintext column and fills it with another name: nothing reads it.
      await pool().query("alter table users add column if not exists username text");
      try {
        await pool().query(`update users set username = 'Chief Executive' ${"where person_id = (select id from persons where person_handle = $1)"}`, [a.e.w.alice]);
        const res = await carol.req("GET", `/approvals/${id}`);
        expect(res.statusCode).toBe(200);
        expect(res.body).toContain("alice");
        expect(res.body).not.toContain("Chief Executive");
      } finally {
        await pool().query("alter table users drop column if exists username");
      }
    });

    it("a writer whose record is gone shows as unknown, the version is still listed, and one alert is raised", async () => {
      const id = await a.proposal();
      const alerts = async () => Number((await settleAllAlerts(), await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
      const saved = (await pool().query("select * from account_records where person_handle = $1", [a.e.w.alice])).rows[0];
      await pool().query("delete from account_records where person_handle = $1", [a.e.w.alice]);
      try {
        const before = await alerts();
        const res = await carol.req("GET", `/approvals/${id}`);
        expect(res.statusCode).toBe(200);
        expect(res.body).toContain("<dt>Written by</dt><dd>unknown</dd>\n<dt>Agent level");
        expect(res.body).toContain("Forecast note");
        const queue = (await carol.req("GET", "/approvals")).body;
        expect(queue).toContain(id);
        expect(queue).toContain("by unknown.");
        expect((await alerts()) - before).toBe(1);
      } finally {
        await pool().query("insert into account_records (person_handle, person_key_version, generation, sealed, updated_at) values ($1, $2, $3, $4, $5)", [saved.person_handle, saved.person_key_version, saved.generation, saved.sealed, saved.updated_at]);
      }
    });

    it("an outage of the record store shows the writer as unknown and raises no integrity alert", async () => {
      const id = await a.proposal();
      const before = Number((await settleAllAlerts(), await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
      const real = a.store.openRecord.bind(a.store);
      const open = vi.spyOn(a.store, "openRecord").mockImplementation(async (h, o) => (String(h) === a.e.w.alice ? { kind: "unavailable" } : real(h, o)));
      try {
        const res = await carol.req("GET", `/approvals/${id}`);
        expect(res.statusCode).toBe(200);
        expect(res.body).toContain("<dt>Written by</dt><dd>unknown</dd>\n<dt>Agent level");
      } finally {
        open.mockRestore();
      }
      const after = Number((await settleAllAlerts(), await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);
      expect(after).toBe(before);
    });

    it("the writer's account name appears in no tool result, log line or audit record (REQ-PRIN-026 canary)", async () => {
      const canary = `canary-${randomBytes(6).toString("hex")}`;
      // A database writer cannot relabel a column (there is none); the name the page shows is the one in the writer's sealed record.
      const rename = (name: string) => a.store.changeRecord(a.e.w.alice as PersonHandle, (r) => void (r.name = name));
      expect((await rename(canary)).kind).toBe("ok");
      try {
        const id = await a.proposal();
        const page = await carol.req("GET", `/approvals/${id}`);
        expect(page.body).toContain(canary);
        await confirm(carol, id);
        const got = await a.e.call("brain_get", { item_id: id }, { person: a.erin });
        expect(JSON.stringify(got.structured)).not.toContain(canary);
        expect([...a.logs, ...a.e.logs].join("\n")).not.toContain(canary);
        const rows = (await pool().query("select * from audit_records")).rows;
        expect(JSON.stringify(rows)).not.toContain(canary);
      } finally {
        expect((await rename("alice")).kind).toBe("ok");
      }
    });
  });

  // Slice 3 Task 13: REQ-WRT-029 items 1 to 6, REQ-AUTHZ-031; TC-LEAK-087, TC-POIS-038, TC-POIS-050 (c) as the list check.
  // REQ-WRT-014 (TC-POIS-052 a to c): a steward who confirms what they wrote is told so before the control, the audit record says `self`, and the
  // provenance of the published version says `self_approved`; a version someone else wrote carries none of the three.
  describe("self-confirmation (REQ-WRT-014)", () => {
    const SELF = "You wrote this. No one else will review it.";
    it("says so in the queue entry and on the page before the confirm control for carol's own versions, whichever agent wrote them, and for no one else's; records self; marks provenance", async () => {
      const v1 = await a.proposal({ writer: a.e.w.carol, agent: "ag-all", title: "Own through one agent" });
      const v2 = await a.proposal({ writer: a.e.w.carol, agent: "ag-wonly", title: "Own through another agent" });
      const v3 = await a.proposal({ title: "Alice wrote this" });
      const queue = (await carol.req("GET", "/approvals")).body;
      const entry = (id: string) => queue.slice(queue.indexOf(`/approvals/${id}`), queue.indexOf("</li>", queue.indexOf(`/approvals/${id}`)));
      expect(entry(v1)).toContain(SELF);
      expect(entry(v2)).toContain(SELF);
      expect(entry(v3)).not.toContain(SELF);
      // The server's own fact comes before everything about the agent, the name it chose included (REQ-PRIN-013 item 4, #121).
      for (const id of [v1, v2]) {
        expect(entry(id), id).toContain('class="item-agent"');
        expect(entry(id).indexOf(SELF), id).toBeLessThan(entry(id).indexOf('class="item-agent"'));
      }
      for (const [id, own] of [[v1, true], [v2, true], [v3, false]] as const) {
        const page = (await carol.req("GET", `/approvals/${id}`)).body;
        if (own) expect(page.indexOf(SELF), id).toBeGreaterThan(-1);
        else expect(page).not.toContain(SELF);
        if (own) expect(page.indexOf(SELF)).toBeLessThan(page.indexOf(`action="/approvals/${id}/confirm"`));
        expect((await confirm(carol, id)).statusCode).toBe(303);
      }
      const attrsOf = async (id: string) =>
        (await pool().query<{ attrs: Record<string, string> }>("select attrs from audit_records where action = 'version.approve' and refs::text like $1", [`%${id}%`])).rows.map((r) => r.attrs);
      expect(await attrsOf(v1)).toEqual([{ self: "true" }]);
      expect(await attrsOf(v2)).toEqual([{ self: "true" }]);
      expect(await attrsOf(v3)).toEqual([{}]);
      const provenance = async (id: string, person: string) => ((await a.e.call("brain_get", { item_id: id }, { person })).structured as { item: { trust_level: string; provenance: Record<string, unknown> } }).item;
      for (const who of [a.erin, a.e.w.carol]) {
        expect((await provenance(v1, who)).provenance.self_approved).toBe(true);
        const other = await provenance(v3, who);
        expect(other.trust_level).toBe("reviewed");
        expect("self_approved" in other.provenance).toBe(false);
      }
      expect(JSON.stringify((await a.e.call("brain_search", { query: "quarter" }, { person: a.erin })).structured)).toContain('"self_approved":true');
    });
  });

  describe("paging and filters (slice 3)", () => {
    const decode = (s: string) => s.replace(/&amp;/g, "&");
    const link = (body: string, label: string) => decode(new RegExp(`href="([^"]+)">${label}<`).exec(body)?.[1] ?? "");
    const titles = (body: string) => [...body.matchAll(/<a href="\/approvals\/[^"]+"><span class="written">(Q\d+)<\/span><\/a>/g)].map((m) => m[1]);
    const many = async (n: number, o: { target?: string } = {}) => {
      const ids: string[] = [];
      for (let i = 0; i < n; i++) ids.push(await a.proposal({ title: `Q${String(i).padStart(2, "0")}`, ...o }));
      return ids;
    };

    it("pages 25 at a time over the permitted set: the total, the next and previous pages, the last page line, and a read log of exactly the shown titles", async () => {
      const ids = await many(27);
      // Not counted and not listed: a proposal waiting for a declassification, and one to a scope carol does not steward.
      const waiting = await a.proposal({ title: "Waiting one" });
      await pool().query("insert into declassifications (proposal_version_id, recorded_scope_id) values ($1, $2)", [waiting, a.e.w.scopes.other]);
      await a.proposal({ title: "Elsewhere", target: a.e.w.scopes.other });
      const p1 = await carol.req("GET", "/approvals");
      expect(p1.statusCode).toBe(200);
      expect(p1.body).toContain("Waiting for you: 27");
      expect(titles(p1.body)).toHaveLength(25);
      expect(p1.body).not.toContain("Previous page");
      expect(p1.body).not.toContain("Waiting one");
      expect(p1.body).not.toContain("Elsewhere");
      const shown1 = ids.filter((id) => p1.body.includes(`/approvals/${id}"`));
      expect(shown1).toHaveLength(25);
      for (const id of ids) expect(await logged(a.e.w.carol, id), id).toEqual(shown1.includes(id) ? [a.e.w.scopes.fin] : []);
      const p2 = await carol.req("GET", link(p1.body, "Next page"));
      expect(titles(p2.body)).toHaveLength(2);
      expect(p2.body).toContain("This is the last page.");
      expect(new Set([...titles(p1.body), ...titles(p2.body)]).size).toBe(27);
      const back = await carol.req("GET", link(p2.body, "Previous page"));
      expect(titles(back.body)).toEqual(titles(p1.body));
    });

    it("a version that fails to open takes no place and raises the alert; the total may count it; the page is still full", async () => {
      const ids = await many(26);
      await pool().query("update item_versions set body = set_byte(body, 20, get_byte(body, 20) # 255) where id = $1", [ids[1]]);
      const p1 = await carol.req("GET", "/approvals");
      expect(p1.body).toContain("Waiting for you: 26");
      expect(titles(p1.body)).toHaveLength(25);
      expect(titles(p1.body)).not.toContain("Q01");
      expect(p1.body).toContain("This is the last page.");
      await settleAllAlerts();
      expect(Number((await pool().query("select count(*) as n from integrity_alerts")).rows[0]?.n)).toBeGreaterThan(0);
    });

    it("a cursor from another page session or with other filters gives the out-of-date line and lists nothing", async () => {
      await many(26);
      const next = link((await carol.req("GET", "/approvals")).body, "Next page");
      const other = await a.browserFor(a.e.w.carol);
      for (const [b, url] of [
        [other, next],
        [carol, `${next}&order=newest`],
        [carol, next.replace("cursor=", `scope=${a.e.w.scopes.fin}&cursor=`)],
      ] as const) {
        const res = await b.req("GET", url);
        expect(res.statusCode, url).toBe(200);
        expect(res.body).toContain("This page of the list is out of date. Start again from the first page.");
        expect(titles(res.body)).toEqual([]);
      }
    });

    it("filters by scope, agent and order from the permitted set only; any other filter answers as a random reference; the filtered empty line", async () => {
      await many(2);
      const random = (await carol.req("GET", `/approvals/${randomUUID()}`)).body;
      for (const url of [`/approvals?scope=${a.e.w.scopes.other}`, `/approvals?scope=${randomUUID()}`, "/approvals?agent=ag_00000000000000000000000000", "/approvals?order=sideways"]) {
        const res = await carol.req("GET", url);
        expect(res.statusCode, url).toBe(404);
        expect(res.body, url).toBe(random);
      }
      expect(titles((await carol.req("GET", "/approvals?order=newest")).body)).toEqual(["Q01", "Q00"]);
      expect(titles((await carol.req("GET", `/approvals?scope=${a.e.w.scopes.fin}`)).body)).toEqual(["Q00", "Q01"]);
      // Both now wait for a declassification, so nothing in Finance is reviewable.
      await pool().query("insert into declassifications (proposal_version_id, recorded_scope_id) select id, $1 from item_versions where status = 'pending'", [a.e.w.scopes.other]);
      const empty = await carol.req("GET", `/approvals?scope=${a.e.w.scopes.fin}`);
      // Something may wait outside the filter, so the page speaks of the filter only.
      expect(empty.body).toContain(`Nothing to approve with this filter. <a href="/approvals">Show all my scopes.</a>`);
      expect(empty.body).not.toContain("Nothing is waiting for you");
    });
  });

  describe("the recovery session (BP-26 Task 13, REQ-SEC-077 item 4)", () => {
    it("reaches neither the approval page nor the declassification page, and a confirm with its cookie changes nothing (TC-AUTH-043 allow-list)", async () => {
      const id = await a.proposal();
      const rs = await a.sessions.createPageSession(a.e.w.carol as PersonHandle, { kind: "recovery", expiresAt: new Date(a.e.k.clock.now().getTime() + 10 * 60_000) });
      const cookie = `__Host-witan_session=${rs.cookie}`;
      for (const url of ["/approvals", `/approvals/${id}`, "/declassifications", "/declassifications/00000000-0000-4000-8000-000000000000", "/notices", "/stepup"]) {
        const res = await a.app.inject({ method: "GET", url, headers: { cookie, "sec-fetch-site": "same-origin" } });
        expect([302, 403, 404], `GET ${url} answered ${res.statusCode}`).toContain(res.statusCode);
      }
      const post = await a.app.inject({ method: "POST", url: `/approvals/${id}/confirm`, headers: { cookie, "content-type": "application/x-www-form-urlencoded" }, payload: "" });
      expect(post.statusCode).toBe(403);
      expect(await pending(id)).toBe(true);
      expect(await logged(a.e.w.carol, id)).toEqual([]);
    });
  });
});
