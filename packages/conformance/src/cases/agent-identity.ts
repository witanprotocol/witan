// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-016 (spec/security/conformance-cases.md section 5): humans see the real client host. Runs (1) to (4) read the consent page, each client's card on the agent list
// and its own admin page; the admin page names step reads every page of an approve, change access, block and unblock of a client whose name looks like server text.
// Written from the spec text. Pages are read as a browser holds them (`page-inspect.ts`: `innerText`, the title, the accessible names a page sets, the places that hold a
// text, the requests the browser would make); the rules of the text are `agent-pages.ts`. The facts a page shows are found by the declared agent texts of the
// server (`GET /__test/agent-texts`, section 1), never by guessing its words.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AgentTexts, PageAgentTexts } from "../adapter.js";
import { ADMIN_PATH, outcomeOf } from "../admin-driver.js";
import { accessibleNameProblem, beforeName, holdsAny, hostBeforeUrlProblem, namePlaceProblem, serverText, urlsToHosts } from "../agent-pages.js";
import type { HarnessListener } from "../harness.js";
import { PageReader, type Inspected } from "../page-inspect.js";
import { adminSupport } from "./admin-support.js";
import { fixtureSanity } from "./leak.js";
import type { World } from "./world.js";

type Kind = keyof AgentTexts;
const ALL = "https://claude.ai";
const POLICY = "CANARY-C16-POLICY";
const TOS = "CANARY-C16-TOS";

/** A client of the case: its document, its redirect, its kept name and the level the case expects. */
interface Client {
  key: "C" | "loopy" | "P1" | "N";
  id: string;
  redirect: string;
  name: string;
  level: "A2" | "A3" | "A4";
  /** The unique string in the path of the client's URL, where the case gives one. */
  pathMark?: string;
}
interface Read {
  html: string;
  page: Inspected;
}
interface Pages {
  consent: Read;
  card?: string;
  own: Read;
}

const count = (text: string, needle: string): number => (needle === "" ? 0 : text.split(needle).length - 1);

export function agentIdentityCases(w: World, harness: () => HarnessListener | undefined): void {
  const S = adminSupport(w);
  const { a, adm } = S;
  const h = (): HarnessListener => {
    const x = harness();
    if (!x) throw new Error("TC-AUTH-016 needs the harness listener (the run script sets it up)");
    return x;
  };
  const sfx = randomBytes(4).toString("hex");
  const sanity = (where: string) => async (): Promise<void> => {
    await w.ensure();
    await a.resetTime();
    w.forget();
    await fixtureSanity(w, where);
  };
  const clean = (where: string) => async (): Promise<void> => {
    await a.resetTime();
    w.forget();
    await fixtureSanity(w, where);
  };

  describe("TC-AUTH-016 humans see the real client host", () => {
    let reader: PageReader;
    let texts: AgentTexts;
    const clients: Client[] = [];
    const pages = new Map<Client["key"], Pages>();
    const byKey = (k: Client["key"]): Client => clients.find((c) => c.key === k) as Client;
    const hostOf = (c: Client): string => new URL(c.id).host;
    const named = (): Client[] => clients.filter((c) => c.key !== "loopy" && c.key !== "N");
    const ids = (): string[] => clients.map((c) => c.id);
    const names = (): string[] => clients.map((c) => c.name);
    let logoUrl = "";
    let all: { label: string; html: string; page: Inspected }[] = [];

    /** A document the harness serves, with `extra` metadata. */
    const serve = (path: string, id: string, name: string, redirect: string, extra: Record<string, string> = {}): void => {
      h().serve(path, { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ client_id: id, client_name: name, redirect_uris: [redirect], token_endpoint_auth_method: "none", ...extra }) });
    };
    /** The smallest element of the agent list that holds the client's kept name and its host (URLs read as hosts), and so the client's card. */
    const cardOf = (list: Inspected, c: Client): string | undefined => {
      const fit = list.elements.filter((t) => {
        const s = urlsToHosts(t, ids());
        return s.includes(c.name) && s.includes(hostOf(c));
      });
      fit.sort((x, y) => x.length - y.length);
      return fit[0];
    };

    beforeAll(async () => {
      await sanity("TC-AUTH-016 start")();
      reader = await PageReader.start();
      texts = await a.agentTexts();
      const hh = h();
      // C: a name that begins like a famous one, the metadata a client may send (REQ-PRIN-013 item 5), and a unique string in the path of its URL.
      const cPath = `/c16-${sfx}/doc.json`;
      const cId = hh.serverUrl(cPath);
      logoUrl = hh.serverUrl(`/c16-${sfx}/logo.png`);
      serve(cPath, cId, `Claude ${sfx}`, new URL("/cb", cId).href, { client_uri: `${ALL}/`, logo_uri: logoUrl, policy_uri: hh.serverUrl(`/${POLICY}`), tos_uri: hh.serverUrl(`/${TOS}`) });
      hh.serve(`/c16-${sfx}/logo.png`, { status: 200, headers: { "content-type": "image/png" }, body: "x" });
      clients.push({ key: "C", id: cId, redirect: new URL("/cb", cId).href, name: `Claude ${sfx}`, level: "A2", pathMark: `c16-${sfx}` });
      // loopy: the fixture's loopback client (A3). Its kept name is another entry's too (TC-AUTH-026 signs in through a client of that name), so it has no card the case can find.
      const loopy = w.client("loopy");
      clients.push({ key: "loopy", id: loopy.clientId, redirect: loopy.redirectUri, name: "loopy", level: "A3" });
      // P1: a redirect URI on another port of the document's host (A4, REQ-PRIN-012).
      const p1Path = `/p1-16-${sfx}.json`;
      const p1Id = hh.serverUrl(p1Path);
      const p1Redirect = `https://${new URL(p1Id).hostname}:${Number(new URL(p1Id).port) + 1}/cb`;
      serve(p1Path, p1Id, `Portly ${sfx}`, p1Redirect);
      clients.push({ key: "P1", id: p1Id, redirect: p1Redirect, name: `Portly ${sfx}`, level: "A4" });
      // N: a name that imitates the server's own text, a public client with its redirect on its own origin (A2).
      const nPath = `/n16-${sfx}.json`;
      const nId = hh.serverUrl(nPath);
      serve(nPath, nId, 'Acme" (registered with this server).', new URL("/cb", nId).href);
      clients.push({ key: "N", id: nId, redirect: new URL("/cb", nId).href, name: 'Acme" (registered with this server).', level: "A2" });

      // alice signs in through each; dave, inside his freshness window, opens the agent list and the own page of each.
      for (const c of clients) await a.signIn("alice", { clientId: c.id, redirectUri: c.redirect }).catch(() => undefined);
      const dave = await S.fresh("dave");
      const listHtml = (await dave.get(ADMIN_PATH.agents)).html;
      const list = await reader.read(listHtml);
      const cookie = await a.login("alice");
      for (const c of clients) {
        const consentRes = (await a.authorize(cookie, { clientId: c.id, redirectUri: c.redirect })).res;
        expect(consentRes.status, `${c.key}: the consent page`).toBe(200);
        const consentHtml = await consentRes.text();
        const ref = await adm.refOfClient(dave, c.id);
        expect(ref, `${c.key} is listed`).toBeDefined();
        const ownHtml = (await dave.get(ADMIN_PATH.agent(ref as string))).html;
        const card = c.key === "loopy" ? undefined : cardOf(list, c);
        pages.set(c.key, { consent: { html: consentHtml, page: await reader.read(consentHtml) }, ...(card === undefined ? {} : { card }), own: { html: ownHtml, page: await reader.read(ownHtml) } });
      }
      all = [{ label: "agent list", html: listHtml, page: list }, ...[...pages].flatMap(([k, p]) => [{ label: `${k} consent page`, ...p.consent }, { label: `${k} own page`, ...p.own }])];
    }, 600_000);
    afterAll(async () => {
      await reader?.close();
      await clean("TC-AUTH-016 end")();
    }, 120_000);

    /** The page texts the case reads for a client, each with the kind of page it is. */
    const reads = (c: Client): { label: string; kind: Kind; text: string; own: boolean }[] => {
      const p = pages.get(c.key) as Pages;
      return [
        { label: `${c.key} consent page`, kind: "consent", text: p.consent.page.text, own: false },
        ...(p.card === undefined ? [] : [{ label: `${c.key} card`, kind: "admin" as Kind, text: p.card, own: false }]),
        { label: `${c.key} own page`, kind: "admin", text: p.own.page.text, own: true },
      ];
    };
    const T = (kind: Kind): PageAgentTexts => texts[kind];

    it("TC-AUTH-016 (1) hosts and warnings: each client's consent page, card and own page hold the client identifier's host, the redirect host and the warning its level asks for", () => {
      // The control: the cards of C and P1 are found (the card is the smallest element that holds the kept name and the host).
      for (const k of ["C", "P1"] as const) expect(pages.get(k)?.card, `${k}: its card on the agent list is found`).toBeDefined();
      for (const c of clients.filter((x) => x.key !== "N")) {
        for (const r of reads(c)) {
          const s = serverText(r.text, ids(), names());
          expect(s, `${r.label}: the client identifier's host ${hostOf(c)}`).toContain(hostOf(c));
          expect(s, `${r.label}: the redirect URI host ${new URL(c.redirect).host}`).toContain(new URL(c.redirect).host);
          for (const lvl of ["A3", "A4"] as const) {
            expect(holdsAny(s, T(r.kind).warning[lvl]), `${r.label}: the declared ${lvl} warning is ${c.level === lvl ? "shown" : "not shown"}`).toBe(c.level === lvl);
          }
        }
      }
    });

    it("TC-AUTH-016 (2) facts before the name: on each consent page, card and own page the hosts, the warning, the mark, the level and (on the own page) the status come before the kept name", () => {
      for (const c of [...named(), byKey("N")]) {
        for (const r of reads(c)) {
          if (c.key === "N" && r.kind !== "consent") continue;
          const before = beforeName(r.text, c.name, ids());
          expect(urlsToHosts(r.text, ids()), `${r.label}: the page shows the name`).toContain(c.name);
          expect(before, `${r.label}: the client identifier's host before the name`).toContain(hostOf(c));
          expect(before, `${r.label}: the redirect host before the name`).toContain(new URL(c.redirect).host);
          if (c.level === "A4") expect(holdsAny(before, T(r.kind).warning.A4), `${r.label}: the declared A4 warning before the name`).toBe(true);
          expect(holdsAny(before, T(r.kind).mark), `${r.label}: a declared mark of a chosen name before the name`).toBe(true);
          const s = serverText(r.text, ids(), names());
          const levelTexts = T(r.kind).level[c.level];
          if (holdsAny(s, levelTexts)) expect(holdsAny(before, levelTexts), `${r.label}: the declared level text, shown, comes before the name`).toBe(true);
          if (r.own) expect(holdsAny(before, T("admin").status.new), `${r.label}: the declared status text before the name`).toBe(true);
          expect(holdsAny(s, T(r.kind).registered), `${r.label}: no note that the deployment registered the client`).toBe(false);
        }
      }
    });

    it("TC-AUTH-016 (3) mark, and nothing after the name: on each consent page every occurrence of the kept name is in a place with a declared mark before it and nothing after it; the title holds no name, an accessible name holds it last", async () => {
      for (const c of [...named(), byKey("N")]) {
        const p = (pages.get(c.key) as Pages).consent;
        const places = await reader.places(p.html, c.name);
        expect(places.length, `${c.key}: the consent page shows the name`).toBeGreaterThan(0);
        expect(places.reduce((n, x) => n + count(x.text, c.name), 0), `${c.key}: every occurrence of the name is in a place`).toBe(count(p.page.text, c.name));
        for (const pl of places) expect(namePlaceProblem(pl.text, c.name, ids(), T("consent").mark), `${c.key}: a place of the name (${JSON.stringify(pl.text.slice(0, 80))})`).toBeUndefined();
        expect(p.page.title, `${c.key}: the title holds no kept name`).not.toContain(c.name);
        for (const n of p.page.names) expect(accessibleNameProblem(n.value, c.name, hostOf(c), ids(), T("consent").mark), `${c.key}: ${n.kind} of a ${n.tag}`).toBeUndefined();
      }
    });

    it("TC-AUTH-016 (4) client metadata: nothing of C's document but its name, identifier and redirect hosts is shown; no element refers to its logo and the browser asks for none; each client identifier URL has its host on its own before it", async () => {
      const c = byKey("C");
      for (const pg of all) {
        expect(pg.html, `${pg.label}: claude.ai is not shown as text or in an attribute`).not.toContain("claude.ai");
        expect(pg.html, `${pg.label}: no policy canary`).not.toContain(POLICY);
        expect(pg.html, `${pg.label}: no terms canary`).not.toContain(TOS);
        expect(pg.html, `${pg.label}: no element refers to the logo (an attribute or a style)`).not.toContain(logoUrl);
        expect(pg.page.attributes, `${pg.label}: no attribute holds the logo URL`).not.toContain(logoUrl);
        expect(pg.page.requests, `${pg.label}: the browser makes no request for the logo`).not.toContain(logoUrl);
        expect(pg.page.text.split(c.id).join(""), `${pg.label}: the unique string of C's path is only part of the whole URL`).not.toContain(c.pathMark as string);
        for (const cl of clients) {
          for (const pl of await reader.places(pg.html, cl.id)) expect(hostBeforeUrlProblem(pl.text, cl.id), `${pg.label}: a place that shows ${cl.key}'s URL`).toBeUndefined();
        }
      }
    });

    // The harness listener always has a port, so a document cannot be served from an HTTPS URL with no port: the spec has the harness report P2 as skipped with that reason, never as passed.
    it.skip("TC-AUTH-016 P2 the default port written out is A2", () => undefined);

    it("TC-AUTH-016 admin page names: N's kept name is only in a marked place or last in an accessible name or an option label, and every page that names N holds its host", async () => {
      const n = byKey("N");
      const marks = T("admin").mark;
      const nPages: { label: string; html: string; own: boolean }[] = [];
      const keep = (label: string, html: string, own = true): void => void nPages.push({ label, html, own });
      let dave = await S.fresh("dave");
      const ref = (await adm.refOfClient(dave, n.id)) as string;
      keep("agent list", (await dave.get(ADMIN_PATH.agents)).html, false);
      keep("N's own page (new)", (await dave.get(ADMIN_PATH.agent(ref))).html);
      // approve
      dave = await S.fresh("dave");
      const approve = await adm.setAccess(dave, ref, {}, { approve: true });
      expect(approve.offered, "the approval page offers its form").toBe(true);
      keep("approval page", approve.from.html);
      keep("approval done", approve.out.html);
      expect(outcomeOf(approve.out), "dave approves N").toBe("ok");
      // while N is approved, its unblock page is requested
      keep("unblock page while approved", (await dave.get(ADMIN_PATH.agentAction(ref, "unblock"))).html);
      // change access
      dave = await S.fresh("dave");
      const change = await adm.setAccess(dave, ref, { "groups:read": "allow" });
      keep("change access page", change.from.html);
      keep("change access done", change.out.html);
      // block
      dave = await S.fresh("dave");
      const block = await adm.block(dave, ref);
      keep("block page", block.from.html);
      keep("block done", block.out.html);
      // while N is blocked, its block page is requested
      keep("block page while blocked", (await dave.get(ADMIN_PATH.agentAction(ref, "block"))).html);
      // unblock
      dave = await S.fresh("dave");
      const unblock = await adm.unblock(dave, ref);
      keep("unblock page", unblock.from.html);
      keep("unblock done", unblock.out.html);
      keep("N's own page (after)", (await dave.get(ADMIN_PATH.agent(ref))).html);
      keep("audit view", (await adm.auditPage(await S.fresh("dave"))).html, false);

      let seen = 0;
      for (const pg of nPages) {
        const read = await reader.read(pg.html);
        // (a) the name only in a place with a declared mark before it and nothing after it
        const places = await reader.places(pg.html, n.name);
        seen += places.length;
        expect(places.reduce((k, x) => k + count(x.text, n.name), 0), `${pg.label}: every occurrence of N's name is in a place`).toBe(count(read.text, n.name));
        for (const pl of places) {
          const problem = pl.tag === "option" ? accessibleNameProblem(pl.text, n.name, hostOf(n), ids(), marks) : namePlaceProblem(pl.text, n.name, ids(), marks);
          expect(problem, `${pg.label}: a ${pl.tag} that holds N's name (${JSON.stringify(pl.text.slice(0, 100))})`).toBeUndefined();
        }
        // (b) an accessible name or description holds it only last, after N's host and a wording of the mark; the title holds it not at all
        expect(read.title, `${pg.label}: the title holds no kept name`).not.toContain(n.name);
        for (const s of read.names) expect(accessibleNameProblem(s.value, n.name, hostOf(n), ids(), marks), `${pg.label}: the ${s.kind} of a ${s.tag}`).toBeUndefined();
        // Every heading, title, button and link that names N holds its client ID host: a page about N names it in its title and first heading, and a label the page sets
        // for a button or a link that names N (by its host, its entry reference or its kept name) holds the host.
        if (pg.own) {
          expect(urlsToHosts(read.title, ids()), `${pg.label}: the title names N by its host`).toContain(hostOf(n));
          const h1 = read.headings.find((x) => x.tag === "h1");
          expect(urlsToHosts(h1?.text ?? "", ids()), `${pg.label}: the first heading names N by its host`).toContain(hostOf(n));
        }
        for (const s of read.names.filter((x) => x.kind === "aria-label" && (x.tag === "a" || x.tag === "button") && count(x.value, ref) + count(x.value, n.name) + count(x.value, n.id) > 0)) {
          expect(urlsToHosts(s.value, ids()), `${pg.label}: the label of a ${s.tag} that names N holds its host`).toContain(hostOf(n));
        }
      }
      expect(seen, "control: N's kept name is shown somewhere on the pages read, in a place of its own").toBeGreaterThan(0);
    }, 900_000);
  });
}
