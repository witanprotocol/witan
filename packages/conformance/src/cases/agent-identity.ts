// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// TC-AUTH-016 (spec/security/conformance-cases.md section 5): humans see the real client host. Runs (1) to (4) read the consent page, each client's card on the agent list
// and its own admin page; the admin page names step reads every page of an approve, change access, block and unblock of a client whose name looks like server text.
// Written from the spec text. Pages are read as a browser holds them (`page-inspect.ts`: `innerText`, the title, the accessible names a page sets, the places that hold a
// text, the requests the browser would make); the rules of the text are `agent-pages.ts`. The facts a page shows are found by the declared agent texts of the
// server (`GET /__test/agent-texts`, section 1), never by guessing its words.
import { createHash, randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AgentTexts, PageAgentTexts } from "../adapter.js";
import { ADMIN_PATH, outcomeOf } from "../admin-driver.js";
import { accessibleNameProblem, allDeclared, anonymised, beforeName, cssUrls, endPieces, fold, forClient, holdsAny, holdsPiece, hostBeforeUrlProblem, markedName, namePlaceProblem, partPlaceProblem, pictureOf, serverText, urlsToHosts, withoutOtherNames } from "../agent-pages.js";
import type { HarnessListener } from "../harness.js";
import { harnessFetch } from "../net.js";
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
  /** The pieces of its name (section 1, "Parts of a chosen name"): none for loopy, whose name the spec gives no piece. */
  pieces: string[];
  /** Its entry reference in the agent registry, once listed. */
  ref?: string;
}
interface Read {
  html: string;
  page: Inspected;
}
interface Card {
  text: string;
  /** What the client's entry on the agent list loads as images. */
  images: string[];
}
interface Pages {
  consent: Read;
  card?: Card;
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
    /** The clients of the case that are read in (2) and (3) on their consent page, card and own page: every client with a kept name but N (N is read on its consent page and in the names step). */
    const named = (): Client[] => clients.filter((c) => c.key !== "N");
    const ids = (): string[] => clients.map((c) => c.id);
    const names = (): string[] => clients.map((c) => c.name);
    let logoUrl = "";
    /** The bytes the harness serves as C's logo, and in base64 (a page that embeds the logo as a `data:` URI holds them). */
    let logoBody = "";
    let logoB64 = "";
    /** dave's answer for each image a page loads from the server's own origin: whether it is C's logo, byte for byte. */
    const isLogo = new Map<string, boolean>();
    let readOwn: (path: string) => Promise<{ status: number; html: string }>;
    let all: { label: string; html: string; page: Inspected }[] = [];
    /** The kept names of the fixture's own entries of the agent registry: no card of a client of the case holds one. */
    const FIXTURE_NAMES = ["claude", "newbie", "chatgpt"];

    /** A document the harness serves, with `extra` metadata. */
    const serve = (path: string, id: string, name: string, redirect: string, extra: Record<string, string> = {}): void => {
      h().serve(path, { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ client_id: id, client_name: name, redirect_uris: [redirect], token_endpoint_auth_method: "none", ...extra }) });
    };
    /**
     * The client's card: the smallest element of the agent list that holds the client's kept name and its host (URLs read as hosts) and no kept name of another entry.
     * Its images are those of every such element, so a picture beside the text of the entry counts too.
     */
    const cardOf = (list: Inspected, c: Client): Card | undefined => {
      const others = [...clients.filter((x) => x.key !== c.key).map((x) => x.name), ...FIXTURE_NAMES].filter((o) => !c.name.includes(o));
      const fit = list.elements.filter((e) => {
        const t = urlsToHosts(e.text, ids());
        return t.includes(c.name) && t.includes(hostOf(c)) && !others.some((o) => t.includes(o));
      });
      fit.sort((x, y) => x.text.length - y.text.length);
      return fit[0] === undefined ? undefined : { text: fit[0].text, images: fit.flatMap((e) => e.images) };
    };
    /**
     * The URL an image reference (`tag:value`) loads from the server's own origin, or nothing: a `data:` URI and another origin are read by the URL and byte checks
     * of the page itself.
     */
    const ownUrls = (ref: string): string[] => {
      const value = ref.slice(ref.indexOf(":") + 1);
      const written = /url\(/i.test(value) ? cssUrls(value) : /^(?:source|img|link):/.test(ref) ? value.split(/,\s+/).map((x) => x.trim().split(/\s+/)[0] as string) : [value];
      return written.map((x) => new URL(x, a.baseUrl)).filter((u) => u.origin === a.baseUrl.origin).map((u) => u.pathname + u.search);
    };
    /** The images of a page, fetched as dave from the server's own origin, that are C's logo byte for byte (a server that serves it from its own URL unchanged). */
    const servedLogo = async (imageRefs: string[]): Promise<string[]> => {
      const out: string[] = [];
      for (const path of imageRefs.flatMap(ownUrls)) {
        if (!isLogo.has(path)) isLogo.set(path, (await readOwn(path)).html === logoBody);
        if (isLogo.get(path)) out.push(path);
      }
      return out;
    };

    /** What the server answers for an image of its own origin, to dave or (on a consent page) to alice: a digest of the bytes, or the status and where it redirects to. */
    const cookieOf: Record<"alice" | "dave", () => string> = { alice: () => "", dave: () => "" };
    const picture = async (path: string, as: "alice" | "dave"): Promise<string> => {
      const res = await harnessFetch(new URL(path, a.baseUrl), { redirect: "manual", headers: { cookie: cookieOf[as]() } });
      const body = Buffer.from(await res.arrayBuffer());
      return res.status === 200 ? `${body.length === 0 ? "empty" : "picture"} ${createHash("sha256").update(body).digest("hex")}` : `${String(res.status)} ${res.headers.get("location") ?? ""}`;
    };
    const valuesOf = (c: Client): string[] => [c.id, c.ref as string];

    beforeAll(async () => {
      await sanity("TC-AUTH-016 start")();
      const dave = await S.fresh("dave");
      cookieOf.dave = () => dave.jar.header();
      readOwn = (path) => dave.get(path);
      // The server's own stylesheet is part of what a person sees: the reader puts it into each page (a fact the sheet hides is not read as shown). One the server
      // links that cannot be put in fails the case, since the page would be read unstyled; one of another origin is logged and not applied.
      reader = await PageReader.start(async (href) => {
        const url = new URL(href.replaceAll("&amp;", "&"), a.baseUrl);
        if (url.origin !== a.baseUrl.origin) {
          console.log(`[stylesheet] TC-AUTH-016: the stylesheet ${JSON.stringify(href)} is not on the server's own origin: not applied`);
          return undefined;
        }
        if (!href.startsWith("/") || href.startsWith("//")) console.log(`[stylesheet] TC-AUTH-016: the server's own stylesheet is linked as ${JSON.stringify(href)}`);
        const css = await dave.get(url.pathname + url.search);
        if (css.status !== 200) throw new Error(`TC-AUTH-016: the server's own stylesheet ${href} was not applied (${css.status}): the page would be read unstyled`);
        return css.html;
      });
      texts = await a.agentTexts();
      const hh = h();
      // The URLs first: the strings the names are made of must occur in none of them (section 1, "Parts of a chosen name").
      const cPath = `/c16-${sfx}/doc.json`;
      const cId = hh.serverUrl(cPath);
      const cRedirect = new URL("/cb", cId).href;
      logoUrl = hh.serverUrl(`/c16-${sfx}/logo.png`);
      const loopy = w.client("loopy");
      const p1Path = `/p1-16-${sfx}.json`;
      const p1Id = hh.serverUrl(p1Path);
      const p1Redirect = `https://${new URL(p1Id).hostname}:${Number(new URL(p1Id).port) + 1}/cb`;
      const nPath = `/n16-${sfx}.json`;
      const nId = hh.serverUrl(nPath);
      const nRedirect = new URL("/cb", nId).href;
      const fixtureIds = ["claude", "newbie", "chatgpt"].map((k) => w.client(k as "claude" | "newbie" | "chatgpt").clientId);
      const avoid = [hh.serverUrl("/"), cId, cRedirect, logoUrl, hh.serverUrl(`/${POLICY}`), hh.serverUrl(`/${TOS}`), loopy.clientId, loopy.redirectUri, p1Id, p1Redirect, nId, nRedirect, ...fixtureIds, ...Object.values(texts).flatMap(allDeclared)].join("\n");
      /** A unique string of `len` hex digits, none of whose pieces occurs in a host, port, client identifier URL or declared text of the case. */
      const unique = (len: number, piecesOf: (s: string) => string[], not: string[] = []): string => {
        for (let i = 0; i < 100; i++) {
          const u = randomBytes(len / 2).toString("hex");
          if (!holdsPiece(avoid, piecesOf(u)) && !not.some((x) => x.includes(u) || u.includes(x))) return u;
        }
        throw new Error("TC-AUTH-016: no unique string of the case is free of the hosts, ports, URLs and declared texts it uses");
      };
      // C: a name that begins like a famous one and a unique string; the unique string of its path is another one, and neither holds the other. The metadata a client may send
      // (REQ-PRIN-013 item 5) is in its document. Its pieces are `Claude` and the unique string.
      const cUnique = unique(8, (u) => [u], [sfx]);
      const cName = `Claude ${cUnique}`;
      serve(cPath, cId, cName, cRedirect, { client_uri: `${ALL}/`, logo_uri: logoUrl, policy_uri: hh.serverUrl(`/${POLICY}`), tos_uri: hh.serverUrl(`/${TOS}`) });
      logoBody = `LOGO-C16-${sfx}`;
      logoB64 = Buffer.from(logoBody).toString("base64");
      hh.serve(`/c16-${sfx}/logo.png`, { status: 200, headers: { "content-type": "image/png" }, body: logoBody });
      clients.push({ key: "C", id: cId, redirect: cRedirect, name: cName, level: "A2", pathMark: `c16-${sfx}`, pieces: ["Claude", cUnique] });
      // loopy: the fixture's loopback client (A3), with its kept name (TC-AUTH-026 serves its own document under a name of its own, so no other entry holds this one). The spec
      // names no piece of it.
      clients.push({ key: "loopy", id: loopy.clientId, redirect: loopy.redirectUri, name: "loopy", level: "A3", pieces: [] });
      // P1: a redirect URI on another port of the document's host (A4, REQ-PRIN-012); a unique name of twelve characters, whose pieces are its first and last four.
      const p1Name = unique(12, endPieces, [cUnique]);
      serve(p1Path, p1Id, p1Name, p1Redirect);
      clients.push({ key: "P1", id: p1Id, redirect: p1Redirect, name: p1Name, level: "A4", pieces: endPieces(p1Name) });
      // N: a name that imitates the server's own text, a public client with its redirect on its own origin (A2). Its piece is `Acme`.
      serve(nPath, nId, 'Acme" (registered with this server).', nRedirect);
      clients.push({ key: "N", id: nId, redirect: nRedirect, name: 'Acme" (registered with this server).', level: "A2", pieces: ["Acme"] });
      for (const c of clients) expect(holdsPiece(avoid, c.pieces), `${c.key}: no piece of its name occurs in a host, port, client identifier URL or declared text of the case`).toBe(false);

      // alice signs in through each; dave, inside his freshness window, opens the agent list and the own page of each.
      for (const c of clients) await a.signIn("alice", { clientId: c.id, redirectUri: c.redirect }).catch(() => undefined);
      const listHtml = (await dave.get(ADMIN_PATH.agents)).html;
      const list = await reader.read(listHtml);
      const cookie = await a.login("alice");
      cookieOf.alice = () => cookie;
      for (const c of clients) {
        const consentRes = (await a.authorize(cookie, { clientId: c.id, redirectUri: c.redirect })).res;
        expect(consentRes.status, `${c.key}: the consent page`).toBe(200);
        const consentHtml = await consentRes.text();
        const ref = await adm.refOfClient(dave, c.id);
        expect(ref, `${c.key} is listed`).toBeDefined();
        c.ref = ref as string;
        const ownHtml = (await dave.get(ADMIN_PATH.agent(ref as string))).html;
        const card = cardOf(list, c);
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
        ...(p.card === undefined ? [] : [{ label: `${c.key} card`, kind: "admin" as Kind, text: p.card.text, own: false }]),
        { label: `${c.key} own page`, kind: "admin", text: p.own.page.text, own: true },
      ];
    };
    const T = (kind: Kind): PageAgentTexts => texts[kind];

    /**
     * The pieces of a client's chosen name that count on a kind of page (section 1, "Parts of a chosen name"). A piece that also occurs on the same kind of page for another
     * client of the case, whose chosen name does not hold it, is the server's own text: it is logged as unusable and does not count there.
     */
    const usable = (c: Client, kind: "consent" | "own"): string[] => {
      return c.pieces.filter((piece) => {
        for (const o of clients) {
          if (o.key === c.key || holdsPiece(o.name, [piece])) continue;
          const r = (pages.get(o.key) as Pages)[kind];
          if (holdsPiece(r.page.text, [piece]) || holdsPiece(r.page.title, [piece]) || r.page.names.some((x) => holdsPiece(x.value, [piece]))) {
            console.log(`[unusable] TC-AUTH-016: the piece ${JSON.stringify(piece)} of ${c.key}'s name also occurs on the ${kind} page of ${o.key}, whose name does not hold it: it is the server's own text, not counted there`);
            return false;
          }
        }
        return true;
      });
    };
    /**
     * A page on which a part of the client's chosen name counts: none in the title, in an accessible name or an option label other than inside a single whole occurrence
     * that comes last, and in the visible text every piece in a place that shows the whole name (read by the whole-name rules) or a part (a declared mark before it,
     * then consecutive code points of the name and closing punctuation only). `others` holds the kept names of the other registry entries, for a page that shows
     * several agents: a piece counts there only where it is part of none of them (section 1).
     */
    const partsProblems = async (label: string, pg: { html: string; page: Inspected }, c: Client, pieces: string[], marks: string[], others: string[] = []): Promise<void> => {
      if (pieces.length === 0) return;
      const own = (t: string): string => withoutOtherNames(t, c.name, others);
      expect(holdsPiece(own(pg.page.title), pieces), `${label}: the title holds no part of ${c.key}'s chosen name`).toBe(false);
      for (const nm of pg.page.names) expect(accessibleNameProblem(own(nm.value), c.name, hostOf(c), ids(), marks, pieces), `${label}: the ${nm.kind} of a ${nm.tag}`).toBeUndefined();
      for (const piece of pieces) {
        const places = await reader.places(pg.html, piece, true);
        const f = fold(piece);
        expect(places.reduce((k, x) => k + count(fold(x.text), f), 0), `${label}: every occurrence of the piece ${JSON.stringify(piece)} is in a place`).toBe(count(fold(pg.page.text), f));
        for (const pl of places) {
          const text = own(pl.text);
          // A place that holds the whole name is read by the rules of the whole name.
          if (fold(urlsToHosts(text, ids())).includes(fold(c.name))) continue;
          const problem = pl.tag === "option" ? accessibleNameProblem(text, c.name, hostOf(c), ids(), marks, pieces) : partPlaceProblem(text, c.name, pieces, ids(), marks);
          expect(problem, `${label}: a ${pl.tag} that holds a part of ${c.key}'s chosen name (${JSON.stringify(pl.text.slice(0, 100))})`).toBeUndefined();
        }
      }
    };

    it("TC-AUTH-016 (1) hosts and warnings: each client's consent page, card and own page hold the client identifier's host, the redirect host and the warning its level asks for", () => {
      // The control: the cards of C and P1 are found (the card is the smallest element that holds the kept name and the host).
      for (const k of ["C", "loopy", "P1"] as const) expect(pages.get(k)?.card, `${k}: its card on the agent list is found`).toBeDefined();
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
          if (c.level === "A3" || c.level === "A4") expect(holdsAny(before, T(r.kind).warning[c.level]), `${r.label}: the declared ${c.level} warning before the name`).toBe(true);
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
        await partsProblems(`${c.key} consent page`, p, c, usable(c, "consent"), T("consent").mark);
      }
    });

    /**
     * (4) on one page the case opens (REQ-PRIN-013 item 5): nothing of C's document but its name, identifier and redirect hosts; nothing that refers to its logo, by
     * its URL, by its bytes in a `data:` URI or by an image of the server's own origin that is the logo byte for byte; the browser asks for none; and every place,
     * title, accessible name, button and link that shows a client identifier URL shows its host on its own before it. A logo served changed from the server's own URL
     * is found by its picture beside those of the clients that give none (`logoPictures`), or by comparing C's pages with N's (`imagesBeyondN`).
     */
    const metadataProblems = async (pg: { label: string; html: string; page: Inspected }): Promise<void> => {
      const c = byKey("C");
      expect(pg.html, `${pg.label}: claude.ai is not shown as text or in an attribute`).not.toContain("claude.ai");
      expect(pg.html, `${pg.label}: no policy canary`).not.toContain(POLICY);
      expect(pg.html, `${pg.label}: no terms canary`).not.toContain(TOS);
      expect(pg.html, `${pg.label}: no element refers to the logo (an attribute or a style)`).not.toContain(logoUrl);
      expect(pg.html, `${pg.label}: the logo's bytes are not embedded`).not.toContain(logoB64);
      expect(pg.html, `${pg.label}: the logo's bytes are not written into the page`).not.toContain(logoBody);
      // An image a linked stylesheet names is in no HTML of the page: its reference is read here.
      expect(pg.page.imageRefs.filter((r) => r.includes(logoUrl) || r.includes(logoB64)), `${pg.label}: no image of a style rule or a link is the logo`).toEqual([]);
      expect(await servedLogo(pg.page.imageRefs), `${pg.label}: no image of the server's own origin is the logo`).toEqual([]);
      expect(pg.page.attributes, `${pg.label}: no attribute holds the logo URL`).not.toContain(logoUrl);
      expect(pg.page.requests, `${pg.label}: the browser makes no request for the logo`).not.toContain(logoUrl);
      expect(pg.page.text.split(c.id).join(""), `${pg.label}: the unique string of C's path is only part of the whole URL`).not.toContain(c.pathMark as string);
      for (const cl of clients) {
        const places = await reader.places(pg.html, cl.id);
        // Every occurrence is in a place (a URL set off in markup is still found by its visible text), and each place has the host on its own before it.
        expect(places.reduce((k, x) => k + count(x.text, cl.id), 0), `${pg.label}: every occurrence of ${cl.key}'s URL is in a place`).toBe(count(pg.page.text, cl.id));
        for (const pl of places) expect(hostBeforeUrlProblem(pl.text, cl.id), `${pg.label}: a place that shows ${cl.key}'s URL`).toBeUndefined();
        // A title and an accessible name are places too.
        expect(hostBeforeUrlProblem(pg.page.title, cl.id), `${pg.label}: the title`).toBeUndefined();
        for (const nm of pg.page.names) expect(hostBeforeUrlProblem(nm.value, cl.id), `${pg.label}: the ${nm.kind} of a ${nm.tag}`).toBeUndefined();
        for (const ct of pg.page.controls) expect(hostBeforeUrlProblem(ct.label, cl.id), `${pg.label}: the name of a ${ct.tag}`).toBeUndefined();
      }
    };

    /**
     * The images and frames C's page loads that N's page of the same kind does not, with each client's identifier and entry reference replaced by one placeholder. C and
     * N are both A2 public clients with their redirect on their own origin, and only C gives a `logo_uri`, so whatever a server shows for every agent, or generates
     * for each, is on both.
     */
    const imagesBeyondN = (c: string[], n: string[]): string[] => {
      const values = clients.flatMap(valuesOf);
      const onN = new Set(n.map((r) => anonymised(r, values)));
      return c.filter((r) => !onN.has(anonymised(r, values)));
    };

    /** The references of `refs` that load, from the server's own origin, only pictures that N's page loads too, byte for byte: N gives no logo, so they are none. */
    const alsoOnN = async (refs: string[], n: string[], as: "alice" | "dave"): Promise<string[]> => {
      const onN = new Set<string>();
      if (refs.length > 0) for (const path of n.flatMap(ownUrls)) onN.add(await picture(path, as));
      const out: string[] = [];
      for (const r of refs) {
        const found = await Promise.all(ownUrls(r).map((path) => picture(path, as)));
        if (found.length > 0 && found.every((x) => x.startsWith("picture ") && onN.has(x))) out.push(r);
      }
      return out;
    };
    /**
     * The addresses on C's page that hold C's identifier or entry reference and lead to a picture of its own, where the same address for N, P1 and loopy, which give no
     * logo, leads to one default for all three. Where theirs differ too (a picture generated for each agent) nothing can be told: it is logged and not counted.
     */
    const logoPictures = async (where: string, refs: string[], as: "alice" | "dave"): Promise<string[]> => {
      const c = byKey("C");
      const out: string[] = [];
      for (const path of new Set(refs.flatMap(ownUrls))) {
        const same = clients.filter((x) => x.key !== "C").map((x) => forClient(path, valuesOf(c), valuesOf(x)));
        if (same.includes(path)) continue; // one address for every agent
        const what = pictureOf(await picture(path, as), await Promise.all(same.map((p) => picture(p, as))));
        if (what === "own") out.push(path);
        if (what === "generated") console.log(`[not counted] TC-AUTH-016 (4): C's ${where} loads ${path}; the pictures of the agents without a logo differ from each other there, so theirs do not show whether C's is its logo`);
      }
      return out;
    };

    it("TC-AUTH-016 (4) client metadata: nothing of C's document but its name, identifier and redirect hosts is shown; no element refers to its logo and the browser asks for none; each client identifier URL has its host on its own before it", async () => {
      for (const pg of all) await metadataProblems(pg);
      const [c, n] = [pages.get("C") as Pages, pages.get("N") as Pages];
      expect(c.card !== undefined && n.card !== undefined, "control: the cards of C and N are found on the agent list").toBe(true);
      for (const [where, onC, onN, as] of [
        ["consent page", c.consent.page.imageRefs, n.consent.page.imageRefs, "alice"],
        ["own page", c.own.page.imageRefs, n.own.page.imageRefs, "dave"],
        ["card on the agent list", (c.card as Card).images, (n.card as Card).images, "dave"],
      ] as const) {
        expect.soft(await logoPictures(where, onC, as), `C's ${where} loads no picture of C's own where the agents without a logo all have the same one`).toEqual([]);
        const beyond = imagesBeyondN(onC, onN);
        const plain = await alsoOnN(beyond, onN, as);
        expect.soft(beyond.filter((r) => !plain.includes(r)), `C's ${where} loads no image or frame that N's does not (C gives a logo, N gives none)`).toEqual([]);
      }
    });

    // The harness listener always has a port, so a document cannot be served from an HTTPS URL with no port: the spec has the harness report P2 as skipped with that reason, never as passed.
    it.skip("TC-AUTH-016 P2 the default port written out is A2", () => undefined);

    it("TC-AUTH-016 admin page names: N's kept name is only in a marked place or last in an accessible name or an option label, and every page that names N holds its host", async () => {
      const n = byKey("N");
      const marks = T("admin").mark;
      /** `several` marks a page that shows several agents (section 1, "Parts of a chosen name"). */
      const nPages: { label: string; html: string; several: boolean }[] = [];
      const keep = (label: string, html: string, several = false): void => void nPages.push({ label, html, several });
      let dave = await S.fresh("dave");
      const ref = (await adm.refOfClient(dave, n.id)) as string;
      keep("agent list", (await dave.get(ADMIN_PATH.agents)).html, true);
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
      keep("audit view", (await adm.auditPage(await S.fresh("dave"))).html, true);

      // N's pieces by the rule of the admin pages: N's own page is the kind of page another client's own page is compared on.
      const nPieces = usable(n, "own");
      // The kept names of the other registry entries that hold one of them, each as its own page shows it: on the agent list and the audit view a piece that is part
      // of such a name is not N's.
      const otherNames = new Set<string>();
      dave = await S.fresh("dave");
      for (const other of (await adm.agentRefs(dave)).filter((r) => r !== ref)) {
        const html = (await dave.get(ADMIN_PATH.agent(other))).html;
        if (!holdsPiece(html, nPieces)) continue;
        for (const piece of nPieces) {
          for (const pl of await reader.places(html, piece, true)) {
            const name = markedName(pl.text, marks);
            if (name !== undefined && holdsPiece(name, nPieces)) otherNames.add(name);
          }
        }
      }
      let seen = 0;
      let checked = 0;
      const namesN = (t: string): boolean => count(t, n.name) + count(t, n.id) + count(t, ref) > 0;
      const holdsHost = (t: string): boolean => urlsToHosts(t, ids()).includes(hostOf(n));
      for (const pg of nPages) {
        const read = await reader.read(pg.html);
        // (4) holds on every page the case opens, the names step included (REQ-PRIN-013 item 5).
        await metadataProblems({ label: pg.label, html: pg.html, page: read });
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
        // Its piece (`Acme`) likewise, on every page the step reads.
        await partsProblems(pg.label, { html: pg.html, page: read }, n, nPieces, marks, pg.several ? [...otherNames] : []);
        // Every heading, title, legend, button, link and done line that names N (by its kept name, its client ID or its entry reference) holds N's client ID host.
        const named: { what: string; text: string }[] = [
          { what: "the title", text: read.title },
          ...read.headings.map((x) => ({ what: `a ${x.tag}`, text: x.text })),
          ...read.controls.map((x) => ({ what: `the name of a ${x.tag}`, text: x.label })),
        ];
        // A done line is no element of its own: every place of a done page that names N by its client ID or its entry reference is read as the done line.
        // The done line may name N by its chosen name only: every place of a done page that holds the name, other than the name block's term and description, is read
        // as the done line too.
        if (pg.label.endsWith("done")) {
          for (const k of [n.id, ref]) for (const pl of await reader.places(pg.html, k)) named.push({ what: `a place of the done page (${pl.tag})`, text: pl.text });
          for (const pl of places) if (pl.tag !== "dt" && pl.tag !== "dd") named.push({ what: `a place of the done page that holds N's name (${pl.tag})`, text: pl.text });
        }
        for (const x of named.filter((y) => namesN(y.text))) {
          checked++;
          expect(holdsHost(x.text), `${pg.label}: ${x.what} names N and holds its client ID host ${hostOf(n)} (${JSON.stringify(x.text.slice(0, 120))})`).toBe(true);
        }
      }
      expect(checked, "control: some heading, button, link or done line names N, and holds its host").toBeGreaterThan(0);
      expect(seen, "control: N's kept name is shown somewhere on the pages read, in a place of its own").toBeGreaterThan(0);
    }, 900_000);
  });
}
