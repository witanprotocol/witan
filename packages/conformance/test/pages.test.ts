// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Browser } from "../src/pages.js";
import { declassPage, listsMarker, queueLists, queueOf, readQueue, versionPage } from "../src/cases/approval-support.js";

const casesDir = resolve(import.meta.dirname, "../src/cases");

let server: Server | undefined;
afterEach(() => new Promise<void>((r) => (server ? server.close(() => r()) : r())));
const seen: { method: string; url: string; body: string; cookie: string | undefined }[] = [];
const serve = async (): Promise<Browser> => {
  seen.length = 0;
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString();
      seen.push({ method: req.method ?? "", url: req.url ?? "", body, cookie: req.headers.cookie });
      if (req.url === "/signin" && req.method === "GET") {
        res.writeHead(200, { "set-cookie": ["sid=abc; Path=/; HttpOnly"], "content-type": "text/html" }).end(
          `<form action="/signin" method="post"><input type="hidden" name="csrf" value="T1"><input name="username"><input name="password"><button>Sign in</button></form>`,
        );
      } else if (req.url === "/signin" && req.method === "POST") {
        res.writeHead(303, { location: "/home", "set-cookie": ["sid=; Max-Age=0; Path=/", "page=z9; Path=/"] }).end();
      } else if (req.url === "/home") res.writeHead(200).end("<h1>Home</h1>");
      else res.writeHead(404).end();
    });
  }).listen(0);
  await new Promise((r) => server?.once("listening", r));
  return new Browser(new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`));
};

describe("browser", () => {
  it("keeps cookies, drops them on Max-Age=0, follows a 303 as a GET and records the chain", async () => {
    const b = await serve();
    const page = await b.get("/signin");
    expect(b.jar.get("sid")).toBe("abc");
    const home = await b.submit(page, { action: "/signin" }, { username: "carol", password: "pw" });
    expect(home.status).toBe(200);
    expect(home.text).toBe("Home");
    expect(home.chain.map((u) => u.pathname)).toEqual(["/signin", "/home"]);
    expect(b.jar.get("sid")).toBeUndefined();
    expect(b.jar.get("page")).toBe("z9");
    expect(b.jar.seen).toHaveLength(3);
    expect(seen[1]?.body).toBe("csrf=T1&username=carol&password=pw");
    expect(seen[1]?.cookie).toBe("sid=abc");
    expect(seen[2]?.method).toBe("GET");
  });
  it("overrides, drops and repeats fields, and appends extra pairs", async () => {
    const b = await serve();
    const page = await b.get("/signin");
    await b.submit(page, { action: "/signin" }, { csrf: null, username: ["a", "b"] }, [["extra", "1"], ["extra", "2"]], { manual: true });
    expect(seen[1]?.body).toBe("username=a&username=b&password=&extra=1&extra=2");
  });
  it("says which forms it found when none matches", async () => {
    const b = await serve();
    const page = await b.get("/signin");
    expect(() => page.form({ action: "/nowhere" })).toThrow(/forms: \/signin/);
    expect(page.csrf()).toBe("T1");
  });
  it("forks a browser with a copy of its cookies", async () => {
    const b = await serve();
    await b.get("/signin");
    const b2 = b.fork();
    b2.jar.clear();
    expect(b.jar.get("sid")).toBe("abc");
  });
});

describe("the steward's queue reads that look for a version", () => {
  // The slice 3 queue: 25 versions a page, ordered by the time the server's clock gave each version. A case moves that clock, so 30 versions proposed while it was ahead sort
  // before FRESH, which was proposed after it was set back (the CI failure of TC-CRYPT-032 and others); 30 older ones sort after it.
  const rows = [...Array.from({ length: 30 }, (_, i) => `ahead${i}`), "FRESH", ...Array.from({ length: 30 }, (_, i) => `old${i}`)];
  const asked: string[] = [];
  const queueServer = async (all: string[] | "endless"): Promise<Browser> => {
    asked.length = 0;
    server = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      asked.push(req.url ?? "");
      if (u.pathname !== "/approvals") return void res.writeHead(200, { "content-type": "text/html" }).end(`<h1>Version ${u.pathname.split("/").pop()}</h1>`);
      const from = Number(u.searchParams.get("cursor") ?? 0);
      const page = all === "endless" ? Array.from({ length: 25 }, (_, i) => `row${from + i}`) : all.slice(from, from + 25);
      const more = all === "endless" || from + 25 < all.length;
      res.writeHead(200, { "content-type": "text/html" }).end(
        `<h1>Waiting for approval</h1>${page.map((m) => `<a href="/approvals/${m}">Proposal ${m}</a>`).join("")}` +
          (from > 0 ? `<a href="/approvals?order=newest&cursor=${from - 25}">Previous page</a>` : "") +
          (more ? `<a href="/approvals?order=newest&cursor=${from + 25}">Next page</a>` : "<span>This is the last page.</span>"),
      );
    }).listen(0);
    await new Promise((r) => server?.once("listening", r));
    return new Browser(new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`));
  };

  it("a version behind newer ones is not on the first page, and every lookup finds it on the page it is on", async () => {
    const b = await queueServer(rows);
    expect((await queueOf(b)).text, "premise: the first page, newest first, does not list it").not.toContain("FRESH");
    expect(await queueLists(b, "FRESH"), "queueLists follows the next page").toBe(true);
    const found = await versionPage(b, "FRESH");
    expect(found?.page.text, "versionPage opens its page").toBe("Version FRESH");
    expect(found?.queue.url.search, "and names the queue page that lists it (the second)").toContain("cursor=25");
    const read = await readQueue(b, { until: listsMarker("FRESH") });
    expect(read.pages, "the read stops at the page that lists it").toHaveLength(2);
    expect(asked.some((u) => u.includes("cursor=50")), "no later page was fetched for it").toBe(false);
  });

  it("a version that is not listed is absent only after every page was read", async () => {
    const b = await queueServer(rows);
    expect(await queueLists(b, "NEVER"), "not on any page").toBe(false);
    expect(asked.filter((u) => u.startsWith("/approvals?")).map((u) => new URL(u, "http://x").searchParams.get("cursor") ?? "0"), "all three pages were read, in order").toEqual(["0", "25", "50"]);
    const all = await readQueue(b);
    expect(all.text, "the whole queue is read").toContain("old29");
    expect(all.links().filter((l) => /^\/approvals\/[^?]+$/.test(l.href)), "and counts every version").toHaveLength(rows.length);
    expect(await versionPage(b, "NEVER"), "versionPage says undefined, as before").toBeUndefined();
  });

  it("a declassification request on the second page of its list is found, and one that is not listed is absent after every page", async () => {
    // The list shows 25 requests a page in the order of the request IDs, and names no title: each request is opened and read for the marker.
    const reqs = Array.from({ length: 30 }, (_, i) => `r${String(i).padStart(2, "0")}`);
    asked.length = 0;
    server = createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      asked.push(req.url ?? "");
      const html = (body: string) => res.writeHead(200, { "content-type": "text/html" }).end(body);
      if (u.pathname !== "/declassifications") return void html(`<h1>Request</h1>Proposal M-${u.pathname.split("/").pop()}`);
      const from = Number(u.searchParams.get("cursor") ?? 0);
      html(reqs.slice(from, from + 25).map((r) => `<a href="/declassifications/${r}">Content of S-fin</a>`).join("") + (from + 25 < reqs.length ? `<a href="/declassifications?cursor=${from + 25}">Next page</a>` : "<span>This is the last page.</span>"));
    }).listen(0);
    await new Promise((r) => server?.once("listening", r));
    const b = new Browser(new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`));
    expect((await declassPage(b, "M-r27"))?.page.text, "found on the second page").toContain("M-r27");
    expect(await declassPage(b, "M-r99"), "absent").toBeUndefined();
    expect(asked.filter((u) => u.startsWith("/declassifications/")), "28 requests opened to find r27, then all 30 for the absent one").toHaveLength(28 + 30);
  });

  it("a queue longer than the page limit is an error, never 'not listed'", async () => {
    const b = await queueServer("endless");
    await expect(queueLists(b, "NEVER")).rejects.toThrow(/longer than 40 pages/);
  });

  it("no case reads the first page of the queue to look for a version, and none reads the queue by its path (the four reads of a token, a secret, a refusal and traffic are the exception)", () => {
    // Only a case about the page itself (admin-leak.ts: its paging and filters; script-safety.ts: the helper that follows the pages in the browser;
    // brain.ts: TC-LEAK-095, what the page answers while titles cannot be recorded, which the queue's own readers refuse as not live) may name the first page.
    const first = /\b(?:QUEUE_NEWEST|queueOf)\b|["'`]\/approvals\?/g;
    const bare = /\.get\("\/approvals"\)/g;
    const firstPage: Record<string, number> = {};
    const barePath: Record<string, number> = {};
    for (const f of readdirSync(casesDir).filter((n) => n.endsWith(".ts") && n !== "approval-support.ts")) {
      const lines = readFileSync(join(casesDir, f), "utf8").split("\n").filter((l) => !l.startsWith("import "));
      const n = lines.join("\n").match(first)?.length ?? 0;
      if (n > 0) firstPage[f] = n;
      const m = lines.join("\n").match(bare)?.length ?? 0;
      if (m > 0) barePath[f] = m;
    }
    expect(firstPage).toEqual({ "admin-leak.ts": 4, "brain.ts": 1, "script-safety.ts": 1 });
    // approval.ts: the anti-CSRF token in TC-POIS-045; account-security.ts: the secret scan of TC-AUTH-045; account-2c.ts: the refusal of TC-AUTH-047 (g); factors.ts: traffic.
    expect(barePath).toEqual({ "account-2c.ts": 1, "account-security.ts": 1, "approval.ts": 1, "factors.ts": 3 });
  });
});
