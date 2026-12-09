// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Browser } from "../src/pages.js";
import { QUEUE_NEWEST, queueOf } from "../src/cases/approval-support.js";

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

describe("the steward's queue reads that look for a new version", () => {
  // The slice 3 queue: 25 versions a page, oldest first unless ?order=newest. A run leaves 30 pending, then one fresh version arrives.
  const queueServer = async (fresh: boolean): Promise<Browser> => {
    const old = Array.from({ length: 30 }, (_, i) => `old${i}`);
    const rows = fresh ? [...old, "FRESH"] : old;
    server = createServer((req, res) => {
      const newest = new URL(req.url ?? "/", "http://x").searchParams.get("order") === "newest";
      const page = (newest ? [...rows].reverse() : rows).slice(0, 25);
      res.writeHead(200, { "content-type": "text/html" }).end(page.map((m) => `<a href="/approvals/${m}">Proposal ${m}</a>`).join(""));
    }).listen(0);
    await new Promise((r) => server?.once("listening", r));
    return new Browser(new URL(`http://127.0.0.1:${(server?.address() as { port: number }).port}`));
  };

  it("QUEUE_NEWEST lists a fresh version that the default (oldest first) page does not, so an absent check on it can fail", async () => {
    const b = await queueServer(true);
    expect((await b.get("/approvals")).text, "the old read is blind to the fresh version whatever the server does").not.toContain("FRESH");
    expect((await b.get(QUEUE_NEWEST)).text, "the newest first read sees it").toContain("FRESH");
    expect((await queueOf(b)).text, "queueOf reads the same page").toContain("FRESH");
    expect((await (await queueServer(false)).get(QUEUE_NEWEST)).text, "and shows nothing when no version was added").not.toContain("FRESH");
  });

  it("no case reads the queue by its bare path to look for a version (a read for a token, a secret or a traffic mix is the only exception)", () => {
    const bare = /\.get\("\/approvals"\)/g;
    const found: Record<string, number> = {};
    for (const f of readdirSync(casesDir).filter((n) => n.endsWith(".ts"))) {
      const n = readFileSync(join(casesDir, f), "utf8").match(bare)?.length ?? 0;
      if (n > 0) found[f] = n;
    }
    // approval.ts: the anti-CSRF token in TC-POIS-045; account-security.ts: the secret scan of TC-AUTH-045; account-2c.ts: the refusal of TC-AUTH-047 (g); factors.ts: traffic.
    expect(found).toEqual({ "account-2c.ts": 1, "account-security.ts": 1, "approval.ts": 1, "factors.ts": 3 });
  });
});
