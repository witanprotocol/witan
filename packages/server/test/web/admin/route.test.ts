// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the admin route wrapper (REQ-ADM-001, 002, 004, REQ-SEC-082 items 1 to 4; Uma I1). One answer per request class, decided before any lookup of the
// path's identifier; every admin response carries the REQ-ADM-002 headers; a POST is read once, by the one parser, before the form token.
import { afterEach, describe, expect, it, vi } from "vitest";
import { HUMAN_PAGES } from "../../../src/web/pages.js";
import { ADMIN_PATH_PARAMS, adminRoute, checkAdminPath } from "../../../src/web/admin/route.js";
import { html } from "../../../src/web/html.js";
import { KeyServiceUnavailable } from "../../../src/crypto/key-service.js";
import { AdminAbort } from "../../../src/admin/commit.js";
import { ListUnavailable } from "../../../src/directory/list.js";
import type { AdminDeps } from "../../../src/web/admin/index.js";
import { makeApp, type Harness } from "./harness.js";

const PAGE = (ctx: Parameters<Parameters<typeof adminRoute>[3]>[0]) => ctx.page({ h1: "Page", section: "overview", body: html`<p>ok</p>` });

function routes(handler = PAGE) {
  return (app: Parameters<Parameters<typeof makeApp>[0]>[0], deps: AdminDeps): void => {
    adminRoute(app, deps, { method: "GET", path: "/admin" }, handler);
    adminRoute(app, deps, { method: "GET", path: "/admin/accounts/:handle" }, handler);
    adminRoute(app, deps, { method: "GET", path: "/admin/scopes/:scopeId" }, handler);
    adminRoute(app, deps, { method: "POST", path: "/admin/agents/:entryRef/block", form: { fields: ["note"], prefixes: ["c__"] } }, handler);
  };
}

let h: Harness | undefined;
afterEach(async () => {
  await h?.close();
  h = undefined;
});

const without = (r: { headers: Record<string, unknown> }, ...names: string[]) => Object.fromEntries(Object.entries(r.headers).filter(([k]) => !["date", "content-length", ...names].includes(k)));

describe("one answer per class, before any lookup of the identifier", () => {
  const PATHS = ["/admin", "/admin/accounts/7K3M9QXA2BHD4TRW6YJC", "/admin/accounts/RANDOMRANDOMRANDOM", "/admin/scopes/abc"];

  it("a member (signed in, not an admin) gets byte-identical responses for every path and for a POST", async () => {
    h = await makeApp(routes());
    const answers = [];
    for (const p of PATHS) answers.push(await h.get(p, "member"));
    answers.push(await h.post("/admin/agents/abc/block", {}, "member"));
    const [first, ...rest] = answers;
    expect(first?.status).toBe(403);
    expect(first?.body).toContain("This page is for administrators");
    for (const r of rest) {
      expect(r.status).toBe(first?.status);
      expect(r.body).toBe(first?.body);
      expect(without(r)).toEqual(without(first ?? r));
    }
  });

  it("signed out: a GET is a 302 to sign-in that carries only the path; a POST is the existing forbidden page", async () => {
    h = await makeApp(routes());
    for (const p of PATHS) {
      const r = await h.get(p);
      expect(r.status, p).toBe(302);
      expect(r.headers["location"]).toBe(`/signin?return_to=${encodeURIComponent(p)}`);
      expect(r.body).toBe("");
    }
    const q = await h.get("/admin/accounts/7K3M9QXA2BHD4TRW6YJC?name=carol");
    expect(q.headers["location"]).toBe(`/signin?return_to=${encodeURIComponent("/admin/accounts/7K3M9QXA2BHD4TRW6YJC")}`);
    const a = await h.post("/admin/agents/abc/block", {});
    const b = await h.post("/admin/agents/RANDOM/block", {});
    expect(a.status).toBe(403);
    expect(a.body).toContain("This page was out of date");
    expect(b.body).toBe(a.body);
    expect(h.services.accounts).toBeDefined();
  });

  it("a binding session and a recovery session are redirected to their own page, whatever the path", async () => {
    h = await makeApp(routes());
    for (const [who, to] of [["binding", "/account/factors?notice=admin"], ["recovery", "/recover?notice=admin"]] as const) {
      const rs = [];
      for (const p of PATHS) rs.push(await h.get(p, who));
      rs.push(await h.post("/admin/agents/abc/block", {}, who));
      for (const r of rs) {
        expect(r.status, who).toBe(302);
        expect(r.headers["location"]).toBe(to);
      }
    }
  });

  it("the class is decided before the identifier is read: no service call runs for a non-admin", async () => {
    const detail = vi.fn();
    h = await makeApp(routes(), { accounts: { detail } as never });
    await h.get("/admin/accounts/7K3M9QXA2BHD4TRW6YJC", "member");
    await h.get("/admin/accounts/7K3M9QXA2BHD4TRW6YJC");
    expect(detail).not.toHaveBeenCalled();
  });

  it("an admin gets the page, with the REQ-ADM-002 headers and nothing from another origin", async () => {
    h = await makeApp(routes());
    const r = await h.get("/admin", "admin");
    expect(r.status).toBe(200);
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["referrer-policy"]).toBe("no-referrer");
    expect(r.headers["x-frame-options"]).toBe("DENY");
    expect(String(r.headers["content-security-policy"])).toBe("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
    expect(r.body).not.toMatch(/<(link|script|img)[^>]+(?:href|src)="(?:https?:)?\/\//);
    for (const who of ["member", "binding"]) expect((await h.get("/admin", who)).headers["cache-control"]).toBe("no-store");
  });

  it("an identifier that is not shaped like one gets the not-found page, never a lookup", async () => {
    h = await makeApp(routes());
    expect((await h.get("/admin/accounts/a%20b", "admin")).status).toBe(404);
  });

  it("the key service down is the one unavailable page", async () => {
    h = await makeApp(routes(), { access: vi.fn(async () => ({ kind: "unavailable" as const })) });
    const r = await h.get("/admin", "admin");
    expect(r.status).toBe(503);
    expect(r.body).toContain("Administration is unavailable");
    // A page or action that meets the key service down while it runs gets the same page, not the 500 (REQ-CRYPT-034).
    await h.close();
    h = await makeApp(
      routes(async () => {
        throw new KeyServiceUnavailable();
      }),
    );
    const thrown = await h.get("/admin", "admin");
    expect(thrown.status).toBe(503);
    expect(thrown.body).toContain("Administration is unavailable");
    // A read model (the account screen behind a form) that finds a record it cannot open in the outage ends with the unavailable abort.
    await h.close();
    h = await makeApp(
      routes(async () => {
        throw new AdminAbort({ kind: "unavailable" });
      }),
    );
    const aborted = await h.post("/admin/agents/abc/block", {}, "admin");
    expect(aborted.status).toBe(503);
    expect(aborted.body).toContain("Administration is unavailable");
    // The account list behind the last-admin check opens every record; in the outage it ends with ListUnavailable (TC-AUTH-051 (d)).
    await h.close();
    h = await makeApp(
      routes(async () => {
        throw new ListUnavailable();
      }),
    );
    const listed = await h.post("/admin/agents/abc/block", {}, "admin");
    expect(listed.status).toBe(503);
    expect(listed.body).toContain("Administration is unavailable");
  });
});

describe("the POST of an admin", () => {
  it("a JSON body gets the 415 page and changes nothing", async () => {
    h = await makeApp(routes());
    const r = await h.post("/admin/agents/abc/block", {}, "admin", { contentType: "application/json", raw: '{"csrf":"x"}' });
    expect(r.status).toBe(415);
  });

  it("a field sent twice, a field sent as an array and an unknown field are refused before any handler runs", async () => {
    const handler = vi.fn(PAGE);
    h = await makeApp(routes(handler));
    const twice = await h.post("/admin/agents/abc/block", { c__private__read: ["deny", "allow"] }, "admin");
    const unknown = await h.post("/admin/agents/abc/block", { nonsense: "1" }, "admin");
    expect(twice.status).toBe(400);
    expect(twice.body).toContain("This form could not be read");
    expect(unknown.status).toBe(400);
    expect(handler).not.toHaveBeenCalled();
    expect((await h.post("/admin/agents/abc/block", { note: "x" }, "admin")).status).toBe(200);
  });

  it("a POST without the anti-CSRF value is the existing forbidden page", async () => {
    h = await makeApp(routes());
    const r = await h.post("/admin/agents/abc/block", {}, "admin", { csrf: false });
    expect(r.status).toBe(403);
    expect(r.body).toContain("This page was out of date");
  });
});

describe("registration", () => {
  it("every admin route is in HUMAN_PAGES, a page session route, and every POST is form-only", async () => {
    h = await makeApp(routes());
    for (const key of ["GET /admin", "GET /admin/accounts/:handle", "POST /admin/agents/:entryRef/block"]) expect(HUMAN_PAGES.get(key)?.session, key).toBe("page");
    expect(HUMAN_PAGES.get("POST /admin/agents/:entryRef/block")?.formOnly).toBe(true);
  });

  it("refuses at registration a path that is not under /admin or has a parameter other than the five allowed", () => {
    expect([...ADMIN_PATH_PARAMS]).toEqual(["handle", "groupId", "scopeId", "entryRef", "keyId"]);
    for (const ok of ["/admin", "/admin/accounts/:handle/reset", "/admin/groups/:groupId", "/admin/scopes/:scopeId", "/admin/agents/:entryRef/block", "/admin/settings/keys/:keyId/revoke"]) expect(() => checkAdminPath(ok), ok).not.toThrow();
    for (const bad of ["/admin/accounts/:name", "/admin/search/:term", "/admin/x/:id", "/administrator", "/account"]) expect(() => checkAdminPath(bad), bad).toThrow();
  });

  it("a fake resolver is refused outside the test build", async () => {
    await expect(makeApp(routes(), {}, { testBuild: false })).rejects.toThrow(/test build/);
  });
});
