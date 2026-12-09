// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { SETUP_CODE, idsIn, outcomeOf, rowsOf } from "../src/admin-driver.js";
import { Pg } from "../src/pages.js";

const page = (html: string, o: { status?: number; path?: string; chain?: string[] } = {}): Pg => {
  const url = new URL(o.path ?? "/admin", "http://x");
  return new Pg(o.status ?? 200, new Headers(), html, url, (o.chain ?? [o.path ?? "/admin"]).map((p) => new URL(p, "http://x")));
};

describe("admin driver", () => {
  it("sorts a response into the class the page shows, by path and status before words", () => {
    expect(outcomeOf(page("<p>x</p>", { chain: ["/admin/accounts", "/stepup?return_to=/admin"] }))).toBe("stepup");
    expect(outcomeOf(page("<p>x</p>", { chain: ["/admin", "/signin?return_to=/admin"] }))).toBe("signin");
    expect(outcomeOf(page("<p>x</p>", { status: 403 }))).toBe("forbidden");
    expect(outcomeOf(page("<h1>This page is for administrators</h1>"))).toBe("not_admin");
    expect(outcomeOf(page("<h1>Add a second factor first</h1>"))).toBe("no_factor");
    expect(outcomeOf(page("<p>carol changed while you were looking at it.</p>"))).toBe("stale");
    expect(outcomeOf(page("<p>Roles saved.</p>"))).toBe("ok");
  });
  it("reads a setup code, the identifiers a list links to and the rows of a table", () => {
    expect(SETUP_CODE.exec("code H7QK-2M9D-XW4R-P3TN ends")?.[0]).toBe("H7QK-2M9D-XW4R-P3TN");
    const list = page('<a href="/admin/groups/abc123">A</a><a href="/admin/groups/abc123">again</a><a href="/admin/groups/new">new</a><a href="/admin/scopes/zzz">z</a>');
    expect(idsIn(list, "groups")).toEqual(["abc123"]);
    expect(rowsOf(page("<table><tr><th>Kind</th></tr><tr><td>version_unwrap</td><td>3</td></tr></table>"))).toEqual(["version_unwrap 3"]);
  });
});
