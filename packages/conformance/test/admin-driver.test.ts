// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { SETUP_CODE, alertCardsOf, cardsOf, idsIn, setupCodeIn, nextPageHref, outcomeOf, rowsOf } from "../src/admin-driver.js";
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
    expect(outcomeOf(page("<h1>This page is for administrators</h1>", { status: 403 })), "the not-admin page is a 403 of its own").toBe("not_admin");
    expect(outcomeOf(page("<h1>You cannot make this change yet</h1>", { status: 403 })), "a held refusal is a 403 of its own").toBe("held");
    expect(outcomeOf(page("<p>You cannot make most changes until 10 December 2026 at 17:19 UTC.</p><h1>Signed out everywhere</h1>")), "the held banner alone is no refusal").toBe("ok");
    expect(outcomeOf(page("<h1>Add a second factor first</h1>"))).toBe("no_factor");
    // The reference server's held page (BP-39 integration: the words track B renders).
    expect(outcomeOf(page("<h1>You cannot make this change yet</h1><p>Another administrator can make this change for you.</p>"))).toBe("held");
    expect(outcomeOf(page("<p>carol changed while you were looking at it.</p>"))).toBe("stale");
    expect(outcomeOf(page("<p>Roles saved.</p>"))).toBe("ok");
    // REQ-SEC-082 item 3: a recovery or binding session is sent from the admin page to its own page, which answers 200: no admin page was served.
    expect(outcomeOf(page("<h1>Use a recovery code</h1>", { path: "/recover", chain: ["/admin", "/recover?notice=admin"] }))).toBe("elsewhere");
    expect(outcomeOf(page("<h1>Your factors</h1>", { path: "/account/factors", chain: ["/admin", "/account/factors?notice=admin"] }))).toBe("elsewhere");
    // REQ-ADM-042: a widening for a weak entry is answered by the warning step, a 200 that saved nothing; the level warning alone is no such step.
    expect(outcomeOf(page("<h1>Give claude access to shared scopes?</h1><div class=\"warning\"><strong>Warning:</strong> another program</div>"))).toBe("confirm");
    expect(outcomeOf(page("<h1>No administrator would have a working second factor</h1>"))).toBe("confirm");
    expect(outcomeOf(page("<div class=\"warning\"><strong>Warning:</strong> this agent sends people back to x</div><p>Access saved.</p>"))).toBe("ok");
  });
  it("follows the pager link onward that carries a cursor, and none on the last page", () => {
    const pager = (inner: string) => page(`<nav class="pager"><a href="/admin/audit?cursor=N1">Newer entries</a>${inner}</nav>`);
    expect(nextPageHref(pager('<a href="/admin/audit?what=accounts&amp;cursor=O1">Older entries</a>'))).toBe("/admin/audit?what=accounts&cursor=O1");
    expect(nextPageHref(pager("<span>These are the oldest entries.</span>"))).toBeUndefined();
    expect(nextPageHref(page('<a href="/approvals?cursor=P1">Previous page</a> <a href="/approvals?cursor=Q2">Next page</a>'))).toBe("/approvals?cursor=Q2");
  });

  it("reads a setup code, the identifiers a list links to and the rows of a table", () => {
    expect(SETUP_CODE.exec("code H7QK-2M9D-XW4R-P3TN ends")?.[0]).toBe("H7QK-2M9D-XW4R-P3TN");
    expect(setupCodeIn("code H7QK - 2M9D - XW4R - P3TN ends"), "the groups as the page renders them").toBe("H7QK-2M9D-XW4R-P3TN");
    const list = page('<a href="/admin/groups/abc123">A</a><a href="/admin/groups/abc123">again</a><a href="/admin/groups/new">new</a><a href="/admin/scopes/zzz">z</a>');
    expect(idsIn(list, "groups")).toEqual(["abc123"]);
    expect(rowsOf(page("<table><tr><th>Kind</th></tr><tr><td>version_unwrap</td><td>3</td></tr></table>"))).toEqual(["version_unwrap 3"]);
    // The alerts page shows each alert as a card (REQ-ADM-051), the unseen ones first.
    const alerts = page(
      '<main><h2>Not seen yet</h2><div class="block"><p>Witan found data it could not open.</p><p>Once at 10:00.</p><div class="actions"><a href="/admin/audit">Open the audit log</a><form method="post" action="/admin/alerts/seen"><input type="hidden" name="alert" value="7"><button>Mark as seen</button></form></div></div>' +
        '<div class="block"><p>A signing key was revoked.</p><p>3 times.</p></div><h2>Seen</h2><div class="block"><p>Old one.</p></div><p>Marking an alert as seen moves it here for you only.</p></main>',
    );
    expect(cardsOf(alerts)).toEqual(["Witan found data it could not open. Once at 10:00. Open the audit log Mark as seen", "A signing key was revoked. 3 times.", "Old one."]);
    expect(alertCardsOf(alerts)[0], "an unseen card names its alert").toEqual({ unseenId: "7", text: "Witan found data it could not open. Once at 10:00. Open the audit log" });
    expect(alertCardsOf(alerts)[2], "a seen card names none").toEqual({ unseenId: undefined, text: "Old one." });
  });
});
