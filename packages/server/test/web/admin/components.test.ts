// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 1: the component set (Ivy section 10). Values are text, never markup; no client URL inside an attribute; the focus and aria behaviour of Uma section 9.
import { describe, expect, it, vi } from "vitest";
import { actions, cancelLink, choice, confirmBody, dataTable, errorSummary, factsList, field, focusBox, pager, postForm, reference, selectControl, setupCode, statusChip, textControl, time } from "../../../src/web/admin/components.js";

const EVIL = `<img src=x onerror=alert(1)>`;

describe("components", () => {
  it("dataTable writes explicit roles, a caption, data-label on every cell and a row header", () => {
    const html = dataTable({ caption: "Accounts", columns: [{ header: "Name", cell: (r: { n: string }) => r.n, rowHeader: true }, { header: "Status", cell: () => "Active" }], rows: [{ n: "carol" }] }).value;
    expect(html).toContain("<caption>Accounts</caption>");
    expect(html).toContain('role="table"');
    expect(html).toContain('role="columnheader"');
    expect(html).toContain('<th scope="row" role="rowheader" class="rowhead" data-label="Name">carol</th>');
    expect(html).toContain('<td role="cell" data-label="Status">Active</td>');
  });

  it("dataTable shows the empty text instead of an empty table, and escapes a cell value", () => {
    expect(dataTable({ caption: "x", columns: [], rows: [], empty: "Nothing here." }).value).toBe('<p class="notice">Nothing here.</p>');
    const html = dataTable({ caption: "x", columns: [{ header: "N", cell: (r: string) => r }], rows: [EVIL] }).value;
    expect(html).not.toContain("<img");
  });

  it("a client URL passed to any component is text and never inside an attribute", () => {
    const url = 'https://evil.example/"><script>1</script>';
    for (const out of [statusChip("attn", url), factsList([["Website", url]]), dataTable({ caption: url, columns: [{ header: "H", cell: () => url }], rows: [1] }), focusBox(url), field({ id: "a", label: url, help: url, error: url, control: textControl("a", url) })]) {
      expect(out.value).not.toContain("<script>");
      expect(out.value).not.toMatch(/href="https:\/\/evil/);
    }
  });

  it("field puts the helper before the control and the error after it, with aria-describedby and aria-invalid", () => {
    const html = field({ id: "name", label: "Account name", help: "Use letters.", error: "Enter an account name.", control: textControl("name", "") }).value;
    expect(html.indexOf("Use letters.")).toBeLessThan(html.indexOf("<input"));
    expect(html.indexOf("<input")).toBeLessThan(html.indexOf("Enter an account name."));
    expect(html).toContain('aria-describedby="name-help name-error"');
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain("Error:");
  });

  it("errorSummary takes focus and links to its fields; focusBox has tabindex -1 and takes focus", () => {
    const s = errorSummary([{ id: "name", text: "Enter an account name." }]).value;
    expect(s).toContain('tabindex="-1"');
    expect(s).toContain("autofocus");
    expect(s).toContain('<a href="#name">Enter an account name.</a>');
    expect(errorSummary([]).value).toBe("");
    const b = focusBox("Sales team changed while you were looking at it.").value;
    expect(b).toContain('tabindex="-1"');
    expect(b).toContain("autofocus");
  });

  it("choice with disabled is aria-disabled and focusable, with its reason beside it", () => {
    const html = choice({ id: "admin", type: "checkbox", name: "admin", value: "1", label: "Administrator", help: "sam is the only administrator.", checked: true, disabled: true }).value;
    expect(html).toContain('aria-disabled="true"');
    expect(html).not.toContain(" disabled");
    expect(html).toContain('aria-describedby="admin-help"');
  });

  it("a form carries only the csrf value, the token and its own fields", () => {
    const html = postForm({ action: "/admin/x", csrf: "C", token: "T", children: "" }).value;
    expect(html.match(/<input/g)).toHaveLength(2);
    expect(html).toContain('name="csrf" value="C"');
    expect(html).toContain('name="token" value="T"');
    expect(postForm({ action: "/admin/x", csrf: "C", children: "" }).value).not.toContain('name="token"');
  });

  it("the pager states the end of the list where the next link would be", () => {
    expect(pager({ prev: "/a?p=1", end: "This is the last page." }).value).toContain("This is the last page.");
    expect(pager({ next: "/a?p=3", end: "x" }).value).toContain('href="/a?p=3"');
  });

  it("time keeps the datetime and the UTC text; setupCode wraps between groups; reference groups by four", () => {
    expect(time("2026-12-07T07:13:00Z").value).toContain('datetime="2026-12-07T07:13:00.000Z"');
    expect(time("2026-12-07T07:13:00Z").value).toContain("7 December 2026 at 07:13\u00a0UTC"); // no-break: "UTC" never sits alone on a line (Ivy, #98)
    expect(time("nonsense").value).toContain("Unknown");
    // #98: the server's own zone never leaks in. In UTC+3 a quarter to midnight UTC is the next day, and the text still says UTC.
    vi.stubEnv("TZ", "Africa/Nairobi");
    expect(time("2026-12-07T23:45:00Z").value).toContain("7 December 2026 at 23:45\u00a0UTC");
    vi.unstubAllEnvs();
    expect(setupCode("H7QK2M9DXW4RP3TN").value.match(/class="grp"/g)).toHaveLength(4);
    expect(reference("7K3M9QXA2BHD").value.match(/class="grp"/g)).toHaveLength(3);
  });

  it("confirmBody names the consequence, the action and its own cancel link", () => {
    const html = confirmBody({ consequences: ["carol is signed out at once."], form: { action: "/admin/accounts/h/turn-off", csrf: "C", token: "T", label: "Turn off account", danger: true }, cancelHref: "/admin/accounts/h" }).value;
    expect(html).toContain('<button type="submit" class="danger">Turn off account</button>');
    expect(html).toContain('<a class="cancel" href="/admin/accounts/h">Cancel, keep it</a>');
    expect(actions("a").value).toContain("actions");
    expect(cancelLink("/x").value).toContain("Cancel, keep it");
    expect(selectControl({ id: "s", name: "s", label: "Read in Sales", options: [["unset", "Not set"], ["allow", "Allow"]], selected: "allow" }).value).toContain('aria-label="Read in Sales"');
  });
});
