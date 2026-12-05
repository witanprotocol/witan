// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { hasInlineScript, hiddenFields, loadedResources, metaContent, parseForms, parseLinks, visibleText } from "../src/forms.js";

const PAGE = `<!doctype html><html><head><meta name="csrf-token" content="tok&amp;1"><link rel="stylesheet" href="/assets/app.css"><script src="/assets/webauthn.js"></script></head><body>
<h1>Queue &amp; more</h1><!-- hidden --><script>ignored()</script>
<form action="/approvals/ref1/confirm" method="POST"><input type="hidden" name="csrf" value="a&quot;b"><input type="hidden" name="version" value="iv_1">
<input name="note" value=""><textarea name="t">x &lt; y</textarea><select name="s"><option value="1">one</option><option value="2" selected>two</option></select>
<input type="checkbox" name="c" value="on"><input type="checkbox" name="c2" value="on" checked><button name="decision" value="confirm">Confirm</button><input type="submit" value="Reject"></form>
<a href="https://example.test/x" rel="noopener noreferrer">cite</a></body></html>`;

describe("forms", () => {
  it("reads fields, buttons, text and the method of a form", () => {
    const [f] = parseForms(PAGE);
    expect(f?.action).toBe("/approvals/ref1/confirm");
    expect(f?.method).toBe("post");
    expect(f?.fields).toEqual([["csrf", 'a"b'], ["version", "iv_1"], ["note", ""], ["c2", "on"], ["t", "x < y"], ["s", "2"]]);
    expect(f?.buttons.map((b) => b.label)).toEqual(["Reject", "Confirm"]);
  });
  it("reads hidden fields, meta, links, resources and visible text", () => {
    expect(hiddenFields(PAGE)).toEqual({ csrf: 'a"b', version: "iv_1" });
    expect(metaContent(PAGE, "csrf-token")).toBe("tok&1");
    expect(parseLinks(PAGE)).toEqual([{ href: "https://example.test/x", rel: "noopener noreferrer", text: "cite" }]);
    expect(loadedResources(PAGE)).toEqual(["/assets/app.css", "/assets/webauthn.js"]);
    expect(visibleText(PAGE)).toContain("Queue & more");
    expect(visibleText(PAGE)).not.toContain("ignored");
  });
  it("sees an inline script, an inline handler, and clears a page that has none", () => {
    expect(hasInlineScript(PAGE.replace("<script>ignored()</script>", ""))).toBe(false);
    expect(hasInlineScript(PAGE)).toBe(true);
    expect(hasInlineScript("<p>x</p><script>alert(1)</script>")).toBe(true);
    expect(hasInlineScript('<img src=x onerror="f()">')).toBe(true);
    expect(hasInlineScript('<p style="color:red">x</p>'), "a style attribute is not an inline script").toBe(false);
  });
});
