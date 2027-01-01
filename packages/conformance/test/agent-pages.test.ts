// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { accessibleNameProblem, anonymised, beforeName, cssUrls, endPieces, firstAny, forClient, holdsPiece, hostBeforeUrlProblem, markedName, namePlaceProblem, onlyClosing, partPlaceProblem, pictureOf, serverText, sheetAsStyle, stylesheetLinks, urlsToHosts, withoutOtherNames } from "../src/agent-pages.js";

const ID = "https://h.test:8443/c16-ab/doc";
const NAME = `Acme" (registered with this server).`;
const MARKS = ["Name chosen by the agent", "calls itself"];

describe("the page text rules of TC-AUTH-016", () => {
  it("replaces a client identifier URL by its host, then removes every occurrence of a kept name", () => {
    const t = `Agent at h.test:8443 (${ID}) Name chosen by the agent ${NAME} ${NAME}`;
    expect(urlsToHosts(t, [ID])).toContain("(h.test:8443)");
    expect(serverText(t, [ID], [NAME])).toBe("Agent at h.test:8443 (h.test:8443) Name chosen by the agent  ");
    // Image references of two clients are compared with each one's identifier and entry reference, plain or URL-encoded, replaced by one placeholder.
    const two = [ID, "ag_c", "https://h.test:8443/n.json", "ag_n"];
    expect(anonymised("img:/avatar/ag_c", two)).toBe(anonymised("img:/avatar/ag_n", two));
    expect(anonymised(`img:/a?c=${encodeURIComponent(ID)}`, two)).toBe(anonymised(`img:/a?c=${encodeURIComponent("https://h.test:8443/n.json").toLowerCase()}`, two));
    expect(anonymised("img:/logo/ag_c", two)).not.toBe(anonymised("img:/avatar/ag_n", two));
    // The same address for another client, and what its picture is beside those of the clients that give no logo.
    expect(forClient(`/pic/AG_C?of=${encodeURIComponent(ID)}&s=${ID}`, [ID, "ag_c"], ["https://n.test/n", "ag_n"])).toBe(`/pic/ag_n?of=${encodeURIComponent("https://n.test/n")}&s=https://n.test/n`);
    expect(forClient("/pic/default", [ID, "ag_c"], ["https://n.test/n", "ag_n"])).toBe("/pic/default");
    expect(pictureOf("logo", ["default", "default", "default"])).toBe("own");
    expect(pictureOf("default", ["default", "default", "default"])).toBe("plain");
    expect(pictureOf("c", ["n", "p", "l"])).toBe("generated");
    // An image a stylesheet names: each `url(...)`, quoted or not, unescaped; one inside a `data:` URI is part of it.
    expect(cssUrls(`url(/a.png), linear-gradient(red, blue), image-set(url("b(1)\\"c.png") 1dppx, URL( 'd.png' ) 2dppx)`)).toEqual(["/a.png", `b(1)"c.png`, "d.png"]);
    expect(cssUrls(`url("data:image/svg+xml,<svg fill='url(#a)'/>")`)).toEqual([`data:image/svg+xml,<svg fill='url(#a)'/>`]);
    // A linked sheet put into the page keeps its media, and its relative URLs stay relative to the sheet.
    expect(sheetAsStyle(`<link rel="stylesheet" media="print" href="/assets/p.css">`, "/assets/p.css", ".w{display:none}</style>")).toBe(`<style media="print">.w{display:none}<\\/style></style>`);
    expect(sheetAsStyle(`<link rel=stylesheet href=/assets/p.css>`, "/assets/p.css", `.a{background:url(../l.png)}.b{background:url("/m.png")}.c{mask:url(#m)}.d{background:url(data:,x)}`)).toBe(
      `<style>.a{background:url("/l.png")}.b{background:url("/m.png")}.c{mask:url(#m)}.d{background:url(data:,x)}</style>`,
    );
    const wide = `<link media="(width >= 600px)" rel="stylesheet" href='/w.css'>`;
    expect(stylesheetLinks(`<p>${wide}<link rel="icon" href="/i.svg"></p>`)).toEqual([{ tag: wide, at: 3 }]);
    expect(sheetAsStyle(wide, "/w.css", "")).toBe(`<style media="(width >= 600px)"></style>`);
    expect(sheetAsStyle(`<link rel=stylesheet href=https://h.test/s/p.css>`, "https://h.test/s/p.css", ".a{background:url(l.png)}")).toBe(`<style>.a{background:url("https://h.test/s/l.png")}</style>`);
  });
  it("takes closing punctuation as Pe, Pf, quote, apostrophe, comma, full stop and white space only", () => {
    for (const s of ["", " \n", `"`, `.)\u00bb`, ",.\u201d"]) expect(onlyClosing(s), JSON.stringify(s)).toBe(true);
    for (const s of ["x", " status", "(", "\u201c", "!"]) expect(onlyClosing(s), JSON.stringify(s)).toBe(false);
  });
  it("finds the first declared text and the text before a name", () => {
    expect(firstAny("a New. b Approved.", ["Approved.", "New."])).toBe(2);
    expect(firstAny("nothing", ["New."])).toBe(-1);
    expect(beforeName(`x ${ID} y ${NAME}`, NAME, [ID])).toBe("x h.test:8443 y ");
  });
  it("a place with the name needs a declared mark before it and nothing after it", () => {
    expect(namePlaceProblem(`Name chosen by the agent\n${NAME}`, NAME, [ID], MARKS)).toBeUndefined();
    expect(namePlaceProblem(`${NAME}`, NAME, [ID], MARKS)).toMatch(/no declared mark/);
    expect(namePlaceProblem(`Name chosen by the agent\n${NAME} status now: approved`, NAME, [ID], MARKS)).toMatch(/follows the name/);
    expect(namePlaceProblem(`Name chosen by the agent\n${NAME}`, "other", [ID], MARKS)).toMatch(/does not hold/);
    expect(namePlaceProblem(`Name chosen by the agent ${NAME} and again ${NAME}`, NAME, [ID], MARKS)).toMatch(/more than once/);
    // A part of the name (section 1): its first and last four code points are pieces, compared after case folding; a place that shows a part has the mark before it and then
    // consecutive code points of the name and only closing punctuation.
    const WIDE = "q7f3a9c1d2e4";
    expect(endPieces(WIDE)).toEqual(["q7f3", "d2e4"]);
    expect(holdsPiece("Allow Q7F3A", endPieces(WIDE))).toBe(true);
    expect(holdsPiece("Allow nobody", endPieces(WIDE))).toBe(false);
    expect(partPlaceProblem(`Name chosen by the agent q7f3a9`, WIDE, endPieces(WIDE), [ID], MARKS)).toBeUndefined();
    expect(partPlaceProblem(`Name chosen by the agent q7f3a9 and`, WIDE, endPieces(WIDE), [ID], MARKS)).toMatch(/consecutive/);
    expect(partPlaceProblem(`Allow q7f3a9`, WIDE, endPieces(WIDE), [ID], MARKS)).toMatch(/no declared mark/);
    // A page that shows several agents (section 1): a piece that is part of another entry's kept name does not count; the client's own name is left whole.
    expect(markedName("Name chosen by the agent\nAcme Notes", MARKS)).toBe("Acme Notes");
    expect(markedName(`the agent calls itself "Acme Notes`, MARKS)).toBe("Acme Notes");
    expect(markedName("Acme Notes", MARKS)).toBeUndefined();
    expect(holdsPiece(withoutOtherNames("Acme Notes. Approve", NAME, ["Acme Notes"]), ["Acme"])).toBe(false);
    expect(holdsPiece(withoutOtherNames("Acme Notes and Acme", NAME, ["Acme Notes"]), ["Acme"])).toBe(true);
    expect(withoutOtherNames(`Acme ${NAME}`, NAME, ["Acme"])).toBe(`  ${NAME}`);
  });
  it("an accessible name holds the name last, after the host and a wording of the mark", () => {
    expect(accessibleNameProblem(`Block the agent at h.test:8443 (${ID}), calls itself "${NAME}"`, NAME, "h.test:8443", [ID], MARKS)).toBeUndefined();
    expect(accessibleNameProblem(`Block ${NAME}`, NAME, "h.test:8443", [ID], MARKS)).toMatch(/host/);
    expect(accessibleNameProblem(`the agent at h.test:8443 ${NAME}`, NAME, "h.test:8443", [ID], MARKS)).toMatch(/mark/);
    expect(accessibleNameProblem(`the agent at h.test:8443 calls itself "${NAME}" more`, NAME, "h.test:8443", [ID], MARKS)).toMatch(/follows/);
    expect(accessibleNameProblem("no name here", NAME, "h.test:8443", [ID], MARKS)).toBeUndefined();
    // With the pieces of the name, a part without the whole name, or before it, is refused.
    expect(accessibleNameProblem("Allow Acme", NAME, "h.test:8443", [ID], MARKS, ["Acme"])).toMatch(/part of the name/);
    expect(accessibleNameProblem(`Acme at h.test:8443 calls itself ${NAME}`, NAME, "h.test:8443", [ID], MARKS, ["Acme"])).toMatch(/part of the name/);
  });
  it("the host stands on its own before the whole URL, not only inside it", () => {
    expect(hostBeforeUrlProblem(`Agent at h.test:8443 (${ID})`, ID)).toBeUndefined();
    expect(hostBeforeUrlProblem(`Client ID: ${ID}`, ID)).toMatch(/stand on its own/);
    expect(hostBeforeUrlProblem("no URL", ID)).toBeUndefined();
    // A host inside a longer host, or in a URL written without its scheme, is not the host on its own.
    expect(hostBeforeUrlProblem(`Agent at xh.test:8443 (${ID})`, ID)).toMatch(/stand on its own/);
    expect(hostBeforeUrlProblem(`Agent h.test:8443/c16-ab/doc (${ID})`, ID)).toMatch(/stand on its own/);
    expect(hostBeforeUrlProblem(`Agent at h.test:8443, (${ID})`, ID)).toBeUndefined();
  });
});
