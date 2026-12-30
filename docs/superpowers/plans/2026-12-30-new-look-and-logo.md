<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# New look and logo Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every page the server serves today carries the Witan mark and the approved softer, tighter style.

**Architecture:** The pages stay server-rendered HTML with self-hosted style sheets. The mark is one inline SVG made by one function, plus one SVG file as the tab icon. The style is folded into `witan.css` and `admin.css`; no new sheet is stacked on top.

**Tech Stack:** TypeScript, Fastify, plain CSS, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-30-brain-page-design.md`, sections "Look" and "Build order" part 1. Issue #157.

## Global Constraints

- CSP stays `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'`: no inline style, no `style` attribute, no new script, nothing loaded from elsewhere.
- Spacing only from 4, 8, 12, 16, 24 px. System fonts; serif only for what people wrote.
- Text contrast at least 4.5:1, edges and icons 3:1, touch targets 44 px (small buttons look 36 px and answer to 44), no sideways scroll at 320 px, light and dark.
- Red only where something is lost: remove, delete, disable, block, revoke. Never for a refusal, a dismissal or Cancel.
- The mark: rules of `docs/brand/landing.md` section 12. Only the star moves, never under reduced motion.
- No picture supplied by an agent is ever shown (REQ-PRIN-013 item 5). TC-AUTH-016 (4) and TC-AUTH-059 (7) still pass.
- No em dashes. Noreply commit address. SPDX header in every new file.

## Review Focus

- Forced colours (Windows high contrast): every button and field still has a visible edge. Test in Task 2.
- A 200-code-point account name or scope name in the band, a table and a button: wraps, no sideways scroll at 320 px. Test in Task 2.
- A browser that still asks for `/favicon.ico`: gets 204 and logs no error. Test in Task 1.
- Style sheets are cached for an hour: a page after an upgrade must not mix new HTML with the old sheet. Test in Task 2.
- A screen reader hears "Witan" once, not the drawing as well. Test in Task 1.

### Task 1: The mark and the tab icon

**Files:**
- Create: `packages/server/src/web/mark.ts`, `packages/server/src/web/assets/icon.svg`
- Modify: `packages/server/src/web/layout.ts` (`topBand`, `page`), `packages/server/src/web/admin/shell.ts` (the icon link), `packages/server/src/web/assets.ts` (`FILES`), `packages/server/src/web/assets/witan.css`, `packages/server/src/web/signin.ts`, `packages/server/src/oauth/authorize.ts`
- Test: `packages/server/test/web/mark.test.ts`, `test/web/admin/shell.test.ts:102`, `test/signin.test.ts:75`, `test/web/pages.test.ts`

**Interfaces:**
- Produces: `export function mark(): Html` in `mark.ts`, an inline `<svg class="mark" viewBox="0 0 40 40" aria-hidden="true" focusable="false">` with the paths of the inline mark in `site/index.html` (classes `w`, `head`, `star`).

- [ ] **Step 1: Write the failing tests**

```ts
// mark.test.ts
expect(mark().value).toMatch(/^<svg class="mark" viewBox="0 0 40 40" aria-hidden="true" focusable="false">/);
expect(mark().value).not.toMatch(/style=|<script|<image|href=/);
// the paths are the brand's own: the drawing in site/index.html, so the two cannot drift
for (const d of ["M6 15L13 34 20 20 27 34 34 15"]) { expect(mark().value).toContain(d); expect(siteIndex).toContain(d); }
// pages.test.ts, for the sign-in page, a refusal page and a signed-in page
expect(body).toContain('<link rel="icon" href="/assets/icon.svg" type="image/svg+xml">');
expect(body.match(/<svg class="mark"/g)).toHaveLength(1);
const icon = await env.app.inject({ method: "GET", url: "/assets/icon.svg" });
expect(icon.statusCode).toBe(200);
expect(icon.headers["content-type"]).toBe("image/svg+xml; charset=utf-8");
expect(icon.headers["x-content-type-options"]).toBe("nosniff");
expect((await env.app.inject({ method: "GET", url: "/favicon.ico" })).statusCode).toBe(204);
// shell.test.ts and signin.test.ts: the link's accessible name stays "Witan"
expect(out).toMatch(/<a class="brand" href="\/"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/a>/);
expect(res.body).toMatch(/<p class="brand" aria-hidden="true"><svg class="mark"[^]*?<\/svg><span>Witan<\/span><\/p>/);
```

- [ ] **Step 2: Run them.** `pnpm --filter ./packages/server exec vitest run test/web/mark.test.ts test/web/pages.test.ts test/web/admin/shell.test.ts test/signin.test.ts`. Expected: FAIL, `mark.ts` not found.
- [ ] **Step 3: Implement `mark()`, the icon and their use.** `icon.svg` holds the drawing of `site/favicon.svg` with an SPDX comment. The band and the sign-in panel show mark and word; pages without the band (refusal, error, step-up) show both as a link to `/` above their heading, once. The set-up page uses the sign-in panel. A page that shows something once (recovery codes, a setup key, a setup code) or belongs to an unfinished step shows both without a link, in the band too. The consent page does the same, because it offers no way out but its two buttons, and the signed-out Home page puts the mark in its "Witan" heading.
- [ ] **Step 4: Style the mark in `witan.css`.** White with a gold star `#f2b23a` on green; ink with star `#b7790a` on light paper and `#f2b23a` on dark. The star twinkles three times on the sign-in page and on hover in the band; `@media (prefers-reduced-motion: reduce)` removes both.
- [ ] **Step 5: Run the tests of Step 2.** Expected: PASS.
- [ ] **Step 6: Commit.** `feat(web): Show the Witan mark on every page and as the tab icon`

### Task 2: The softer, tighter style on the present pages

**Files:**
- Modify: `packages/server/src/web/assets/witan.css`, `packages/server/src/web/assets/admin.css`, `packages/server/src/web/layout.ts` and `assets.ts` (versioned addresses), `packages/server/src/web/approval.ts:495`, `declassify.ts:219`, the admin files that pass `danger`
- Test: `packages/server/test/web/style.test.ts` (new), `test/web/admin/shell.test.ts`

**Interfaces:**
- Consumes: `mark()` of Task 1.
- Produces: button classes for all later pages: none (main), `secondary`, `quiet`, `danger`, plus `small`; `export function assetUrl(name: string): string` in `assets.ts`, giving `/assets/<name>?v=<first 12 hex digits of the file's SHA-256>`.

The values are those of the design's "Look" section. Fold the rules into the two sheets and delete the ones they replace.

- [ ] **Step 1: Write the failing tests**

```ts
// style.test.ts
it("uses only the spacing scale for the gap variables", () => {
  expect(vars(witanCss)).toMatchObject({ "--s1": ".25rem", "--s2": ".5rem", "--s3": ".75rem", "--s4": "1rem", "--s5": "1.5rem" });
});
it("keeps red for what is lost", async () => {
  // rendered approval and declassification pages: the refusing button is a second button
  expect(html).toMatch(/<button type="submit" class="secondary">Reject and return to the writer<\/button>/);
  expect(html).not.toMatch(/class="danger">(Reject|Dismiss|Cancel)/);
});
it("names each sheet by its content", async () => {
  expect(body).toMatch(/<link rel="stylesheet" href="\/assets\/witan\.css\?v=[0-9a-f]{12}">/);
  expect((await env.app.inject({ method: "GET", url: assetUrl("witan.css") })).statusCode).toBe(200);
});
it("keeps edges in forced colours", () => {
  expect(witanCss).toMatch(/@media \(forced-colors: active\)[^]*button[^]*border/);
});
```

- [ ] **Step 2: Run them.** `pnpm --filter ./packages/server exec vitest run test/web/style.test.ts`. Expected: FAIL.
- [ ] **Step 3: Rework the tokens and shared parts in `witan.css`:** colours, corners, spacing, buttons, fields, cards, labels, messages, band.
- [ ] **Step 4: Rework `admin.css` on top of it.** Remove its own `a.button`, `button.small`, `.status`, `.choice` and field rules where `witan.css` now has them. Tables and filters stand in one white card each; rows keep today's height; the access table keeps green and red, which mean allow and deny there.
- [ ] **Step 5: Go through every `danger`.** Stays: removing a factor, disabling an account, revoking a key, deleting a group, blocking an agent. Becomes `secondary`: both "Reject and return to the writer" buttons. Becomes the plain main button: "Save access" and "Save roles anyway", where saving loses nothing and the warning above carries the message. List each one in the pull request.
- [ ] **Step 6: Add `assetUrl` and use it for every sheet and script link.** The route ignores the query; the allow-list does not change.
- [ ] **Step 7: Check in a browser** at 320, 390 and 1280 px, light and dark, on: sign-in, set up, refusal, factors, approvals (empty and with entries), one approval, a declassification request, accounts, one account, create a scope, a scope, agents, agent access, audit, settings; once with a 200-code-point account and scope name. No sideways scroll, 44 px targets, contrast measured. Screenshots go with the report.
- [ ] **Step 8: Run** `pnpm --filter ./packages/server exec vitest run test/web test/signin.test.ts` and the typecheck. Expected: PASS.
- [ ] **Step 9: Commit.** `feat(web): Give every page the softer, tighter style`
