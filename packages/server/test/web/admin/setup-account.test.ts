// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 16: the public setup page (wireframe 23; REQ-PRIN-029 item 4, REQ-CRYPT-111 item 6). One failure answer, the three answers after the code verifies, no session on success.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { SetupOutcome, SetupRequest } from "../../../src/admin/api.js";
import { HUMAN_PAGES } from "../../../src/web/pages.js";
import { registerSetupAccount } from "../../../src/web/setup-account.js";
import { makeApp, textOf, type Harness } from "./harness.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));

async function setup(outcome: SetupOutcome | ((r: SetupRequest) => SetupOutcome), withService = true) {
  const complete = vi.fn(async (r: SetupRequest) => (typeof outcome === "function" ? outcome(r) : outcome));
  h = await makeApp(registerSetupAccount, {}, withService ? { setup: { complete } } : {});
  return { h, complete };
}
const fields = { name: "paul", code: "M4PX-7ZQR-2KD9-BN6W", password: "correct horse battery staple", repeat: "correct horse battery staple" };

describe("the setup page", () => {
  it("is public: the form asks for the account name, the code and the password twice, with the code format in words, and sends the headers of a human page", async () => {
    const { h } = await setup({ kind: "done" });
    const r = await h.get("/setup-account");
    const t = textOf(r.body);
    expect(r.status).toBe(200);
    expect(t).toContain("Set up your account");
    expect(t).toContain("Account name");
    expect(t).toContain("16 letters and digits, for example H7QK-2M9D-XW4R-P3TN. Dashes, spaces and capital letters do not matter.");
    expect(t).toContain("At least 15 characters.");
    expect(r.body).toContain('name="password"');
    expect(r.body).toContain('name="repeat"');
    expect(r.body).toContain('autocomplete="new-password"');
    // The first page a new colleague sees: the sign-in layout (panel, wordmark, the block that says what Witan is), no band, and a way to sign in.
    expect(r.body).toContain('<body class="signin">');
    expect(r.body).toContain('<aside class="about">');
    expect(r.body).not.toContain("<header");
    expect(t).toContain("Already set up? Sign in");
    expect(r.body).toContain('<a href="/signin">Sign in</a>');
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["referrer-policy"]).toBe("no-referrer");
    expect(r.headers["set-cookie"]).toBeDefined();
    expect(HUMAN_PAGES.get("POST /setup-account")).toMatchObject({ session: "none", formOnly: true });
  });

  it("the account name and the code are never in a URL", async () => {
    const { h, complete } = await setup({ kind: "done" });
    const r = await h.post("/setup-account", fields);
    expect(r.headers["location"]).toBeUndefined();
    expect(complete).toHaveBeenCalledWith({ kind: "form", ...fields, source: expect.any(String) });
    expect(r.body).not.toMatch(/href="[^"]*(paul|M4PX)/);
  });

  it("the source is the client address the trusted proxy names, as on the sign-in page; an untrusted peer's header is ignored (REQ-SEC-062)", async () => {
    const xff = { "x-forwarded-for": "198.18.0.9" };
    const sourceFrom = async (isTrusted?: (a: string) => boolean): Promise<unknown> => {
      const complete = vi.fn(async (_r: SetupRequest): Promise<SetupOutcome> => ({ kind: "failed" }));
      await h?.close();
      h = await makeApp(registerSetupAccount, {}, { setup: { complete }, ...(isTrusted ? { isTrusted } : {}) });
      await h.post("/setup-account", fields, undefined, { headers: xff });
      return (complete.mock.calls[0]?.[0] as { source?: string } | undefined)?.source;
    };
    expect(await sourceFrom(), "no trusted proxy: the peer").toBe("127.0.0.1");
    expect(await sourceFrom((a) => a === "127.0.0.1"), "a trusted peer: the address it names").toBe("198.18.0.9");
  });

  it("success: no session starts, the page says to sign in, and the code and password are nowhere in it", async () => {
    const { h } = await setup({ kind: "done" });
    const r = await h.post("/setup-account", fields);
    expect(r.status).toBe(200);
    expect(textOf(r.body)).toContain("Your password is set");
    expect(textOf(r.body)).toContain("Sign in with your account name and your new password.");
    expect(r.body).toContain('href="/signin"');
    // TC-AUTH-052 (c): the response sets no cookie at all, the CSRF cookie of a form included (the page has no form).
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(r.body).not.toContain("M4PX");
    expect(r.body).not.toContain("correct horse");
  });

  it("every failure before the code verifies is the one answer, and a field sent twice is the same answer with nothing read", async () => {
    const { h, complete } = await setup({ kind: "failed" });
    const wrong = await h.post("/setup-account", fields);
    const twice = await h.post("/setup-account", { ...fields, code: ["a", "b"] });
    expect(complete).toHaveBeenLastCalledWith({ kind: "malformed" });
    // Uma S6: a retry within the REQ-SEC-062 wait gets the same answer, so the answer says to wait.
    const msg = "This account name and setup code do not work together. Wait a minute, then check both and try again.";
    for (const r of [wrong, twice]) {
      expect(r.status).toBe(400);
      expect(textOf(r.body)).toContain(msg);
      expect(r.body).toContain('role="alert"');
    }
    expect(textOf(wrong.body)).toContain("If yours still does not work, ask your administrator for a new one.");
  });

  it.each([
    ["password_short", "Choose a password with at least 15 characters."],
    ["password_blocklisted", "This password is on the list of common or guessable passwords. Choose another."],
    ["mismatch", "The two entries of the new password are not the same. Nothing was changed."],
  ] as const)("%s: its own sentence, the name is kept and the code and passwords are not", async (kind, sentence) => {
    const { h } = await setup({ kind });
    const r = await h.post("/setup-account", fields);
    expect(r.status).toBe(400);
    expect(textOf(r.body)).toContain(sentence);
    expect(r.body).toContain('value="paul"');
    expect(r.body).not.toContain("M4PX");
    expect(r.body).not.toContain("correct horse");
  });

  it("the service not serving, or not built, is the unavailable page", async () => {
    const { h } = await setup({ kind: "unavailable" });
    const r = await h.post("/setup-account", fields);
    expect(r.status).toBe(503);
    expect(textOf(r.body)).toContain("Setup is unavailable. Try again in a few minutes.");
    await h.close();
    const { h: none } = await setup({ kind: "done" }, false);
    expect((await none.post("/setup-account", fields)).status).toBe(503);
  });

  it("a post without the anti-CSRF value, or as JSON, changes nothing", async () => {
    const { h, complete } = await setup({ kind: "done" });
    expect((await h.post("/setup-account", fields, undefined, { csrf: false })).status).toBe(403);
    expect((await h.post("/setup-account", fields, undefined, { contentType: "application/json", raw: JSON.stringify(fields) })).status).toBe(415);
    expect(complete).not.toHaveBeenCalled();
  });

  it("a hostile account name is text", async () => {
    const { h } = await setup({ kind: "failed" });
    const r = await h.post("/setup-account", { ...fields, name: `"><img src=x onerror=alert(1)>` });
    expect(r.body).not.toContain("<img");
  });
});
