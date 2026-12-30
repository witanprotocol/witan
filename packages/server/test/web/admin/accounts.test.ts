// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Task 16: the account pages (wireframes 02 to 07, 24; REQ-ADM-010 to 016, REQ-PRIN-029 to 032; Uma F1 to F6, I5, I8, I9, N1, N2, N3, N6). Against in-memory fakes of AdminServices.
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AccountActionKind, AccountDetail, AccountSummary, AdminResult, DraftKey, FormToken, SetupCodeIssued } from "../../../src/admin/api.js";
import { registerAdmin } from "../../../src/web/admin/index.js";
import { KeyServiceUnavailable } from "../../../src/crypto/key-service.js";
import { H, detail, group, hiddenOf, inAttribute, ref, scope, summary, tok, unreadable } from "./fixtures.js";
import { makeApp, textOf, ACTOR, type Harness, type Over } from "./harness.js";

let h: Harness | undefined;
afterEach(async () => void (await h?.close()));

const ALL: AccountDetail["forms"] = Object.fromEntries((["account.setup_code", "account.setup_code_cancel", "account.disable", "account.enable", "account.roles", "account.display_name", "account.sessions_revoke", "account.password_reenable", "account.reset"] as AccountActionKind[]).map((k) => [k, tok(k)]));
const LOCAL_ONLY = 'works only on this computer, so a colleague cannot reach it. Before you invite colleagues, give Witan a web address: see "Opening it to the network" in docs/operators.md.';
const ISSUED: SetupCodeIssued = { handle: H.carol, code: "H7QK2M9DXW4RP3TN", expires: "2026-12-09T09:30:00.000Z" };
const done = (line: string, value?: unknown): AdminResult<never> => ({ kind: "done", line, ...(value !== undefined ? { value } : {}) }) as never;

async function app(over: Over, extra: Parameters<typeof makeApp>[2] = {}): Promise<Harness> {
  h = await makeApp(registerAdmin, over, extra);
  return h;
}
const withDetail = (d: AccountDetail | null, extra: Record<string, unknown> = {}): Over => ({ accounts: { detail: vi.fn(async () => d), ...extra } as never });

describe("the list (wireframe 02)", () => {
  const rows: AccountSummary[] = [
    summary(H.sam, "sam", { admin: true }),
    { readable: false, handle: H.ghost, admin: true, stewardOf: [], status: "unknown" },
    summary(H.carol, "carol", { stewardOf: [scope("s1", "Sales")], failures: 12, factors: { totp: 0, passkey: 0 } }),
    summary(H.erin, "erin", { passwordDisabled: true, factors: { totp: 0, passkey: 2 } }),
    summary("FRANK9QXA2BHD4TRW6YJ" as never, "frank", { status: "disabled", totpDisabled: true }),
    summary("PAUL09QXA2BHD4TRW6YJ" as never, "paul", { awaitingSetup: true, factors: { totp: 0, passkey: 0 }, holdUntil: "2026-12-09T09:10:00.000Z" }),
  ];
  const list = (accounts = rows, page = 1, pages = 3) => vi.fn(async () => ({ accounts, page, pages, forms: { "account.create": tok("c") } }));

  it("shows one table, administrators first as the service orders them, with roles, status and factors in words, and no email column", async () => {
    const a = await app({ accounts: { list: list() } as never });
    const r = await a.get("/admin/accounts", "admin");
    const t = textOf(r.body);
    expect(r.status).toBe(200);
    expect(r.body).toContain("<caption>Accounts, administrators first</caption>");
    expect(t).toContain("sam (you)");
    expect(t).toContain("Unreadable account");
    expect(t).toContain("Steward of Sales");
    expect(t).toContain("12 wrong passwords in a row");
    expect(t).toContain("Password sign-in turned off");
    expect(t).toContain("Turned off");
    expect(t).toContain("Authenticator app (turned off)");
    expect(t).toContain("2 passkeys");
    expect(t).toContain("Waiting for setup");
    expect(t).toContain("Can make changes from 9 December 2026 at 09:10 UTC");
    expect(r.body).not.toMatch(/<th[^>]*>\s*Email/i);
    expect(r.body).toContain(`href="/admin/accounts/${H.carol}"`);
    expect(r.body).toContain('data-label="Second factors"');
  });

  it("pages: 'Page n of N', a next link, and the end stated in the place of Next on the last page (Uma 14.5)", async () => {
    const a = await app({ accounts: { list: list(rows, 1, 3) } as never });
    const first = await a.get("/admin/accounts", "admin");
    expect(textOf(first.body)).toContain("Page 1 of 3");
    expect(first.body).toContain('href="/admin/accounts?page=2"');
    expect(first.body).not.toContain("Previous page");
    await a.close();
    const b = await app({ accounts: { list: list(rows, 3, 3) } as never });
    const last = await b.get("/admin/accounts?page=3", "admin");
    expect(textOf(last.body)).toContain("This is the last page.");
    expect(last.body).toContain('href="/admin/accounts?page=2"');
    expect(b.services.accounts.list).toHaveBeenCalledWith(ACTOR, { page: 3 });
  });

  it("a page number that is not a number is page 1", async () => {
    const a = await app({ accounts: { list: list() } as never });
    await a.get("/admin/accounts?page=abc", "admin");
    expect(a.services.accounts.list).toHaveBeenCalledWith(ACTOR, { page: 1 });
  });

  it("the only account is you: it says so and offers Create an account", async () => {
    const a = await app({ accounts: { list: list([summary(H.sam, "sam", { admin: true })]) } as never });
    const r = await a.get("/admin/accounts", "admin");
    expect(textOf(r.body)).toContain("You are the only person who can sign in. Create accounts for your colleagues.");
    expect(r.body).toContain('href="/admin/accounts/new"');
  });

  it("search and find are POST forms with no token and no field in any URL", async () => {
    const a = await app({ accounts: { list: list() } as never });
    const r = await a.get("/admin/accounts", "admin");
    expect(r.body).toContain('action="/admin/accounts/search"');
    expect(r.body).toContain('action="/admin/accounts/find"');
    expect(hiddenOf(r.body, "/admin/accounts/search", "token")).toBeUndefined();
    expect(r.body).toContain("Paste the whole reference from a notice. Spaces and capital letters do not matter.");
    expect(r.body).not.toMatch(/email/i); // Witan sends none (#169)
    expect(r.body).not.toMatch(/<form[^>]*method="get"/i);
  });

  it("a name that is hostile markup is text, and never inside an attribute", async () => {
    const evil = `"><img src=x onerror=alert(1)>`;
    const a = await app({ accounts: { list: list([summary(H.carol, evil)]) } as never });
    const r = await a.get("/admin/accounts", "admin");
    expect(r.body).not.toContain("<img");
    expect(inAttribute(r.body, "onerror")).toBe(false);
  });

  it("the key service down is the whole-page unavailable answer, with no partial list", async () => {
    // The class the key service throws (it sets no name of its own: a check by name never met it in a running server).
    const e = new KeyServiceUnavailable();
    const a = await app({ accounts: { list: vi.fn(async () => Promise.reject(e)) } as never });
    const r = await a.get("/admin/accounts", "admin");
    expect(r.status).toBe(503);
    expect(textOf(r.body)).toContain("Administration is unavailable");
    expect(r.body).not.toContain("<table");
  });
});

describe("search and find (REQ-ADM-011)", () => {
  it("search with matches shows them with the count; the term is echoed only in this response", async () => {
    const search = vi.fn(async () => ({ matches: [summary(H.carol, "carol")], more: false }));
    const a = await app({ accounts: { search } as never });
    const r = await a.post("/admin/accounts/search", { term: " car " }, "admin");
    expect(search).toHaveBeenCalledWith(ACTOR, "car");
    expect(textOf(r.body)).toContain('Accounts matching "car": 1');
    expect(r.headers["cache-control"]).toBe("no-store");
  });

  it("search with no match echoes the term as text and offers Clear search; a hostile term is escaped", async () => {
    const a = await app({ accounts: { search: vi.fn(async () => ({ matches: [], more: false })) } as never });
    const r = await a.post("/admin/accounts/search", { term: "<b>carl</b>" }, "admin");
    expect(textOf(r.body)).toContain('No account matches "<b>carl</b>". Check the spelling, or clear the search.');
    expect(r.body).not.toContain("<b>carl");
    expect(r.body).toContain('href="/admin/accounts"');
  });

  it("search with more than 20 matches says it shows the first 20 (Uma I9)", async () => {
    const a = await app({ accounts: { search: vi.fn(async () => ({ matches: [summary(H.carol, "carol")], more: true })) } as never });
    expect(textOf((await a.post("/admin/accounts/search", { term: "c" }, "admin")).body)).toContain("Showing the first 20 matches. Type more of the name to narrow the search.");
  });

  it("an empty term goes back to the list; nothing is searched", async () => {
    const search = vi.fn();
    const a = await app({ accounts: { search } as never });
    const r = await a.post("/admin/accounts/search", { term: "   " }, "admin");
    expect(r.status).toBe(303);
    expect(r.headers["location"]).toBe("/admin/accounts");
    expect(search).not.toHaveBeenCalled();
  });

  it("find by reference goes to the account; a reference that matches nothing is one answer and is not echoed", async () => {
    const byHandle = vi.fn(async (_a: unknown, text: string) => (text === "carol ref" ? H.carol : null));
    const a = await app({ accounts: { byHandle } as never });
    const ok = await a.post("/admin/accounts/find", { reference: "carol ref" }, "admin");
    expect(ok.status).toBe(303);
    expect(ok.headers["location"]).toBe(`/admin/accounts/${H.carol}`);
    // REQ-ADM-002: a redirect of the admin page carries the admin headers as well.
    expect([ok.headers["cache-control"], ok.headers["referrer-policy"]]).toEqual(["no-store", "no-referrer"]);
    const no = await a.post("/admin/accounts/find", { reference: "SECRET-LOOKING-VALUE" }, "admin");
    expect(textOf(no.body)).toContain("No account has this reference. Check that you copied the whole reference from the notice.");
    expect(no.body).not.toContain("SECRET-LOOKING-VALUE");
  });
});

describe("create (wireframe 04)", () => {
  const groups = vi.fn(async () => ({ groups: [{ ...group("GRPSALES1", "Sales team", 8), mappedTo: [] }, { ...group("GRPOFFICE", null, 12), mappedTo: [] }], forms: {} }));
  const list = vi.fn(async () => ({ accounts: [], page: 1, pages: 1, forms: { "account.create": tok("create") } }));
  const base = (create = vi.fn()): Over => ({ accounts: { list, create } as never, groups: { list: groups } as never });

  it("the form has the name field with its rules, the groups as choices with their reference and size, an optional name shown to colleagues, and no password, email or admin box", async () => {
    const a = await app(base());
    const r = await a.get("/admin/accounts/new", "admin");
    const t = textOf(r.body);
    expect(t).toContain("Account name");
    expect(t).toContain("Names are compared without regard to capital letters, so Carol and carol are the same name.");
    expect(t).toContain("Sales team (ref grpsa, 8 people)".replace("grpsa", "grps"));
    expect(t).toContain("Unknown (ref grpo, 12 people)");
    expect(t).toContain("Every new account starts as a member.");
    expect(r.body).toContain('name="g__GRPSALES1"');
    expect(hiddenOf(r.body, "/admin/accounts/new", "token")).toBe("tok-create");
    expect(r.body).not.toContain('type="password"');
    expect(r.body).not.toContain('name="email"');
    expect(r.body).not.toContain('name="admin"');
    expect(t).toContain("Name shown to colleagues (optional)");
    expect(r.body).toMatch(/<input[^>]*name="display_name"/);
    expect(t).not.toContain(LOCAL_ONLY);
  });

  // #155: on the default setup the address a colleague is sent to is this computer's own.
  it.each(["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"])("with the public address %s the form and the setup code page, first and new code, say it works only on this computer", async (address) => {
    const local = { cfg: { publicBaseUrl: new URL(address) } as never };
    const paul = summary(H.carol, "paul", { awaitingSetup: true, factors: { totp: 0, passkey: 0 } });
    const issued = vi.fn(async () => done("none", ISSUED));
    const a = await app({ accounts: { list, create: issued, detail: vi.fn(async () => detail(paul, { forms: { "account.setup_code": tok("sc") } })), issueSetupCode: issued } as never, groups: { list: groups } as never }, local);
    const pages = [
      await a.get("/admin/accounts/new", "admin"),
      await a.post("/admin/accounts/new", { token: "tok-create", name: "carol" }, "admin"),
      await a.post(`/admin/accounts/${H.carol}/setup-code`, { token: "tok-sc" }, "admin"),
    ];
    for (const p of pages) expect(textOf(p.body)).toContain(`Warning: ${address} ${LOCAL_ONLY}`);
    // Before the code, so it is read before the code is handed out.
    for (const p of pages.slice(1)) expect(p.body.indexOf("works only on this computer")).toBeLessThan(p.body.indexOf('class="grp"'));
  });

  it("a created account answers with the setup code page itself: shown once, no redirect, no done line, no Print button, the print line instead", async () => {
    const create = vi.fn(async () => done("none", ISSUED));
    const a = await app(base(create));
    const r = await a.post("/admin/accounts/new", { token: "tok-create", name: "carol", display_name: "", g__GRPSALES1: "1" }, "admin");
    // An empty field is no name; anything typed goes to the server as typed.
    expect(create).toHaveBeenCalledWith(ACTOR, "tok-create", { name: "carol", groups: ["GRPSALES1"] });
    expect(r.status).toBe(200);
    expect(r.headers["location"]).toBeUndefined();
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["referrer-policy"]).toBe("no-referrer");
    const t = textOf(r.body);
    expect(t).toContain("Setup code for carol");
    expect(r.body.match(/class="grp"/g)).toHaveLength(4);
    expect(t).toContain("Give this code to carol in person, by phone or on paper. Do not send it by email or chat.");
    expect(t).toContain("It works once and ends on 9 December 2026 at 09:30 UTC.");
    expect(t).toContain("https://brain.example.com/setup-account");
    expect(t).not.toContain(LOCAL_ONLY);
    expect(t).toContain("This is the only time the code is shown.");
    expect(t).toContain("To print the code, use your browser's Print command before you leave this page.");
    expect(r.body).not.toMatch(/<button[^>]*>\s*Print/);
    expect(r.body).not.toContain('class="success"');
    expect(inAttribute(r.body, "H7QK")).toBe(false);
    expect(r.body).toContain(`href="/admin/accounts/${H.carol}"`);
    // Shown once: nothing as easy to press as the logo leads away from it.
    expect(r.body).toContain('<span class="brand"><svg class="mark"');
    expect(r.body).not.toContain('<a class="brand"');
  });

  it("an invalid name shows the error summary and the inline error with the input and the ticked groups kept", async () => {
    const create = vi.fn(async () => ({ kind: "invalid", fields: { name: "name_taken" }, input: { name: "CAROL" } }) as AdminResult<never>);
    const a = await app(base(create));
    const r = await a.post("/admin/accounts/new", { token: "tok-create", name: "CAROL", g__GRPSALES1: "1" }, "admin");
    expect(r.status).toBe(400);
    expect(r.body).toContain('id="error-summary"');
    expect(r.body).toContain('<a href="#name">This name is already taken.');
    expect(r.body).toContain('aria-invalid="true"');
    expect(r.body).toContain('value="CAROL"');
    expect(r.body).toMatch(/name="g__GRPSALES1"[^>]*checked/);
  });

  it("a reload of the setup code page resends a used form: it says the form was already sent, never that the name is taken (Quinn Q13)", async () => {
    const create = vi.fn(async () => ({ kind: "stale", why: "used" }) as AdminResult<never>);
    const r = await (await app(base(create))).post("/admin/accounts/new", { token: "tok-create", name: "carol" }, "admin");
    expect(r.status).toBe(409);
    // Uma N3: the account exists, its code is gone, and a new one is made from the account (linked from Accounts).
    expect(textOf(r.body)).toContain("This form was already sent, so the account was created. Its setup code was shown only once. If you did not note it, open the account from Accounts and make a new setup code.");
    expect(r.body).toMatch(/id="focus-box"[^>]*>[^<]*<a href="\/admin\/accounts">Accounts<\/a>/);
    expect(textOf(r.body)).not.toContain("Check the current details below");
    expect(textOf(r.body)).not.toContain("already taken");
  });

  it("a form that is not fresh goes to step-up and back to this form with its draft; the return shows the kept name and the stepped line", async () => {
    const create = vi.fn(async () => ({ kind: "stepup", draftKey: "dk1" as DraftKey }) as AdminResult<never>);
    const draft = vi.fn(async (_a: unknown, k: string) => (k === "dk1" ? { name: "carol", groups: ["GRPSALES1"] } : null));
    const a = await app({ ...base(create), draft: draft as never });
    const r = await a.post("/admin/accounts/new", { token: "tok-create", name: "carol" }, "admin");
    expect(r.status).toBe(303);
    expect(r.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent("/admin/accounts/new")}&draft=dk1`);
    const back = await a.get("/admin/accounts/new?draft=dk1&stepped=1", "admin");
    expect(draft).toHaveBeenLastCalledWith(expect.anything(), "dk1", { kind: "account.create", objectRef: "new", token: "tok-create" });
    expect(back.body).toContain('value="carol"');
    // The ticked group comes back too (Quinn Q1).
    expect(back.body).toMatch(/name="g__GRPSALES1"[^>]*checked/);
    expect(textOf(back.body)).toContain("You confirmed it is you");
    // Focus lands on the line that says the change was not saved yet (Uma S5).
    expect(back.body).toMatch(/<div class="lines focus-target" tabindex="-1" autofocus><p class="success" role="status">You confirmed it is you/);
    const gone = await a.get("/admin/accounts/new?draft=nope", "admin");
    expect(textOf(gone.body)).toContain("Your entries were not kept. This happens after 30 minutes, or when Witan restarts. Enter them again.");
  });

  it("a post with no form token is the existing forbidden page and calls nothing", async () => {
    const create = vi.fn();
    const a = await app(base(create));
    const r = await a.post("/admin/accounts/new", { name: "carol" }, "admin");
    expect(r.status).toBe(403);
    expect(create).not.toHaveBeenCalled();
  });

  it("held and no_factor are their fixed pages", async () => {
    const a = await app(base(vi.fn(async () => ({ kind: "held", until: "2026-12-09T09:10:00.000Z" }) as AdminResult<never>)));
    const held = await a.post("/admin/accounts/new", { token: "t", name: "carol" }, "admin");
    expect(held.status).toBe(403);
    expect(textOf(held.body)).toContain("You cannot make this change yet");
    expect(textOf(held.body)).toContain("9 December 2026 at 09:10 UTC");
    await a.close();
    const b = await app(base(vi.fn(async () => ({ kind: "no_factor" }) as AdminResult<never>)));
    expect(textOf((await b.post("/admin/accounts/new", { token: "t", name: "carol" }, "admin")).body)).toContain("Add a second factor first");
  });

});

describe("one account (wireframe 03)", () => {
  const carol = summary(H.carol, "carol", { stewardOf: [scope("s1", "Sales")] });
  const view = (over: Partial<AccountDetail> = {}, a: AccountSummary = carol) => detail(a, { forms: ALL, groups: [group("GRPSALES1", "Sales team", 8)], ...over });
  const page = async (d: AccountDetail | null, who = "admin") => {
    const a = await app(withDetail(d));
    return a.get(`/admin/accounts/${H.carol}`, who);
  };

  it("shows the sections, the reference, groups with their reference and the actions the server offers", async () => {
    const r = await page(view());
    const t = textOf(r.body);
    expect(r.status).toBe(200);
    for (const s of ["Account", "Roles", "Groups", "Sign-in and second factors", "Activity"]) expect(r.body).toContain(`<h2>${s}</h2>`);
    expect(r.body).toContain("<h1");
    expect(t).toContain("Reference CARO L9QX A2BH D4TR W6YJ");
    expect(t).toContain("Active.");
    expect(t).toContain("Member. Steward of: Sales.");
    expect(t).toContain("Sales team (ref grps)");
    expect(t).toContain("Password sign-in: Normal.");
    expect(t).toContain("Second factors: Authenticator app.");
    for (const href of ["/turn-off", "/roles", "/reset", "/signout"]) expect(r.body).toContain(`href="/admin/accounts/${H.carol}${href}"`);
    expect(r.body).toContain(`href="/admin/audit?handle=${H.carol}"`);
    expect(t.toLowerCase()).not.toContain("email");
    expect(t).not.toMatch(/ (her|his|she|he) /i);
  });

  it("an action the server does not offer is not shown", async () => {
    const r = await page(view({ forms: { "account.roles": tok("r") } }));
    expect(r.body).toContain("/roles");
    for (const href of ["/turn-off", "/reset", "/signout"]) expect(r.body).not.toContain(`/admin/accounts/${H.carol}${href}`);
  });

  it("an administrator target carries the 'confirm it is you first' line next to sign-out and turn-off (Uma I1 of F2)", async () => {
    const r = await page(view({}, summary(H.carol, "dave", { admin: true })));
    expect(textOf(r.body)).toContain("dave is an administrator, so you need to confirm it is you first.");
  });

  it("a member target does not carry it", async () => {
    expect(textOf((await page(view())).body)).not.toContain("so you need to confirm it is you first");
  });

  it("your own account: no turn-off, no reset; the recovery-code text, and the operator-command text only when the command exists (Uma N3)", async () => {
    const mine = summary(H.carol, "sam", { admin: true });
    const without = textOf((await page(view({ own: true, operatorCommand: false, forms: { "account.roles": tok("r") } }, mine))).body);
    expect(without).toContain("Your own account cannot be turned off here.");
    expect(without).toContain("To reset your own second factors, sign in with a recovery code, or ask another administrator.");
    expect(without).not.toContain("with a command");
    expect(without).toContain("Manage your second factors");
    const withCmd = textOf((await page(view({ own: true, operatorCommand: true, forms: {} }, mine))).body);
    expect(withCmd).toContain("the person who runs the server can remove your second factors with a command");
  });

  it("your own account with password sign-in turned off reads 'Ask another administrator, or the person who runs the server' and never 'yourself' (decision #278)", async () => {
    const r = await page(view({ own: true, forms: {} }, summary(H.carol, "sam", { admin: true, passwordDisabled: true })));
    const t = textOf(r.body);
    expect(t).toContain("Ask another administrator, or the person who runs the server, to turn it back on.");
    expect(t).not.toContain("yourself");
    expect(t).not.toContain("Sign in with a passkey");
  });

  it("the last administrator: turn-off is not offered and the reason is said (REQ-PRIN-031 item 3)", async () => {
    const r = await page(view({ lastAdmin: true, forms: { "account.roles": tok("r") } }, summary(H.carol, "dave", { admin: true })));
    expect(textOf(r.body)).toContain("dave is the only administrator who can sign in. Make someone else an administrator first.");
    expect(r.body).not.toContain("/turn-off");
  });

  it("an account that is turned off offers Turn account back on", async () => {
    const r = await page(view({}, summary(H.carol, "frank", { status: "disabled" })));
    expect(textOf(r.body)).toContain("Turned off. frank cannot sign in.");
    expect(r.body).toContain("/turn-on");
    expect(r.body).not.toContain("/turn-off");
  });

  it("password sign-in turned off with rising failures and a hold shows each in words, and offers the re-enable", async () => {
    const r = await page(view({}, summary(H.carol, "carol", { passwordDisabled: true, failures: 12, holdUntil: "2026-12-09T09:10:00.000Z" })));
    const t = textOf(r.body);
    expect(t).toContain("Password sign-in: Turned off after too many wrong passwords. 12 wrong passwords in a row since the last successful sign-in.");
    expect(t).toContain("A new second factor was added after a reset. It can approve and make changes from 9 December 2026 at 09:10 UTC.");
    expect(r.body).toContain("/reenable");
  });

  it("an account turned off while waiting for setup says it is off and offers to turn it back on, not a setup code (Quinn Q3)", async () => {
    const off = summary(H.carol, "paul", { awaitingSetup: true, status: "disabled", factors: { totp: 0, passkey: 0 } });
    const r = await page(view({ setup: { code: "live", expires: "2026-12-09T09:30:00.000Z" }, forms: { "account.enable": tok("on") } }, off));
    const t = textOf(r.body);
    expect(t).toContain("Turned off. paul cannot sign in.");
    expect(r.body).toContain(`href="/admin/accounts/${H.carol}/turn-on"`);
    expect(t).not.toContain("Waiting for paul to set up the account");
    expect(r.body).not.toContain("/setup-code");
  });

  it("waiting for setup, three code states: a live code with its end, an ended code, no code; no roles, reset or sign-out action", async () => {
    const waiting = summary(H.carol, "paul", { awaitingSetup: true, factors: { totp: 0, passkey: 0 } });
    const live = await page(view({ setup: { code: "live", expires: "2026-12-09T09:30:00.000Z" } }, waiting));
    expect(textOf(live.body)).toContain("Waiting for paul to set up the account. The setup code ends on 9 December 2026 at 09:30 UTC.");
    expect(live.body).toContain("/setup-code");
    expect(live.body).toContain('action="/admin/accounts/' + H.carol + '/setup-code/cancel"');
    expect(hiddenOf(live.body, `/admin/accounts/${H.carol}/setup-code/cancel`, "token")).toBe("tok-account.setup_code_cancel");
    for (const gone of ["/roles", "/reset", "/signout"]) expect(live.body).not.toContain(`/admin/accounts/${H.carol}${gone}`);
    const t = textOf(live.body);
    expect(t).toContain("paul can be made an administrator or a steward after setting up the account.");
    expect(t).toContain("Nothing to show until paul has set up the account.");
    for (const code of [{ code: "none" as const }, undefined]) {
      const r = await page(view({ ...(code ? { setup: code } : {}) }, waiting));
      expect(textOf(r.body)).toContain("No setup code is waiting: it ended, or it was cancelled.");
    }
  });

  it("an account whose record does not open: the fixed text, the reference, only the narrowing actions, and what cannot be done", async () => {
    const ghost: AccountSummary = { readable: false, handle: H.carol, admin: true, stewardOf: [scope("s1", "Sales")], status: "enabled" };
    const r = await page(view({ forms: { "account.roles": tok("r"), "account.sessions_revoke": tok("s"), "account.disable": tok("d") } }, ghost));
    const t = textOf(r.body);
    expect(r.body).toContain("<h1");
    expect(t).toContain("Unreadable account");
    expect(t).toContain("This account's record cannot be opened");
    expect(t).toContain("Restoring from a backup is the way back.");
    expect(t).toContain("Remove administrator role");
    expect(t).toContain("Remove steward role: Sales");
    expect(t).toContain("Sign out everywhere");
    expect(t).toContain("Because the record cannot be opened, you cannot reset its second factors");
    expect(r.body).not.toContain("/reset");
    expect(r.body).not.toContain("/reenable");
  });

  it("an unknown handle is the not-found page", async () => {
    expect((await page(null)).status).toBe(404);
  });

  it("the name shown to colleagues: its value or none, as text, with a form of its own; removing it is a separate form (REQ-PRIN-026)", async () => {
    const own = `/admin/accounts/${H.carol}/display-name`;
    const none = await page(view({}));
    expect(textOf(none.body)).toContain('Name shown to colleagues None. Colleagues see "a colleague" instead. People who approve notes see the sign-in name. Add a name');
    await h?.close();
    const remove = vi.fn(async () => done("display_name_removed"));
    const carol = summary(H.carol, "carol", { displayName: "Carol <i>" });
    const a = await app(withDetail(view({}, carol), { removeDisplayName: remove, setDisplayName: vi.fn(async () => ({ kind: "invalid", fields: { display_name: "name_empty" }, input: { display_name: " " } })) }));
    const shown = await a.get(`/admin/accounts/${H.carol}`, "admin");
    expect(shown.body).toContain("<bdi>Carol &#60;i&#62;</bdi>");
    expect(shown.body).toContain(`href="${own}"`);
    const form = await a.get(own, "admin");
    expect(form.body).toContain('value="Carol &#60;i&#62;"');
    expect(textOf(form.body)).toContain("A change shows on every note carol ever wrote, not only on new ones.");
    expect(textOf(form.body)).toContain("For example Alice Smith. Do not use the sign-in name.");
    expect(textOf(form.body)).toContain("People who approve notes will still see the sign-in name.");
    const bad = await a.post(own, { token: "tok-account.display_name", display_name: " " }, "admin");
    expect(bad.status).toBe(400);
    expect(bad.body).toContain('<a href="#display_name">Enter a name. To show no name, use &#34;Remove the name&#34; below.');
    const gone = await a.post(`${own}/remove`, { token: hiddenOf(form.body, `${own}/remove`, "token") as string }, "admin");
    expect(remove).toHaveBeenCalledWith(ACTOR, "tok-account.display_name", H.carol);
    expect(gone.headers["location"]).toBe(`/admin/accounts/${H.carol}?done=display_name_removed`);
    await a.close();
    // Every reason that applies is on the one page before the save, in Uma's order (decision #386).
    for (const [clash, reasons] of [
      [{ ownSignIn: true, signInOf: "bob", others: { count: 3, first: "annl" } }, ["This is the name carol signs in with. Everyone who can read carol's notes would see it, and so would their AI apps. It is safer to keep sign-in names private. A full name, such as Alice Smith, is better.", "Another person signs in with this name: bob. Colleagues could think that bob wrote carol's notes, and they would see a sign-in name that is safer kept private.", "3 other people already have this name, among them the account annl. Colleagues will not be able to tell them apart."]],
      [{ ownSignIn: false, others: { count: 1, first: "annl" } }, ["Another person already has this name: the account annl. Colleagues will not be able to tell the two apart."]],
    ] as const) {
      const c = await app(withDetail(view({}, carol), { setDisplayName: vi.fn(async () => ({ kind: "confirm", warning: "display_name_shared", clash, token: tok("next"), draftKey: "dk" })) }));
      const asked = await c.post(own, { token: "tok-account.display_name", display_name: "Carol" }, "admin");
      expect(textOf(asked.body)).toContain(`Use the name "Carol" for carol? Warning: check this name before you use it. ${reasons.join(" ")} Use this name anyway Go back and change it`);
      await c.close();
    }
    // A record that does not open offers no such form (REQ-ADM-013 item 1).
    const b = await app(withDetail(detail({ readable: false, handle: H.carol, admin: false, stewardOf: [], status: "enabled" })));
    expect((await b.get(`/admin/accounts/${H.carol}`, "admin")).body).not.toContain("/display-name");
    expect((await b.get(own, "admin")).status).toBe(409);
  });
});

describe("roles (wireframe 07)", () => {
  const carol = summary(H.carol, "carol", { stewardOf: [scope("s1", "Sales")], factors: { totp: 0, passkey: 0 } });
  const scopes = vi.fn(async () => ({
    scopes: [
      { scope: scope("org", "Example Ltd", "org"), groups: [], stewards: [], broken: false },
      { scope: scope("s1", "Sales"), groups: [], stewards: [{ account: ref(H.carol, "carol"), inactive: "not_member" as const }], broken: false },
      { scope: scope("s2", "Office"), groups: [group("GRPSALES1", "Sales team", 8)], stewards: [], broken: false },
      { scope: scope("s3", "Archive"), groups: [group("GRPOFFICE", "Office team", 12)], stewards: [], broken: false },
    ],
    forms: {},
  }));
  const setup = (d: AccountDetail, saveRoles = vi.fn()) => app({ ...withDetail(d, { saveRoles }), scopes: { list: scopes } as never });
  const body = (over: Partial<AccountDetail> = {}, a = carol) => detail(a, { forms: { "account.roles": tok("roles") }, groups: [group("GRPSALES1", "Sales team", 8)], ...over });

  it("shows the administrator box and a steward box per group scope the person is a member of or already steward of; the org scope is a sentence, not a box; no-factor helper and the inactive-steward line", async () => {
    const a = await setup(body());
    const r = await a.get(`/admin/accounts/${H.carol}/roles`, "admin");
    const t = textOf(r.body);
    expect(t).toContain("Roles for carol");
    expect(r.body).toMatch(/name="s__s1"[^>]*checked/);
    expect(r.body).toContain('name="s__s2"');
    expect(r.body).not.toContain('name="s__s3"');
    expect(r.body).not.toContain('name="s__org"');
    expect(t).toContain("All administrators are stewards of the organisation scope.");
    expect(t).toContain("carol has no second factor. Until they add one, they cannot make most changes as an administrator. They are asked to add one at every sign-in.");
    expect(t).toContain("Inactive: carol is no longer a member of Sales. Untick to remove the role.");
    expect(hiddenOf(r.body, `/admin/accounts/${H.carol}/roles`, "token")).toBe("tok-roles");
  });

  it("with no steward box to offer, the page says why: no group scopes at all, or the person is in no group that reads one", async () => {
    const none = await app({ ...withDetail(body(), { saveRoles: vi.fn() }), scopes: { list: vi.fn(async () => ({ scopes: [{ scope: scope("org", "Example Ltd", "org"), groups: [], stewards: [], broken: false }], forms: {} })) } as never });
    const t0 = textOf((await none.get(`/admin/accounts/${H.carol}/roles`, "admin")).body);
    expect(t0).toContain("There are no group scopes yet. Create a scope first.");
    const a = await setup(body({ groups: [] }, summary(H.carol, "carol", { stewardOf: [] })));
    const t1 = textOf((await a.get(`/admin/accounts/${H.carol}/roles`, "admin")).body);
    expect(t1).toContain("carol is not a member of a group that reads a scope. Add them to a group first.");
    expect(t1).not.toContain("There are no group scopes yet");
  });

  it("the last administrator's box is aria-disabled and still sent, with the reason beside it", async () => {
    const a = await setup(body({ lastAdmin: true }, summary(H.carol, "dave", { admin: true })));
    const r = await a.get(`/admin/accounts/${H.carol}/roles`, "admin");
    expect(r.body).toMatch(/name="admin"[^>]*aria-disabled="true"/);
    expect(r.body).not.toMatch(/name="admin"[^>]*\sdisabled[\s>]/);
    expect(textOf(r.body)).toContain("dave is the only administrator who can sign in. Make someone else an administrator before you remove this role.");
  });

  it("back from a step-up, the roles form shows the kept boxes, not the stored roles (Quinn Q1)", async () => {
    const draft = vi.fn(async (_a: unknown, k: string, f: { kind: string }) => (k === "dkr" && f.kind === "account.roles" ? { admin: true, stewardOf: ["s2"] } : null));
    const a = await app({ ...withDetail(body(), { saveRoles: vi.fn() }), scopes: { list: scopes } as never, draft: draft as never });
    const r = await a.get(`/admin/accounts/${H.carol}/roles?draft=dkr&stepped=1`, "admin");
    expect(textOf(r.body)).toContain("You confirmed it is you");
    expect(r.body).toMatch(/name="admin"[^>]*checked/);
    expect(r.body).toMatch(/name="s__s2"[^>]*checked/);
    expect(r.body).not.toMatch(/name="s__s1"[^>]*checked/);
    await a.close();
    // Another admin changed the roles during the step-up: the stored roles with the box, and no line about the entries (#110).
    const b = await app({ ...withDetail(body(), { saveRoles: vi.fn() }), scopes: { list: scopes } as never, draft: vi.fn(async () => "changed") as never });
    const c = await b.get(`/admin/accounts/${H.carol}/roles?draft=dkr&stepped=1`, "admin");
    expect(textOf(c.body)).toContain("Roles for carol changed while you were looking at it. Nothing was changed.");
    expect(textOf(c.body)).not.toContain("You confirmed it is you");
    expect(c.body).not.toMatch(/name="admin"[^>]*checked/);
    expect(c.body).toMatch(/name="s__s1"[^>]*checked/);
  });

  it("an account waiting for setup has no roles form, only the sentence", async () => {
    const a = await setup(body({}, summary(H.carol, "paul", { awaitingSetup: true })));
    const r = await a.get(`/admin/accounts/${H.carol}/roles`, "admin");
    expect(textOf(r.body)).toContain("paul can be made an administrator or a steward after setting up the account.");
    expect(r.body).not.toContain('name="admin"');
  });

  it("the roles of an unreadable record can only be removed: only the held roles are listed", async () => {
    const ghost: AccountSummary = { readable: false, handle: H.carol, admin: true, stewardOf: [scope("s1", "Sales")], status: "enabled" };
    const a = await setup(body({}, ghost));
    const r = await a.get(`/admin/accounts/${H.carol}/roles`, "admin");
    expect(r.body).toContain('name="s__s1"');
    expect(r.body).not.toContain('name="s__s2"');
    expect(textOf(r.body)).toContain("you can only remove roles here");
  });

  it("saving sends the ticked boxes by id, and a done result is a redirect to the account with the done key", async () => {
    const save = vi.fn(async () => done("roles_saved"));
    const a = await setup(body(), save);
    const r = await a.post(`/admin/accounts/${H.carol}/roles`, { token: "tok-roles", admin: "1", s__s2: "1" }, "admin");
    expect(save).toHaveBeenCalledWith(ACTOR, "tok-roles", H.carol, { admin: true, stewardOf: ["s2"] });
    expect(r.status).toBe(303);
    expect(r.headers["location"]).toBe(`/admin/accounts/${H.carol}?done=roles_saved`);
  });

  it("the no-admin-factor warning page carries the choices and the new token, and its save is the second post", async () => {
    const save = vi.fn(async () => ({ kind: "confirm", warning: "no_admin_factor", token: "tok-new" as FormToken, draftKey: "dkw" as DraftKey }) as AdminResult<never>);
    const a = await setup(body(), save);
    const r = await a.post(`/admin/accounts/${H.carol}/roles`, { token: "tok-roles", admin: "1", s__s1: "1" }, "admin");
    const t = textOf(r.body);
    expect(t).toContain("No administrator would have a working second factor");
    expect(t).toContain("Save roles anyway");
    // Saving loses nothing: the warning above carries the message, so the button is the plain one (#157).
    expect(r.body).toContain('<button type="submit">Save roles anyway</button>');
    expect(hiddenOf(r.body, `/admin/accounts/${H.carol}/roles`, "token")).toBe("tok-new");
    expect(hiddenOf(r.body, `/admin/accounts/${H.carol}/roles`, "admin")).toBe("1");
    expect(hiddenOf(r.body, `/admin/accounts/${H.carol}/roles`, "s__s1")).toBe("1");
    expect(t).toContain("Cancel");
  });

  it("refusals name the account: last administrator, steward who is not a member, and the erasing refusal", async () => {
    for (const [reason, text] of [["last_admin", "carol is the only administrator who can sign in"], ["steward_not_member", "Nothing was changed."]] as const) {
      const a = await setup(body(), vi.fn(async () => ({ kind: "refused", reason }) as AdminResult<never>));
      const r = await a.post(`/admin/accounts/${H.carol}/roles`, { token: "t" }, "admin");
      expect(r.status).toBe(409);
      expect(textOf(r.body)).toContain(text);
      await a.close();
    }
  });

  it("changed while looking shows the current page with a focused box naming the object, and the new token", async () => {
    const a = await setup(body(), vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult<never>));
    const r = await a.post(`/admin/accounts/${H.carol}/roles`, { token: "t", admin: "1" }, "admin");
    expect(r.status).toBe(409);
    // The stored roles, never the boxes of the stale submission (REQ-SEC-049, #110).
    expect(r.body).not.toMatch(/name="admin"[^>]*checked/);
    expect(r.body).toMatch(/name="s__s1"[^>]*checked/);
    expect(r.body).toMatch(/id="focus-box"[^>]*autofocus/);
    expect(textOf(r.body)).toContain("Roles for carol changed while you were looking at it. Nothing was changed.");
  });
});

describe("the confirmation pages (wireframes 05, 06, 24)", () => {
  const carol = summary(H.carol, "carol");
  const setup = (d: AccountDetail, extra: Record<string, unknown> = {}, over: Over = {}) => app({ ...withDetail(d, extra), ...over });
  const url = (slug: string) => `/admin/accounts/${H.carol}/${slug}`;

  it.each([
    ["turn-off", "Turn off carol's account?", "carol is signed out at once, on every device and in every AI app", "Turn off account", "Cancel, keep it on", "account.disable", "disable", "account_off"],
    ["turn-on", "Turn carol's account back on?", "carol can sign in again", "Turn account back on", "Cancel", "account.enable", "enable", "account_on"],
    ["signout", "Sign carol out everywhere?", "including apps that stay signed in in the background", "Sign out everywhere", "Cancel", "account.sessions_revoke", "revokeSessions", "signed_out"],
    ["reenable", "Turn password sign-in back on for carol?", "Turning it back on does not change the password.", "Turn password sign-in back on", "Cancel", "account.password_reenable", "reenablePassword", "password_reenabled"],
  ])("%s: names the person and the consequence, offers its action and its own cancel; the post acts and redirects with %s", async (slug, h1, consequence, button, cancel, kind, method, doneKey) => {
    const call = vi.fn(async () => done(doneKey));
    const a = await setup(detail(carol, { forms: { [kind]: tok(kind) } }), { [method]: call });
    const r = await a.get(url(slug), "admin");
    const t = textOf(r.body);
    expect(r.status).toBe(200);
    expect(t).toContain(h1);
    expect(t).toContain(consequence);
    expect(t).toContain(button);
    expect(r.body).toContain(`<a class="cancel" href="/admin/accounts/${H.carol}">${cancel}</a>`);
    expect(hiddenOf(r.body, url(slug), "token")).toBe(`tok-${kind}`);
    const p = await a.post(url(slug), { token: `tok-${kind}` }, "admin");
    expect(call).toHaveBeenCalledWith(ACTOR, `tok-${kind}`, H.carol);
    expect(p.status).toBe(303);
    expect(p.headers["location"]).toBe(`/admin/accounts/${H.carol}?done=${doneKey}`);
  });

  it("turn-off says the notes, groups and roles stay and that the person is not told now (Uma I5)", async () => {
    const a = await setup(detail(carol, { forms: { "account.disable": tok("d") } }));
    expect(textOf((await a.get(url("turn-off"), "admin")).body)).toContain("carol's notes, groups and roles stay as they are. carol is not told now, because they cannot sign in; they see a notice when the account is turned back on.");
  });

  it("turn-off of an administrator carries the confirm-it-is-you line", async () => {
    const a = await setup(detail(summary(H.carol, "dave", { admin: true }), { forms: { "account.disable": tok("d") } }));
    expect(textOf((await a.get(url("turn-off"), "admin")).body)).toContain("dave is an administrator, so you need to confirm it is you first.");
  });

  it("an action the server does not offer says so and changes nothing", async () => {
    const a = await setup(detail(carol, { forms: {} }));
    const r = await a.get(url("turn-off"), "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("This action is not offered for this account. Nothing was changed.");
    expect(r.body).not.toContain('name="token"');
  });

  it("turning on an account being erased is the erasure refusal", async () => {
    const a = await setup(detail(carol, { forms: { "account.enable": tok("e") } }), { enable: vi.fn(async () => ({ kind: "refused", reason: "erasing" }) as AdminResult) });
    expect(textOf((await a.get(url("turn-on"), "admin")).body)).toContain("carol can sign in again with their password, and with their second factor if they have one. carol and every administrator are told.");
    const r = await a.post(url("turn-on"), { token: "tok-e" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("This account is being erased, so it cannot be turned back on. Nothing was changed.");
  });

  it("turning off your own account is refused with its own page", async () => {
    const a = await setup(detail(carol, { forms: { "account.disable": tok("d") } }), { disable: vi.fn(async () => ({ kind: "refused", reason: "self_disable" }) as AdminResult) });
    expect(textOf((await a.post(url("turn-off"), { token: "tok-d" }, "admin")).body)).toContain("You cannot turn off your own account. Nothing was changed.");
  });

  it("a form already used or changed shows the current confirmation with the box", async () => {
    const a = await setup(detail(carol, { forms: { "account.disable": tok("d") } }), { disable: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult) });
    const r = await a.post(url("turn-off"), { token: "tok-d" }, "admin");
    expect(r.status).toBe(409);
    expect(textOf(r.body)).toContain("Turn off carol's account changed while you were looking at it.");
    expect(r.body).toContain("Turn off carol");
  });

  it("a post with no token is forbidden, and an unknown account is not found", async () => {
    const a = await setup(detail(carol, { forms: { "account.disable": tok("d") } }));
    expect((await a.post(url("turn-off"), {}, "admin")).status).toBe(403);
    await a.close();
    const b = await setup(null as never);
    expect((await b.get(url("turn-off"), "admin")).status).toBe(404);
  });

  describe("reset second factors (wireframe 05)", () => {
    const resetDetail = (over: Partial<AccountDetail> = {}, a: AccountSummary = carol) => detail(a, { forms: { "account.reset": tok("reset") }, ...over });

    it("asks why, with three reasons, and a tick; the next-sign-in rule is by role, never from the length flag", async () => {
      const member = textOf((await (await setup(resetDetail())).get(url("reset"), "admin")).body);
      expect(member).toContain("Why are you resetting them?");
      expect(member).toContain("carol lost every second factor and every recovery code");
      expect(member).toContain("A second factor or recovery code of carol was or may have been taken by someone else");
      expect(member).toContain("I have checked with carol, in person or by phone, that they asked for this.");
      expect(member).toContain("If the password of carol is shorter than 15 characters, carol must add a new second factor at the next sign-in.");
      expect(member).toContain("For 24 hours from this reset, a new second factor cannot approve or make most admin changes. After that it can, even if it was only just added. Another steward or administrator can approve in the meantime.");
      const taken = "If someone else may know the password, turn off the account first. Reset the second factors, and turn the account back on only when carol is ready to sign in and add a second factor straight away. After adding it, carol should sign out once: that ends every other session.";
      expect(member).toContain(taken);
      // It stands before the details, so it is read first (Kai).
      expect(member.indexOf(taken)).toBeLessThan(member.indexOf("What happens next:"));
      await h?.close();
      const steward = textOf((await (await setup(resetDetail({}, summary(H.carol, "carol", { stewardOf: [scope("s1", "Sales")] })))).get(url("reset"), "admin")).body);
      expect(steward).toContain("If the password of carol is shorter than 15 characters, carol must add a new second factor at the next sign-in before doing anything else. Otherwise carol is asked to add one at every sign-in, but can skip it. In that case the password alone opens the account until one is added: anyone who knows it can read what carol can read, and connect an AI app.");
      expect(steward).toContain(taken);
      await h?.close();
      const admin = textOf((await (await setup(resetDetail({}, summary(H.carol, "carol", { admin: true })))).get(url("reset"), "admin")).body);
      expect(admin).toContain("Otherwise carol is asked to add one at every sign-in, but can skip it.");
    });

    it("sends the reason and the tick; a missing reason and tick come back as field errors, the reason is kept and the tick is never refilled", async () => {
      const reset = vi.fn(async () => ({ kind: "invalid", fields: { reason: "reason_missing", reset_tick: "reset_tick_missing" }, input: { reason: "other" } }) as AdminResult);
      const a = await setup(resetDetail(), { reset });
      const r = await a.post(url("reset"), { token: "tok-reset", reason: "other" }, "admin");
      expect(reset).toHaveBeenCalledWith(ACTOR, "tok-reset", H.carol, { reason: "other", tick: false });
      expect(r.status).toBe(400);
      expect(r.body).toContain('id="error-summary"');
      expect(textOf(r.body)).toContain("Choose why you are resetting carol's second factors.");
      expect(textOf(r.body)).toContain("Check with carol first, then tick the box.");
      expect(r.body).toMatch(/name="reason"[^>]*value="other"[^>]*checked/);
      expect(r.body).not.toMatch(/name="tick"[^>]*checked/);
      const bare = await a.post(url("reset"), { token: "tok-reset" }, "admin");
      expect(reset).toHaveBeenLastCalledWith(ACTOR, "tok-reset", H.carol, { reason: null, tick: false });
      expect(bare.status).toBe(400);
    });

    it("a reason that is not one of the three is sent as no reason; the tick is sent when ticked; done redirects", async () => {
      const reset = vi.fn(async () => done("factors_reset"));
      const a = await setup(resetDetail(), { reset });
      const r = await a.post(url("reset"), { token: "tok-reset", reason: "made-up", tick: "1" }, "admin");
      expect(reset).toHaveBeenCalledWith(ACTOR, "tok-reset", H.carol, { reason: null, tick: true });
      expect(r.status).toBe(303);
    });

    it("after step-up the reason is back from the draft and the tick is not", async () => {
      const a = await setup(resetDetail(), {}, { draft: vi.fn(async () => ({ reason: "factors_lost" })) as never });
      const r = await a.get(url("reset") + "?draft=k&stepped=1", "admin");
      expect(r.body).toMatch(/name="reason"[^>]*value="factors_lost"[^>]*checked/);
      expect(r.body).not.toMatch(/name="tick"[^>]*checked/);
      expect(textOf(r.body)).toContain("You confirmed it is you");
      await a.close();
      // The account changed since the reason was chosen: during the step-up, or before the submit (#110).
      const b = await setup(resetDetail(), { reset: vi.fn(async () => ({ kind: "stale", why: "changed" }) as AdminResult) }, { draft: vi.fn(async () => "changed") as never });
      for (const c of [await b.get(url("reset") + "?draft=k&stepped=1", "admin"), await b.post(url("reset"), { token: "tok-reset", reason: "factors_lost", tick: "1" }, "admin")]) {
        expect(textOf(c.body)).toContain("changed while you were looking at it. Nothing was changed.");
        expect(textOf(c.body)).not.toContain("You confirmed it is you");
        expect(c.body).not.toMatch(/name="(reason|tick)"[^>]*checked/);
      }
    });

    it("your own account, an account with no factor, an account waiting for setup and an unreadable one each get their one sentence", async () => {
      const own = await setup(resetDetail({ own: true, operatorCommand: true }));
      expect(textOf((await own.get(url("reset"), "admin")).body)).toContain("To reset your own second factors, sign in with a recovery code, or ask another administrator.");
      await own.close();
      const none = await setup(resetDetail({}, summary(H.carol, "carol", { factors: { totp: 0, passkey: 0 } })));
      expect(textOf((await none.get(url("reset"), "admin")).body)).toContain("carol has no second factor to reset.");
      await none.close();
      const waiting = await setup(resetDetail({}, summary(H.carol, "paul", { awaitingSetup: true, factors: { totp: 0, passkey: 0 } })));
      expect(textOf((await waiting.get(url("reset"), "admin")).body)).toContain("Nothing to reset: this account has not been set up.");
      await waiting.close();
      const ghost = await setup(resetDetail({}, { readable: false, handle: H.carol, admin: false, stewardOf: [], status: "enabled" }));
      expect(textOf((await ghost.get(url("reset"), "admin")).body)).toContain("This account's record cannot be opened, so this cannot be done. Nothing was changed.");
    });
  });

  describe("setup codes", () => {
    const waiting = summary(H.carol, "paul", { awaitingSetup: true, factors: { totp: 0, passkey: 0 } });

    it("a new code is asked for on a confirmation page; the post answers with the code itself, once, saying the earlier one no longer works", async () => {
      const issue = vi.fn(async () => done("none", ISSUED));
      const a = await setup(detail(waiting, { forms: { "account.setup_code": tok("sc") } }), { issueSetupCode: issue });
      const g = await a.get(url("setup-code"), "admin");
      expect(textOf(g.body)).toContain("Make a new setup code for paul?");
      expect(textOf(g.body)).toContain("The earlier code stops working at once.");
      const p = await a.post(url("setup-code"), { token: "tok-sc" }, "admin");
      expect(issue).toHaveBeenCalledWith(ACTOR, "tok-sc", H.carol);
      expect(p.status).toBe(200);
      expect(p.headers["location"]).toBeUndefined();
      expect(textOf(p.body)).toContain("New setup code for paul");
      expect(textOf(p.body)).toContain("The earlier code no longer works.");
      expect(p.body.match(/class="grp"/g)).toHaveLength(4);
    });

    it("an account that has set up already cannot have a code: the refusal says what to do instead", async () => {
      const a = await setup(detail(carol, { forms: { "account.setup_code": tok("sc") } }), { issueSetupCode: vi.fn(async () => ({ kind: "refused", reason: "setup_code_set_up" }) as AdminResult<never>) });
      const r = await a.post(url("setup-code"), { token: "tok-sc" }, "admin");
      expect(textOf(r.body)).toContain("carol has already set up the account, so a setup code cannot be made. To help with signing in, reset second factors or turn password sign-in back on. Nothing was changed.");
    });

    it("cancelling acts at once: no confirmation, and the done line is 'setup_cancelled'", async () => {
      const cancel = vi.fn(async () => done("setup_cancelled"));
      const a = await setup(detail(waiting, { forms: { "account.setup_code_cancel": tok("cc") } }), { cancelSetupCode: cancel });
      const r = await a.post(url("setup-code/cancel"), { token: "tok-cc" }, "admin");
      expect(cancel).toHaveBeenCalledWith(ACTOR, "tok-cc", H.carol);
      expect(r.headers["location"]).toBe(`/admin/accounts/${H.carol}?done=setup_cancelled`);
      const shown = await a.get(`/admin/accounts/${H.carol}?done=setup_cancelled`, "admin");
      expect(textOf(shown.body)).toContain("Setup code cancelled. It no longer works.");
    });
  });

  it("a member never reaches any account page, whatever the service would say", async () => {
    const detailFn = vi.fn();
    const a = await app({ accounts: { detail: detailFn } as never });
    for (const p of [url(""), url("reset"), url("turn-off"), url("roles"), "/admin/accounts/new", "/admin/accounts"]) expect((await a.get(p.replace(/\/$/, ""), "member")).status).toBe(403);
    expect((await a.post("/admin/accounts/search", { term: "x" }, "member")).status).toBe(403);
    expect(detailFn).not.toHaveBeenCalled();
  });
});

void unreadable;
