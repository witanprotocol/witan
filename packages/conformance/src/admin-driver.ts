// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness side of the admin page (`spec/admin-page.md`, slice 3) and of the setup page (REQ-PRIN-029): a signed-in admin's browser, the forms of the
// page driven as a person drives them (GET the page, take its form with its single-use token, POST it), and a classifier for what came back. No admin state
// is set through the seam: roles, groups, scopes, grants and mappings are made through these pages only (plan Task 22, Kai M5).
//
// The paths are the page map of the reference server (`ux-design.md` section 2). Field names are the ones the reference server's forms render (aligned at the
// BP-39 integration); every other field is taken from the form as the page rendered it (its hidden token, its checkboxes' values), so a form's token is never
// typed by the harness. `ADMIN_FORM` is the one place that names a field this file has to choose itself; a deployment whose form uses another name changes
// it there.
import type { AccountDriver } from "./accounts.js";
import type { Browser, FieldValue, FormPick, Pg } from "./pages.js";
import { type Form, hiddenFields } from "./forms.js";

export const ADMIN_PATH = {
  overview: "/admin",
  accounts: "/admin/accounts",
  accountNew: "/admin/accounts/new",
  account: (handle: string): string => `/admin/accounts/${handle}`,
  accountAction: (handle: string, what: "setup-code" | "reset" | "reenable" | "signout" | "turn-off" | "turn-on" | "roles" | "display-name"): string => `/admin/accounts/${handle}/${what}`,
  groups: "/admin/groups",
  groupNew: "/admin/groups/new",
  group: (id: string): string => `/admin/groups/${id}`,
  scopes: "/admin/scopes",
  scopeNew: "/admin/scopes/new",
  scope: (id: string): string => `/admin/scopes/${id}`,
  agents: "/admin/agents",
  agent: (ref: string): string => `/admin/agents/${ref}`,
  agentAction: (ref: string, what: "approve" | "access" | "block" | "unblock"): string => `/admin/agents/${ref}/${what}`,
  alerts: "/admin/alerts",
  audit: "/admin/audit",
  auditHead: "/admin/audit/head",
  settings: "/admin/settings",
  keyRotate: "/admin/settings/keys/rotate",
  keyRevoke: (kid: string): string => `/admin/settings/keys/${kid}/revoke`,
  /** The setup page of a new holder: public, not an admin page (REQ-PRIN-029). */
  setupAccount: "/setup-account",
} as const;

/** The field names this file chooses itself (see the header). */
export const ADMIN_FORM = {
  name: "name",
  /** The name shown to colleagues, on the creation form and on the account's own form (REQ-PRIN-026). */
  displayName: "display_name",
  groupName: "name",
  description: "description",
  reason: "reason",
  resetTick: "tick",
  windowHours: "window_hours",
  heads: "heads",
  /** The group checkboxes of the account creation form: one field per group, this prefix and the group ID, value `1`. */
  groupPrefix: "g__",
  /** The admin role checkbox of the roles form. */
  admin: "admin",
  /** The setup page: the account name, the code and the new password twice. */
  setupName: "name",
  setupCode: "code",
  setupPassword: "password",
  setupPasswordAgain: "repeat",
  /** The audit page's filter form (a GET): the action group, an exact account reference, and the days. */
  auditGroup: "what",
  auditPerson: "person",
} as const;

/** A setup code as the page shows it: 16 Crockford base32 characters in four groups (REQ-PRIN-029 item 2, REQ-ADM-014). */
// The page shows the groups as separate elements, so the visible text may carry spaces around each hyphen.
export const SETUP_CODE = /\b[0-9A-HJKMNP-TV-Z]{4}(?:\s*-\s*[0-9A-HJKMNP-TV-Z]{4}){3}\b/;
/** The setup code a page shows, as four groups of four joined by hyphens. */
export const setupCodeIn = (text: string): string | undefined => SETUP_CODE.exec(text)?.[0].replace(/\s+/g, "");

/** What an admin or setup POST came back as. Decided from the response (status, path), then from the fixed words of the pages; never from state the server holds. */
// `not_offered`: the page for the action offers no form for it, a refusal shown before any POST (set by the helpers that load the page, never by outcomeOf).
// `elsewhere`: an admin request answered by a redirect out of the admin page (a recovery or binding session, REQ-SEC-082 item 3): no admin page served.
export type Outcome = "stepup" | "forbidden" | "unavailable" | "not_admin" | "signin" | "held" | "no_factor" | "stale" | "invalid" | "refused" | "ok" | "other" | "not_offered" | "elsewhere" | "confirm";

const WORDS = {
  notAdmin: /This page is for administrators/i,
  // The refusal's heading only: "You cannot make most changes until" is the banner every page of a held session carries, on successes too.
  held: /You cannot make this change yet/i,
  noFactor: /Add a second factor first/i,
  stale: /changed while you were looking|already sent/i,
  invalid: /There is a problem/i,
  refused: /Nothing was changed\./i,
  // The warning step before a save (REQ-ADM-042, the last-factor warning): the page asks again and has saved nothing.
  confirm: /access to shared scopes\?|No administrator would have a working second factor/i,
};

/** The classes of REQ-SEC-082 items 2 and 3 and the results of an admin POST, decided from the page alone. */
export function outcomeOf(p: Pg): Outcome {
  if (p.chain.some((u) => u.pathname === "/stepup" || u.pathname.startsWith("/stepup/"))) return "stepup";
  if (p.chain.some((u) => u.pathname.startsWith("/signin"))) return "signin";
  const underAdmin = (u: URL | undefined): boolean => u !== undefined && (u.pathname === "/admin" || u.pathname.startsWith("/admin/"));
  if (underAdmin(p.chain[0]) && !underAdmin(p.chain[p.chain.length - 1])) return "elsewhere";
  const t = p.text;
  // The page for a person who is not an admin and the freshness refusals (no factor, a held factor) are 403s of their own: they are told apart from a
  // refused form token by their words.
  if (WORDS.notAdmin.test(t)) return "not_admin";
  if (WORDS.noFactor.test(t)) return "no_factor";
  if (WORDS.held.test(t)) return "held";
  if (p.status === 403) return "forbidden";
  if (p.status === 503) return "unavailable";
  if (WORDS.stale.test(t)) return "stale";
  if (WORDS.confirm.test(t)) return "confirm";
  if (WORDS.invalid.test(t)) return "invalid";
  if (p.status >= 400) return "other";
  if (WORDS.refused.test(t)) return "refused";
  return "ok";
}

/** The field values that set grant cells of an access or approval form: a cell is a select whose name carries the selector and the action (`<selector>:<action>`). */
export function cellOverrides(form: Form, cells: Record<string, "allow" | "deny" | "unset">): Record<string, FieldValue> {
  const overrides: Record<string, FieldValue> = {};
  for (const [n] of form.fields) {
    for (const [cell, value] of Object.entries(cells)) {
      const [sel, action] = cell.split(":") as [string, string];
      if (n.includes(sel) && n.includes(action)) overrides[n] = value;
    }
  }
  return overrides;
}

/** The whole action path of an account action: the page header's own sign-out form (`/signout`) must never be taken for the account's "sign out everywhere". */
export const accountActionPattern = (handle: string, what: Parameters<typeof ADMIN_PATH.accountAction>[1]): RegExp =>
  new RegExp(`^${ADMIN_PATH.accountAction(handle, what).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:[?#]|$)`);

/** What the harness reads off a page without knowing its copy: forms by action, the form tokens and the identifiers a path carries. */
export class AdminDriver {
  constructor(private readonly acc: AccountDriver) {}

  /** The browser of a signed-in person whose factors were just verified (the freshness window has started, REQ-SEC-027). */
  async fresh(user: string): Promise<Browser> {
    return (await this.acc.pageSession(user)).browser;
  }

  /** The form of `page` that `pick` names, submitted as the browser would; `overrides` replace a field, `null` drops it. */
  send(b: Browser, page: Pg, pick: FormPick, overrides: Record<string, FieldValue> = {}, extra: [string, string][] = []): Promise<Pg> {
    return b.submit(page, pick, overrides, extra);
  }

  /** Opens `path`, takes the form whose action matches `action`, posts it. The page is returned with the answer, so a case can post the same form again. */
  async act(b: Browser, path: string, action: string | RegExp, overrides: Record<string, FieldValue> = {}, extra: [string, string][] = []): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(path);
    return { from, out: await this.send(b, from, { action }, overrides, extra) };
  }

  // ---- accounts -----------------------------------------------------------------------------------------------------------------------------------

  /** The creation form (REQ-ADM-014). The response is the setup code page itself, never a redirect; the code is read from it. */
  async createAccount(b: Browser, name: string, o: { groupIds?: string[]; extra?: [string, string][] } = {}): Promise<{ from: Pg; out: Pg; code: string | undefined }> {
    const from = await b.get(ADMIN_PATH.accountNew);
    const groups = Object.fromEntries((o.groupIds ?? []).map((id) => [`${ADMIN_FORM.groupPrefix}${id}`, "1"]));
    const out = await b.submit(from, { action: /\/admin\/accounts/ }, { [ADMIN_FORM.name]: name, ...groups }, o.extra ?? []);
    return { from, out, code: setupCodeIn(out.text) };
  }

  /** The account's own screen, and the form that makes a new code (REQ-ADM-013) when it offers one. */
  async newSetupCode(b: Browser, handle: string): Promise<{ from: Pg; out: Pg; code: string | undefined; offered: boolean }> {
    // "New code" leads to its own confirm page; the account screen's inline form is the cancel (`/setup-code/cancel`), never taken for it.
    const from = await b.get(ADMIN_PATH.accountAction(handle, "setup-code"));
    const pick = { action: accountActionPattern(handle, "setup-code") };
    const offered = from.hasForm(pick);
    const out = offered ? await b.submit(from, pick) : from;
    return { from, out, code: setupCodeIn(out.text), offered };
  }

  async cancelSetupCode(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.account(handle));
    return { from, out: await b.submit(from, { action: new RegExp(`^${ADMIN_PATH.account(handle)}/setup-code/cancel(?:[?#]|$)`) }) };
  }

  /** Posts one of the account actions through its own page (the confirm pages of the page map). Returns the page it posted from and the answer. */
  async accountAction(b: Browser, handle: string, what: Parameters<typeof ADMIN_PATH.accountAction>[1], overrides: Record<string, FieldValue> = {}, extra: [string, string][] = []): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.accountAction(handle, what));
    return { from, out: await b.submit(from, { action: accountActionPattern(handle, what) }, overrides, extra) };
  }

  /** The roles form of an account with the admin role set or cleared. The warning step of REQ-PRIN-031 item 4 is a second POST, from `out`. */
  setAdmin(b: Browser, handle: string, admin: boolean): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "roles", { [ADMIN_FORM.admin]: admin ? "on" : null });
  }

  /** The reset form of REQ-ADM-015: a reason of the list and the tick. */
  reset(b: Browser, handle: string, reason: "factors_lost" | "factors_compromised" | "other" = "factors_lost"): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "reset", { [ADMIN_FORM.reason]: reason, [ADMIN_FORM.resetTick]: "1" });
  }
  revokeSessions(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "signout");
  }
  turnOff(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "turn-off");
  }
  turnOn(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "turn-on");
  }
  reenablePassword(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "reenable");
  }

  /** Sets or changes the name shown to colleagues (REQ-PRIN-026), or removes it, each through its own form of the account's name page. */
  setDisplayName(b: Browser, handle: string, name: string): Promise<{ from: Pg; out: Pg }> {
    return this.accountAction(b, handle, "display-name", { [ADMIN_FORM.displayName]: name });
  }
  removeDisplayName(b: Browser, handle: string): Promise<{ from: Pg; out: Pg }> {
    return this.act(b, ADMIN_PATH.accountAction(handle, "display-name"), new RegExp(`^${ADMIN_PATH.accountAction(handle, "display-name")}/remove$`));
  }

  /** Finds an account by its full handle (REQ-ADM-011): the accounts page's find form, a POST. */
  async findByHandle(b: Browser, text: string): Promise<Pg> {
    const from = await b.get(ADMIN_PATH.accounts);
    // The find-by-reference form (`/admin/accounts/find`, field `reference`), not the name search beside it.
    return b.submit(from, { action: /^\/admin\/accounts\/find(?:[?#]|$)/, field: "reference" }, { reference: text });
  }

  // ---- the setup page (public) --------------------------------------------------------------------------------------------------------------------

  /** One request to the setup page of a new holder (REQ-PRIN-029): the form as the page renders it, the fields filled. The page needs no session. */
  async setup(browser: Browser, name: string, code: string, password: string, o: { again?: string; extra?: [string, string][]; headers?: Record<string, string> } = {}): Promise<Pg> {
    const page = await browser.get(ADMIN_PATH.setupAccount);
    return browser.submit(
      page,
      { action: /setup-account/ },
      { [ADMIN_FORM.setupName]: name, [ADMIN_FORM.setupCode]: code, [ADMIN_FORM.setupPassword]: password, [ADMIN_FORM.setupPasswordAgain]: o.again ?? password },
      o.extra ?? [],
      o.headers ? { headers: o.headers } : {},
    );
  }

  // ---- groups, scopes, agents ---------------------------------------------------------------------------------------------------------------------

  /** The group IDs the groups page links to (`/admin/groups/<id>`), in page order. */
  async groupIds(b: Browser): Promise<string[]> {
    return idsIn(await b.get(ADMIN_PATH.groups), "groups");
  }
  async scopeIds(b: Browser): Promise<string[]> {
    return idsIn(await b.get(ADMIN_PATH.scopes), "scopes");
  }
  async agentRefs(b: Browser): Promise<string[]> {
    return idsIn(await b.get(ADMIN_PATH.agents), "agents");
  }

  /** Creates a group (REQ-ADM-022) and returns its ID: the one new `/admin/groups/<id>` link after the create. */
  async createGroup(b: Browser, name: string): Promise<{ out: Pg; id: string | undefined }> {
    const before = new Set(await this.groupIds(b));
    // The create form has its own page (the page map: `/admin/groups/new`).
    const from = await b.get(ADMIN_PATH.groupNew);
    const out = await b.submit(from, { action: /^\/admin\/groups\/new(?:[?#]|$)/, field: ADMIN_FORM.groupName }, { [ADMIN_FORM.groupName]: name });
    const after = await this.groupIds(b);
    return { out, id: after.find((i) => !before.has(i)) };
  }

  /** Creates a group scope (REQ-ADM-031), optionally with a mapped group, and returns its ID. */
  async createScope(b: Browser, name: string, o: { groupId?: string } = {}): Promise<{ out: Pg; id: string | undefined }> {
    const before = new Set(await this.scopeIds(b));
    const from = await b.get(ADMIN_PATH.scopeNew);
    const out = await b.submit(from, { action: /^\/admin\/scopes\/new(?:[?#]|$)/, field: ADMIN_FORM.name }, { [ADMIN_FORM.name]: name, ...(o.groupId ? { group: o.groupId } : {}) });
    const after = await this.scopeIds(b);
    return { out, id: after.find((i) => !before.has(i)) };
  }

  /**
   * Adds an account to a group on the group's page: a search by `term` (the account's name), then the members form with the account's box ticked
   * (`p__<handle>`, an exact handle, REQ-ADM-011). `from` is the page with the members form, so a case can send that one form again.
   */
  async addMember(b: Browser, groupId: string, handle: string, term: string): Promise<{ from: Pg; out: Pg }> {
    const page = await b.get(ADMIN_PATH.group(groupId));
    const from = await b.submit(page, { action: /\/search(?:[?#]|$)/ }, { term });
    return { from, out: await b.submit(from, { action: /\/members(?:[?#]|$)/ }, { [`p__${handle}`]: "1" }) };
  }

  /** Adds a steward on the scope's page. */
  async addSteward(b: Browser, scopeId: string, handle: string): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.scope(scopeId));
    return { from, out: await b.submit(from, { action: /steward/, field: "handle" }, { handle }) };
  }

  /** Removes a steward on the scope's page: the removal form of that steward (one form per steward, REQ-ADM-031). */
  async removeSteward(b: Browser, scopeId: string, handle: string): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.scope(scopeId));
    const form = from.all({ action: /steward/ }).find((f) => f.action.includes(handle) || f.fields.some(([, v]) => v === handle));
    if (!form) throw new Error(`the scope page offers no steward removal for ${handle}`);
    return { from, out: await b.submitForm(from, form) };
  }

  /**
   * The access form of an agent (REQ-ADM-042): a grant cell is a select whose name carries the selector and the action; `cells` sets each by the pair `<selector>:<action>`
   * (selector `private`, `groups`, `org` or a scope ID). Every cell the page shows keeps its value unless named here.
   */
  async setAccess(b: Browser, ref: string, cells: Record<string, "allow" | "deny" | "unset">, o: { approve?: boolean; preset?: boolean; confirm?: boolean } = {}): Promise<{ from: Pg; out: Pg; offered: boolean }> {
    const what = o.approve === true ? "approve" : "access";
    const from = await b.get(ADMIN_PATH.agentAction(ref, what));
    // A page that offers no form for the change (for example the access page of a `new` entry) refuses it before any POST: `out` is that page.
    if (!from.hasForm({ action: new RegExp(`/${what}`) })) return { from, out: from, offered: false };
    const overrides = cellOverrides(from.form({ action: new RegExp(`/${what}`) }), cells);
    // The approval's mode is the `access` radio: `preset`, `choose` (the cells as set) or the default `personal`, which takes no cells.
    if (what === "approve") overrides["access"] = o.preset === true ? "preset" : Object.keys(cells).length > 0 ? "choose" : "personal";
    const out = await b.submit(from, { action: new RegExp(`/${what}`) }, overrides);
    // `confirm`: the admin answers the warning step for a weak entry's widening with its save button (the form carries everything posted).
    if (o.confirm === true && outcomeOf(out) === "confirm") return { from, out: await b.submit(out, { action: new RegExp(`/${what}`) }), offered: true };
    return { from, out, offered: true };
  }
  block(b: Browser, ref: string): Promise<{ from: Pg; out: Pg }> {
    return this.agentConfirm(b, ref, "block");
  }
  unblock(b: Browser, ref: string): Promise<{ from: Pg; out: Pg }> {
    return this.agentConfirm(b, ref, "unblock");
  }
  private async agentConfirm(b: Browser, ref: string, what: "block" | "unblock"): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.agentAction(ref, what));
    return { from, out: await b.submit(from, { action: new RegExp(`/${what}`) }) };
  }

  /**
   * The registry entry of a client: the entry reference is random and never the client ID (REQ-ADM-004), so the harness finds it by the client's host, which every entry shows
   * (REQ-ADM-040).
   */
  /**
   * The entry whose page shows this client ID (a metadata document URL is shown as text, REQ-ADM-040). The whole URL, not its host: the harness serves
   * every agent's document from one host.
   */
  async refOfClient(b: Browser, clientId: string): Promise<string | undefined> {
    const list = await b.get(ADMIN_PATH.agents);
    for (const ref of idsIn(list, "agents")) {
      if ((await b.get(ADMIN_PATH.agent(ref))).text.includes(clientId)) return ref;
    }
    return undefined;
  }

  // ---- alerts, audit, settings, keys --------------------------------------------------------------------------------------------------------------

  /** The alerts of the alerts page, each card as its visible text (REQ-ADM-051). */
  async alertRows(b: Browser): Promise<string[]> {
    return cardsOf(await b.get(ADMIN_PATH.alerts));
  }

  /** The same cards, each with its alert's ID while this admin has not marked it seen. */
  async alertCards(b: Browser): Promise<AlertCard[]> {
    return alertCardsOf(await b.get(ADMIN_PATH.alerts));
  }

  /** Marks the alert with this ID seen (a POST with the anti-CSRF token, no freshness, REQ-ADM-051). */
  async markSeen(b: Browser, alertId: string): Promise<Pg> {
    const from = await b.get(ADMIN_PATH.alerts);
    return b.submit(from, { action: /seen/, field: "alert" }, { alert: alertId });
  }

  /** The audit page, with filters sent through its filter form (a GET of the action group, an exact account reference and days; never a name, REQ-ADM-004). */
  async auditPage(b: Browser, filters: Record<string, string> = {}): Promise<Pg> {
    const from = await b.get(ADMIN_PATH.audit);
    if (Object.keys(filters).length === 0) return from;
    return b.submit(from, { action: /audit/, field: ADMIN_FORM.auditGroup }, filters);
  }

  /** The check form of REQ-ADM-061, with kept heads pasted as text. */
  async checkLog(b: Browser, heads = ""): Promise<Pg> {
    const from = await b.get(ADMIN_PATH.audit);
    return b.submit(from, { action: /check|verify/ }, { [ADMIN_FORM.heads]: heads });
  }

  /** The observation window form (REQ-ADM-070). */
  async setWindow(b: Browser, hours: number | string): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.settings);
    return { from, out: await b.submit(from, { action: /settings/, field: ADMIN_FORM.windowHours }, { [ADMIN_FORM.windowHours]: String(hours) }) };
  }

  /** The signing key IDs the settings page lists, each with a revoke link. */
  async keyIds(b: Browser): Promise<string[]> {
    const page = await b.get(ADMIN_PATH.settings);
    return [...new Set(page.links().map((l) => /\/admin\/settings\/keys\/([^/]+)\/revoke/.exec(l.href)?.[1]).filter((x): x is string => x !== undefined))];
  }

  async rotateKey(b: Browser, reason = "precaution"): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.keyRotate);
    return { from, out: await b.submit(from, { action: /rotate/ }, { [ADMIN_FORM.reason]: reason }) };
  }

  async revokeKey(b: Browser, kid: string, reason = "precaution"): Promise<{ from: Pg; out: Pg }> {
    const from = await b.get(ADMIN_PATH.keyRevoke(kid));
    return { from, out: await b.submit(from, { action: /revoke/ }, { [ADMIN_FORM.reason]: reason }) };
  }
}

/** The one-segment identifiers a list page links to under `/admin/<section>/`, in page order and without `new`. */
export function idsIn(page: Pg, section: string): string[] {
  const out: string[] = [];
  for (const l of page.links()) {
    const m = new RegExp(`^/admin/${section}/([^/?#]+)$`).exec(l.href);
    if (m && m[1] !== "new" && !out.includes(m[1] as string)) out.push(m[1] as string);
  }
  return out;
}

/**
 * The link to the next page of a paged list (the audit view's older entries, the approval queue's next page): the last link of the page that carries a
 * `cursor` query field and is labelled onward. Undefined on the last page.
 */
export function nextPageHref(page: Pg): string | undefined {
  const onward = page.links().filter((l) => /[?&]cursor=/.test(l.href) && /older|next/i.test(l.text));
  return onward[onward.length - 1]?.href;
}

/** What `html` holds up to the end of the `<div>` it starts inside of. */
function insideDiv(html: string): string {
  let depth = 1;
  for (const m of html.matchAll(/<(\/?)div\b/gi)) {
    depth += m[1] ? -1 : 1;
    if (depth === 0) return html.slice(0, m.index);
  }
  return html;
}
/** The inside of every card of a page (`<div class="block">`), without the text that follows the last one. */
const cardParts = (page: Pg): string[] =>
  page.html
    .split(/<div class="block">/i)
    .slice(1)
    .map(insideDiv);
const cardText = (html: string): string => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

/** The cards of a page, each as its visible text: the alerts page shows one per alert, unseen first (REQ-ADM-051). */
export function cardsOf(page: Pg): string[] {
  return cardParts(page).map(cardText);
}

/** One card of the alerts page. Only the "Mark as seen" form names the alert, so a card this admin has marked has no ID. `text` is without that form. */
export interface AlertCard {
  unseenId: string | undefined;
  text: string;
}
export function alertCardsOf(page: Pg): AlertCard[] {
  return cardParts(page).map((part) => ({ unseenId: hiddenFields(part)["alert"], text: cardText(part.replace(/<form\b[\s\S]*?<\/form>/gi, " ")) }));
}

/** The visible text of every `<tr>` that has a data cell (the header row is left out). */
export function rowsOf(page: Pg): string[] {
  const rows: string[] = [];
  for (const m of page.html.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
    if (/<td\b/i.test(m[1] as string)) rows.push((m[1] as string).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim());
  }
  return rows;
}
