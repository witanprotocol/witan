// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The audit log page (plan Task 20; REQ-AUD-051, REQ-ADM-060, 061; Uma wireframes 19 and 20). Entries are rows of one table (Time, Who, What), 50 to a page, with a sealed
// cursor and no record numbers or totals. Names are opened by the service at render; an entry that involves anything the viewer cannot read says only
// "versions or scopes you cannot see", with no counts, no status and never a title. The check form takes kept chain heads as text, with a picker that a script
// adds only where it works (Uma's Q15 conditions).
import type { FastifyInstance } from "fastify";
import type { AccountRef, AuditActionGroup, AuditEntryView, AuditFilters, AuditRefView } from "../../admin/api.js";
import { AUDIT_ACTION_GROUPS } from "../../admin/api.js";
import type { VerifyResult } from "../../audit/schema-types.js";
import { html, nameBlock, text, type Html } from "../html.js";
import { notFoundPage } from "../layout.js";
import { whenText } from "../time.js";
import { actions, dataTable, errorSummary, field, pager, postForm, selectControl, time } from "./components.js";
import { AUDIT, fieldError } from "./copy.js";
import type { AdminDeps } from "./index.js";
import { P } from "./paths.js";
import { adminRoute, type AdminCtx, type PageExtra } from "./route.js";

const SECTION = "audit" as const;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const grouped = (ref: string): string => (ref.replace(/\s+/g, "").match(/.{1,4}/g) ?? []).join(" ");

// ---- Entries -------------------------------------------------------------------------------------------------------------------------------------

/** A name of an account, a group or a scope is the server's (an administrator set it): in an element of its own, bidi isolated, never bare in a sentence (Kai, DESIGN-B). */
const named = (name: string): Html => html`<bdi>${text(name)}</bdi>`;
const personName = (a: AccountRef): Html => (a.unreadable ? html`the account ${grouped(a.handle)}` : named(a.name));

/** Who did it: a name, or an unreadable account's reference, or the kind of actor. */
function whoOf(a: AuditEntryView["actions"][number]): Html {
  if (a.actor) return a.actor.unreadable ? html`${AUDIT.unknownPerson(grouped(a.actor.handle))}` : named(a.actor.name);
  switch (a.actorKind) {
    case "system":
      return html`${AUDIT.server}`;
    case "local_operator":
      return html`${AUDIT.localOperator}`;
    case "provider_staff":
      return html`${AUDIT.provider}`;
    case "agent":
      return html`${AUDIT.anAgent}`;
    default:
      return html`${AUDIT.somebody}`;
  }
}

const refsOf = (e: AuditEntryView, type: AuditRefView["type"], role?: string): AuditRefView[] => e.refs.filter((r) => r.type === type && (role === undefined || r.role === role));
const personOf = (e: AuditEntryView, role = "subject"): Html => {
  const r = refsOf(e, "person", role)[0];
  return r && r.type === "person" ? personName(r.account) : html`an account`;
};
const byName = (a: string, b: string): number => a.localeCompare(b);
const joined = (parts: readonly Html[]): Html => html`${parts.map((p, i) => html`${i === 0 ? "" : i === parts.length - 1 ? " and " : ", "}${p}`)}`;
/**
 * Every group or scope of a list, the names in alphabetical order after their noun: "the groups Sales and Workshop". Without the noun two scopes would read as
 * one whose name holds "and" (Remy 1). Those with no name to show come first ("a group", "several groups"), so that no name seems to hold them. No number: it
 * could equal the number of records of the entry (REQ-AUD-051). `bare` leaves the noun out for one name alone: "a steward of Sales".
 */
function listOf(noun: "group" | "scope", names: readonly string[], more: readonly Html[], unnamed: number, bare = false): Html {
  const sorted = joined([...names].sort(byName).map(named));
  if (bare && names.length === 1 && more.length + unnamed === 0) return sorted;
  const nameless = [...(unnamed > 0 ? [unnamed === 1 ? html`a ${noun}` : html`several ${noun}s`] : []), ...more];
  if (names.length === 0) return nameless.length === 0 ? html`a ${noun}` : joined(nameless);
  return joined([...nameless, html`the ${noun}${names.length > 1 ? "s" : ""} ${sorted}`]);
}
const groupOf = (e: AuditEntryView): Html => {
  const groups = refsOf(e, "group").flatMap((r) => (r.type === "group" ? [r.group] : []));
  const names = groups.flatMap((g) => (g.name !== null ? [g.name] : []));
  const unreadable = groups.flatMap((g) => (g.name === null ? [html`a group whose name cannot be read (${g.shortRef})`] : []));
  const gone = e.refs.filter((r) => r.type === "other" && r.refType === "group").length;
  return listOf("group", names, unreadable, gone);
};
/**
 * The scopes an action names, or, where it names none, those of its versions: each once. Versions without a scope to name are in the viewer's own private one.
 * On an entry that hides something it is always "a scope": a name on one line would show that the hidden scope belongs to another (Kai), and mappings and
 * grants are not kept apart by scope there, so the name could be given another one's group or right.
 */
const scopesOf = (e: AuditEntryView, bare: boolean): Html => {
  if (e.hasHidden) return html`a scope`;
  const of = (type: "scope" | "version"): { names: string[]; unnamed: number } => {
    const scopes = new Map(e.refs.flatMap((r) => (r.type === type ? [[r.scope.id as string, r.scope.name] as const] : r.type === "other" && r.refType === type ? [[type === "scope" ? r.id : "", null] as const] : [])));
    const names = [...scopes.values()].flatMap((n) => (n ? [n] : []));
    return { names, unnamed: scopes.size - names.length };
  };
  const own = of("scope");
  const { names, unnamed } = own.names.length + own.unnamed > 0 ? own : of("version");
  return listOf("scope", names, [], unnamed, bare);
};
/** "Sales", "the scopes Sales and Workshop", or "a scope" when the action names none. */
const scopeOf = (e: AuditEntryView): Html => scopesOf(e, true);
/** "the scope Sales", or "a scope" when the action names none, never "the scope a scope" (Ivy). */
const theScope = (e: AuditEntryView): Html => scopesOf(e, false);
/** The host of a metadata document client's address, or nothing for any other client ID. */
const hostOf = (address: string): string | null => {
  try {
    return address.startsWith("https://") ? new URL(address).host : null;
  } catch {
    return null;
  }
};
/**
 * The agent an entry is about, as the agent pages name it: "the agent at HOST" for a metadata document client, else "the agent CLIENT-ID", and the name an
 * administrator gave it when registering it, linked to its agent page while it is registered (Remy I-2). The name an agent chose is never inside a sentence: it
 * follows the entry in a block of its own, behind the server's label (`chosenName`, Kai, DESIGN-B; Uma S4).
 */
const agentOf = (e: AuditEntryView): Html => {
  const r = refsOf(e, "agent")[0];
  if (!r || r.type !== "agent") return html`an agent`;
  const host = hostOf(r.address);
  const words = html`${AUDIT.theAgent} ${host === null ? named(r.address) : html`at ${named(host)}`}${r.name !== undefined && r.given === true ? html` (${named(r.name)})` : ""}`;
  return r.ref === undefined ? words : html`<a href="${P.agent(r.ref)}">${words}</a>`;
};
const isAgentAction = (a: AuditEntryView["actions"][number]): boolean => a.action.startsWith("agent.") || a.action === "client.register";
/**
 * The full client ID of an agent the entry names by its host, once per entry, before the name it chose: two agents of one host differ only here, by a server
 * fact (Remy I-2, Opus I-1, Uma R1-1). Any other client's sentence holds its client ID already.
 */
const clientIdLine = (e: AuditEntryView): Html => {
  if (!e.actions.some(isAgentAction)) return html``;
  const r = refsOf(e, "agent")[0];
  const host = r && r.type === "agent" ? hostOf(r.address) : null;
  // The host stands on its own before the URL in this place too (REQ-PRIN-013 item 5), as on the agent page.
  return r && r.type === "agent" && host !== null ? html`<p class="client-id">${AUDIT.clientIdLead} ${named(host)} (${named(r.address)})</p>` : html``;
};
/** The name the agent of an entry chose for itself, in the labelled block, once per entry, or nothing. */
const chosenName = (e: AuditEntryView): Html => {
  if (!e.actions.some(isAgentAction)) return html``;
  const r = refsOf(e, "agent")[0];
  return r && r.type === "agent" && r.name !== undefined && r.given !== true ? nameBlock(text(r.name)) : html``;
};
const attr = (a: AuditEntryView["actions"][number], k: string): string => a.attrs[k]?.[0] ?? "";
const reasonOf = (a: AuditEntryView["actions"][number]): string => {
  const r = attr(a, "reason");
  return r in AUDIT.reasonWords ? ` (reason: ${AUDIT.reasonWords[r as keyof typeof AUDIT.reasonWords]})` : "";
};
const plainActions = (v: string): string => {
  const names: Record<string, string> = { read: "read", write_private: "write personal notes", propose: "propose", supersede: "propose corrections", reject: "reject", delete: "delete" };
  const list = v.split("+").map((x) => names[x] ?? x);
  return list.length > 1 ? `${list.slice(0, -1).join(", ")} and ${list[list.length - 1]}` : (list[0] ?? "");
};
/** People named on an entry, in alphabetical order, each in an element of its own. An account name holds no space (REQ-PRIN-027), so ", " parts them. */
const peopleOf = (e: AuditEntryView): Html => {
  const accounts = refsOf(e, "person", "member").flatMap((r) => (r.type === "person" ? [r.account] : []));
  const sortKey = (a: AccountRef): string => (a.unreadable ? a.handle : a.name);
  const people = accounts.sort((a, b) => Number(a.unreadable ?? false) - Number(b.unreadable ?? false) || byName(sortKey(a), sortKey(b))).map(personName);
  return people.length === 0 ? html`people` : html`${people.map((p, i) => html`${i > 0 ? ", " : ""}${p}`)}`;
};

/** REQ-WRT-014: the `self` mark of a confirmation, shown only on an entry that hides nothing (it would tell an admin that the actor wrote a version the admin cannot read, REQ-AUD-051). */
const selfOf = (e: AuditEntryView, a: AuditEntryView["actions"][number], text: string): string => (!e.hasHidden && attr(a, "self") === "true" ? `, ${text}` : "");

/**
 * REQ-WRT-041: a waiting version the server returned because of another action of the entry (#171). The entry's Who is the person who acted, so the sentence
 * names the server itself. One or several is read from the versions the viewer may read; an entry that hides anything gets one form, with no scope (REQ-AUD-051).
 */
const returnedByServer = (e: AuditEntryView, a: AuditEntryView["actions"][number]): Html => {
  const rollback = attr(a, "cause") === "rollback";
  if (e.hasHidden) return html`${AUDIT.server} returned ${AUDIT.hidden}, because ${rollback ? "of a rollback" : "a source is no longer available"}`;
  const many = e.refs.filter((r) => r.type === "version" || (r.type === "other" && r.refType === "version")).length > 1;
  const why = rollback ? "of a rollback" : many ? "a source of each is no longer available" : "one of its sources is no longer available";
  return html`${AUDIT.server} returned ${many ? "waiting versions" : "a waiting version"} in ${scopeOf(e)} to ${many ? "their writers" : "its writer"}, because ${why}`;
};

/** The sentence of one action, without its actor. A note-level entry that hides anything names no scope, no count and no status (REQ-AUD-051 item 3). */
export function whatOf(entry: AuditEntryView, a: AuditEntryView["actions"][number]): Html {
  // Only the references of this action's own records: another action of the entry can name other groups and scopes.
  const e: AuditEntryView = { ...entry, refs: a.refs };
  const objects = e.hasHidden ? html`${AUDIT.hidden}` : html`a version in ${scopeOf(e)}`;
  // An answer to a request to restore a withheld version. Not where anything is hidden: another sentence there would tell what kind of version it is about.
  const ofWithheld = !e.hasHidden && e.refs.some((r) => r.role === "withheld" && (r.type === "version" || (r.type === "other" && r.refType === "version")));
  switch (a.action) {
    case "account.create":
      return html`created the account of ${personOf(e)}`;
    case "account.setup_code": {
      const c = attr(a, "change");
      return c === "cancelled" ? html`cancelled the setup code of ${personOf(e)}` : c === "replaced" ? html`replaced the setup code of ${personOf(e)}` : c === "voided" ? html`stopped the setup code of ${personOf(e)} after too many wrong tries` : html`made a setup code for ${personOf(e)}`;
    }
    case "account.disable":
      return html`turned off the account of ${personOf(e)}`;
    case "account.enable":
      return html`turned on the account of ${personOf(e)}`;
    case "account.role":
      return attr(a, "change") === "granted" ? html`made ${personOf(e)} an administrator` : html`removed ${personOf(e)} as an administrator`;
    case "account.sessions_revoke":
      return html`signed ${personOf(e)} out everywhere`;
    case "account.password_reenable":
      return html`turned password sign-in back on for ${personOf(e)}`;
    case "account.display_name":
      return html`${attr(a, "change") === "removed" ? "removed" : attr(a, "change") === "set" ? "set" : "changed"} the name shown to colleagues for ${personOf(e)}`;
    case "account.password_disable":
      return html`turned off password sign-in for ${personOf(e)} after too many wrong passwords`;
    case "account.password_change":
      return html`changed the password of ${personOf(e)}`;
    case "account.recovery":
      return html`signed in with a recovery code`;
    case "factor.bind":
      return html`added a second factor to ${personOf(e)}`;
    case "factor.remove":
      return html`removed a second factor of ${personOf(e)}`;
    case "factor.disable":
      return html`turned off an authenticator app of ${personOf(e)} after too many wrong codes`;
    case "factor.reset":
      return html`reset the second factors of ${personOf(e)}${reasonOf(a)}`;
    case "recovery_codes.issue":
      return html`issued new recovery codes for ${personOf(e)}`;
    case "steward.add":
      return html`made ${personOf(e)} a steward of ${scopeOf(e)}`;
    case "steward.remove":
      return html`removed ${personOf(e)} as a steward of ${scopeOf(e)}`;
    case "group.create":
      return html`created ${groupOf(e)}`;
    case "group.change":
      return html`changed ${groupOf(e)}`;
    case "group.delete":
      return html`deleted ${groupOf(e)}`;
    case "group.member_add":
      return html`added ${peopleOf(e)} to ${groupOf(e)}`;
    case "group.member_remove":
      return html`removed ${peopleOf(e)} from ${groupOf(e)}`;
    case "scope.create":
      return html`created ${theScope(e)}`;
    case "scope.change":
      return html`changed ${theScope(e)}`;
    case "scope.map":
      return html`gave ${groupOf(e)} access to ${theScope(e)}`;
    case "scope.unmap":
      return html`removed ${groupOf(e)} from ${theScope(e)}`;
    case "agent.status": {
      const c = attr(a, "change");
      const ag = agentOf(e);
      return c === "approve" ? html`approved ${ag}` : c === "block" ? html`blocked ${ag}` : c === "unblock" ? html`unblocked ${ag}` : html`set ${ag} back to New because of a change in how it signs in`;
    }
    case "agent.grant": {
      const sel = attr(a, "selector");
      const where = sel === "scope" ? (a.scope ? (a.scope.name ? named(a.scope.name) : html`a scope`) : scopeOf(e)) : html`${sel === "private" ? "each person's private notes" : sel === "groups" ? "every group scope" : "the organisation scope"}`;
      // Every action of the grant, however many records carried them (Quinn Q2).
      const what = plainActions([...new Set((a.attrs["actions"] ?? []).flatMap((v) => v.split("+")))].sort().join("+"));
      const removed = attr(a, "change") === "removed";
      const ag = agentOf(e);
      return attr(a, "effect") === "deny" ? html`${removed ? "removed the ban on" : "banned"} ${ag} from being able to ${what} in ${where}` : html`${removed ? "removed the permission of" : "allowed"} ${ag} to ${what} in ${where}`;
    }
    case "client.register": {
      const words: Record<string, string> = { auth_method: "authentication method", name: "display name", redirect_uris: "redirect URIs" };
      const changed = attr(a, "fields").split("+").map((f) => words[f] ?? f).join(" and ");
      return attr(a, "change") === "added" ? html`registered ${agentOf(e)} as a client` : html`changed the registration of ${agentOf(e)}: its ${changed} changed`;
    }
    case "read_audit.read": {
      const [from, to] = [attr(a, "from"), attr(a, "to")];
      return html`read the records of who opened which notes${refsOf(e, "person").length > 0 ? html`, for ${personOf(e)}` : ""}${from ? html`, from ${from}` : ""}${to ? html`, to ${to}` : ""}`;
    }
    case "setting.org_name":
      return html`changed the organisation name`;
    case "setting.observation_window":
      return html`changed the observation window from ${attr(a, "old")} to ${attr(a, "new")} hours`;
    case "signing_key.rotate":
      return html`replaced the signing key${reasonOf(a)}`;
    case "signing_key.revoke":
      return html`revoked a signing key${reasonOf(a)}`;
    case "version.approve":
      return html`published ${objects}${selfOf(e, a, "which they wrote themselves")}`;
    case "version.reject":
      return html`rejected ${objects}`;
    case "version.declassify_reject":
      return ofWithheld ? html`refused, for ${scopeOf(e)}, to restore a withheld version` : html`rejected ${objects}`;
    case "version.declassify":
      if (ofWithheld) return html`agreed, for ${scopeOf(e)}, to restore a withheld version${selfOf(e, a, "which they wrote themselves")}`;
      return html`declassified ${objects}${selfOf(e, a, "a proposal they wrote themselves")}`;
    case "version.delete":
      return html`deleted ${objects}`;
    case "version.restore_request":
      return html`asked to restore ${e.hasHidden ? objects : html`a withheld version in ${scopeOf(e)}`}`;
    case "version.restore":
      // By the server when the last steward who was asked agreed, in the entry of the steward who asked.
      return a.actorKind === "system" ? html`${AUDIT.server} later restored ${objects}` : html`restored ${objects}`;
    case "version.rollback":
      return html`rolled back ${objects}`;
    case "version.withhold":
      return html`withheld ${objects}`;
    case "version.system_reject":
      return returnedByServer(e, a);
    default:
      return html`did: ${a.action.replace(/[._]/g, " ")}`;
  }
}

function entryRows(e: AuditEntryView): { time: string; who: Html; what: Html }[] {
  const first = e.actions[0];
  if (!first) return [];
  const lines = e.actions.map((a) => html`<li>${whatOf(e, a)}.</li>`);
  // A person's action that made the server return versions, or restore one later, is by both, and Who says so (#171).
  const andServer = first.actorKind !== "system" && e.actions.some((a) => a.action === "version.system_reject" || (a.action === "version.restore" && a.actorKind === "system"));
  return [{ time: e.time, who: andServer ? html`${whoOf(first)}, ${AUDIT.server}` : whoOf(first), what: html`${e.actions.length === 1 ? html`${whatOf(e, first)}.` : html`<ul class="stack">${lines}</ul>`}${clientIdLine(e)}${chosenName(e)}` }];
}

// ---- Filters -------------------------------------------------------------------------------------------------------------------------------------

interface Parsed {
  filters: AuditFilters;
  personText: string;
  personUnknown: boolean;
  badDate: boolean;
  cursor?: string;
}

async function parseQuery(ctx: AdminCtx): Promise<Parsed> {
  const q = ctx.query;
  const one = (k: string): string => (typeof q[k] === "string" ? (q[k] as string) : "");
  const filters: AuditFilters = {};
  const what = one("what");
  if ((AUDIT_ACTION_GROUPS as readonly string[]).includes(what)) filters.group = what as AuditActionGroup;
  let badDate = false;
  for (const k of ["from", "to"] as const) {
    const v = one(k);
    if (v === "") continue;
    if (DATE.test(v) && !Number.isNaN(Date.parse(v))) filters[k] = v;
    else badDate = true;
  }
  const personText = (one("person") || one("handle")).trim();
  let personUnknown = false;
  if (personText !== "") {
    const h = await ctx.services.accounts.byHandle(ctx.actor, personText);
    if (h === null) personUnknown = true;
    else filters.handle = h;
  }
  const cursor = one("cursor");
  return { filters, personText, personUnknown, badDate, ...(cursor ? { cursor } : {}) };
}

const queryOf = (f: AuditFilters, cursor?: string): string => {
  const p = new URLSearchParams();
  if (f.group) p.set("what", f.group);
  if (f.handle) p.set("person", f.handle);
  if (f.from) p.set("from", f.from);
  if (f.to) p.set("to", f.to);
  if (cursor) p.set("cursor", cursor);
  const s = p.toString();
  return s ? `?${s}` : "";
};

function filterForm(p: Parsed): Html {
  const f = p.filters;
  return html`<form method="get" action="${P.audit}" class="filters" autocomplete="off">${field({
    id: "what",
    label: AUDIT.what,
    control: () => selectControl({ id: "what", name: "what", label: AUDIT.what, options: [["", AUDIT.everything], ...AUDIT_ACTION_GROUPS.map((g): [string, string] => [g, AUDIT.groups[g]])], selected: f.group ?? "" }),
  })}${field({
    id: "person",
    label: AUDIT.person,
    help: AUDIT.personHelp,
    control: (attrs) => html`<input type="text" name="person" value="${p.personText}" ${attrs}>`,
  })}${field({ id: "from", label: AUDIT.from, control: (attrs) => html`<input type="date" name="from" value="${f.from ?? ""}" ${attrs}>` })}${field({
    id: "to",
    label: AUDIT.to,
    help: AUDIT.datesUtc,
    control: (attrs) => html`<input type="date" name="to" value="${f.to ?? ""}" ${attrs}>`,
  })}<button type="submit" class="secondary">${AUDIT.show}</button></form>`;
}

// ---- The check -----------------------------------------------------------------------------------------------------------------------------------

/** Each kept head's result (REQ-AUD-041 item 2: the page gives the command line's VerifyResult, so every head it was given is answered, found or not). */
function keptList(r: VerifyResult): Html {
  const heads = r.result === "error" ? [] : (r.expected_heads ?? []);
  return heads.length === 0 ? html`` : html`<ul>${heads.map((h) => html`<li>${AUDIT.keptHead(h.seq, h.found)}</li>`)}</ul>`;
}

function resultBox(r: VerifyResult): Html {
  if (r.result === "error") return html`<div class="warning focus-target" id="check-result" role="status" tabindex="-1" autofocus>${AUDIT.keyDown}</div>`;
  if (r.result === "broken") return html`<div class="warning focus-target" id="check-result" role="alert" tabindex="-1" autofocus><p><strong>${AUDIT.warningLead}</strong> ${AUDIT.broken(r.first_failure.seq, AUDIT.reasons[r.first_failure.reason])}</p><p>${AUDIT.checked(r.records_checked)}</p>${keptList(r)}</div>`;
  const kept = r.expected_heads?.length ?? 0;
  const line = kept > 0 ? AUDIT.intactKept(r.records_checked, kept) : AUDIT.intact(r.records_checked, r.head.seq, whenText(new Date(r.head.time)));
  return html`<div class="notice focus-target" id="check-result" role="status" tabindex="-1" autofocus><p>${line}</p>${keptList(r)}<p><a class="button secondary" href="${P.audit}/head">${AUDIT.downloadHead}</a></p><p class="muted">${AUDIT.keepFile}</p></div>`;
}

function checkForm(ctx: AdminCtx, extra: PageExtra, posted: string): Html {
  const err = extra.errors?.heads ? fieldError(extra.errors.heads) : undefined;
  return html`<section class="block"><h2>${AUDIT.checkH}</h2><p class="muted">${AUDIT.checkHelp}</p>${postForm({
    action: `${P.audit}/check`,
    csrf: ctx.csrf,
    children: html`<div class="field" id="heads-pick" hidden><label for="heads-file">${AUDIT.headsLabel}</label><p class="help" id="heads-file-help">${AUDIT.headsPickHelp}</p><input type="file" id="heads-file" multiple accept=".json,application/json" aria-describedby="heads-file-help"></div><p id="heads-status" role="status" class="muted"></p>${field({
      id: "heads",
      label: AUDIT.headsLabel,
      help: AUDIT.headsHelp,
      ...(err ? { error: err } : {}),
      control: (attrs) => html`<textarea name="heads" rows="6" spellcheck="false" ${attrs}>${posted}</textarea>`,
    })}${actions(html`<button type="submit">${AUDIT.checkButton}</button>`)}`,
  })}</section>`;
}

// ---- Registration --------------------------------------------------------------------------------------------------------------------------------

export function registerAudit(app: FastifyInstance, deps: AdminDeps): void {
  const show = async (ctx: AdminCtx, o: { result?: VerifyResult; extra?: PageExtra; posted?: string; status?: number } = {}) => {
    const extra = o.extra ?? {};
    const p = await parseQuery(ctx);
    const res = p.personUnknown ? { kind: "page" as const, entries: [] } : await ctx.services.audit.page(ctx.actor, { ...(p.cursor ? { cursor: p.cursor } : {}), filters: p.filters });
    const heads = o.posted ?? extra.kept?.heads ?? "";
    const err = extra.errors?.heads ? fieldError(extra.errors.heads) : undefined;
    let entries: Html;
    if (res.kind === "invalid_cursor") {
      entries = html`<p class="notice">${AUDIT.outOfDate} <a href="${P.audit}${queryOf(p.filters)}">${AUDIT.firstPage}</a></p>`;
    } else if (res.entries.length === 0) {
      entries = html`<p class="notice">${p.personUnknown ? AUDIT.noPerson : AUDIT.none} <a href="${P.audit}">${AUDIT.clear}</a></p>`;
    } else {
      const rows = res.entries.flatMap(entryRows);
      entries = html`${dataTable({
        caption: AUDIT.tableCaption,
        columns: [
          { header: AUDIT.colTime, cell: (r) => time(r.time) },
          { header: AUDIT.colWho, cell: (r) => r.who },
          { header: AUDIT.colWhat, cell: (r) => r.what },
        ],
        rows,
      })}${pager({
        ...(res.newer ? { prev: `${P.audit}${queryOf(p.filters, res.newer)}` } : {}),
        ...(res.older ? { next: `${P.audit}${queryOf(p.filters, res.older)}`, nextLabel: AUDIT.older } : {}),
        prevLabel: AUDIT.newer,
        end: AUDIT.oldest,
      })}`;
    }
    const body = html`${err ? errorSummary([{ id: "heads", text: err }]) : ""}${o.result ? resultBox(o.result) : ""}<p class="muted">${AUDIT.intro}</p>${checkForm(ctx, extra, heads)}<section class="block"><h2>${AUDIT.entriesH}</h2>${filterForm(p)}${p.badDate ? html`<p class="notice">${AUDIT.badDate}</p>` : ""}${entries}</section>`;
    return ctx.page({ h1: AUDIT.h1, section: SECTION, body, script: "admin-heads.js", ...(o.status ? { status: o.status } : {}) });
  };

  adminRoute(app, deps, { method: "GET", path: "/admin/audit" }, (ctx) => show(ctx));

  adminRoute(app, deps, { method: "POST", path: "/admin/audit/check", form: { fields: ["heads"] } }, async (ctx) => {
    const heads = ctx.form?.get("heads") ?? "";
    const r = await ctx.services.audit.check(ctx.actor, { heads });
    return ctx.result(r, {
      done: async (_line, value) => show(ctx, { ...(value ? { result: value } : {}), posted: "" }),
      formPath: P.audit,
      rerender: (extra) => show(ctx, { extra: { ...extra, kept: { ...(extra.kept ?? {}), heads: extra.kept?.heads ?? heads } }, ...(extra.status ? { status: extra.status } : {}) }),
      subject: AUDIT.h1,
      back: { href: P.audit, label: AUDIT.h1 },
    });
  });

  adminRoute(app, deps, { method: "GET", path: "/admin/audit/head" }, async (ctx) => {
    const head = await ctx.services.audit.head(ctx.actor);
    if (head === null) return notFoundPage(ctx.reply);
    return ctx.reply
      .code(200)
      .header("content-type", "application/json; charset=utf-8")
      .header("content-disposition", `attachment; filename="witan-chain-head-${head.seq}.json"`)
      .send(`${JSON.stringify(head, null, 2)}\n`);
  });
}
