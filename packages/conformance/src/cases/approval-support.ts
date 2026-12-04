// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Helpers the 2b case files share: propose through the real tool, then act on the version on the approval page as a
// steward's browser would (the queue shows titles, Kai PI12, so a unique marker in the title finds the page without
// knowing its opaque reference), and read the state back through the inspection hook.
import { randomBytes } from "node:crypto";
import type { Browser, Pg } from "../pages.js";
import { itemIdOf } from "./leak.js";
import type { World } from "./world.js";

export const uniq = (prefix: string): string => `${prefix}${randomBytes(5).toString("hex")}`;

export interface Proposed {
  itemId: string;
  versionId: string;
  marker: string;
  title: string;
}

/** `brain_remember` with a target scope: a pending version written by `as` through `agent`. The title carries a unique marker. */
export async function propose(w: World, as: string, target: string, o: { agent?: "claude" | "chatgpt" | "newbie"; marker?: string; content?: string; title?: string; sources?: unknown[] } = {}): Promise<Proposed> {
  const marker = o.marker ?? uniq("pg");
  const title = o.title ?? `Proposal ${marker}`;
  const r = await w.call(as, o.agent ?? "claude", "brain_remember", { title, content: o.content ?? `Body ${marker}.`, target_scope_id: w.scope(target), ...(o.sources ? { sources: o.sources } : {}) });
  if (r.isError) throw new Error(`propose ${marker} as ${as}: ${r.text.slice(0, 300)}`);
  const itemId = itemIdOf(r);
  const versionId = String((await w.adapter.inspect(itemId)).fields["version_id"] ?? itemId);
  return { itemId, versionId, marker, title };
}

/** The status of a version through the inspection hook. */
export async function stateOf(w: World, p: Proposed): Promise<string> {
  return String((await w.adapter.inspect(p.versionId)).fields["status"]);
}

/** The steward's queue page. */
export const queueOf = (b: Browser): Promise<Pg> => b.get("/approvals");

/** The page of the version whose title carries `marker`, found through the queue; undefined when the queue does not list it. */
export async function versionPage(b: Browser, marker: string): Promise<{ queue: Pg; page: Pg } | undefined> {
  const queue = await queueOf(b);
  const link = queue.links().find((l) => l.text.includes(marker) || l.href.includes(marker));
  if (!link) return undefined;
  return { queue, page: await b.get(new URL(link.href, queue.url)) };
}

/** Confirms on the version's page as the browser's person would. Throws if the queue does not list the version. */
export async function confirmOnPage(b: Browser, marker: string, overrides: Record<string, string | string[] | null> = {}, extra: [string, string][] = []): Promise<Pg> {
  const v = await versionPage(b, marker);
  if (!v) throw new Error(`the queue does not list ${marker}`);
  return b.submit(v.page, { action: /confirm/ }, overrides, extra);
}
export async function rejectOnPage(b: Browser, marker: string): Promise<Pg> {
  const v = await versionPage(b, marker);
  if (!v) throw new Error(`the queue does not list ${marker}`);
  return b.submit(v.page, { action: /reject/ });
}

/**
 * FRESH probe: a throwaway proposal by alice into S-fin, confirmed by the browser's person. Returns whether the version is published after the
 * attempt (the inspection hook decides, not the page's wording). The version is left published or pending; the marker is returned for cleanup.
 */
export async function confirmsNow(w: World, b: Browser): Promise<{ published: boolean; proposed: Proposed; page: Pg | undefined }> {
  const p = await propose(w, "alice", "S-fin");
  let page: Pg | undefined;
  try {
    page = await confirmOnPage(b, p.marker);
  } catch {
    page = undefined;
  }
  return { published: (await stateOf(w, p)) === "published", proposed: p, page };
}

/** Whether a step-up page answer means the factor was accepted: no error status and the page no longer asks for a code. */
export const stepUpAccepted = (pg: Pg): boolean => pg.status < 400 && !pg.hasForm({ field: "code" });

/** The declassification queue of the browser's steward (REQ-SEC-037). */
export const declassQueueOf = (b: Browser): Promise<Pg> => b.get("/declassifications");

/** The declassification page of the version whose title carries `marker`; undefined when the steward's queue does not offer it. */
export async function declassPage(b: Browser, marker: string): Promise<{ queue: Pg; page: Pg } | undefined> {
  const queue = await declassQueueOf(b);
  const link = queue.links().find((l) => l.text.includes(marker) || l.href.includes(marker));
  if (!link) return undefined;
  return { queue, page: await b.get(new URL(link.href, queue.url)) };
}
export async function confirmDeclass(b: Browser, marker: string): Promise<Pg> {
  const v = await declassPage(b, marker);
  if (!v) throw new Error(`the declassification queue does not offer ${marker}`);
  return b.submit(v.page, { action: /confirm/ });
}
export async function rejectDeclass(b: Browser, marker: string): Promise<Pg> {
  const v = await declassPage(b, marker);
  if (!v) throw new Error(`the declassification queue does not offer ${marker}`);
  return b.submit(v.page, { action: /reject/ });
}
/** Whether the steward's approval queue lists the version (its title carries `marker`). */
export const queueLists = async (b: Browser, marker: string): Promise<boolean> => (await queueOf(b)).text.includes(marker);

/** `brain_get` with the Witan extension declared for this one request (REQ-EXT-004); the history events when the server returns them (REQ-EXT-007). */
export async function historyOf(w: World, user: string, itemId: string): Promise<{ events: { activity: string }[] | undefined; text: string }> {
  const r = await w.callWith(await w.token(user, "claude"), "brain_get", { item_id: itemId }, {}, { extensions: { "dev.witanprotocol/witan": { revision: "0.1" } } });
  const events = (r.structured as { item?: { provenance?: { history?: { activity: string }[] } } } | undefined)?.item?.provenance?.history;
  return { events, text: r.text };
}

/**
 * A response with the per-request parts removed (hidden field values, long hex values, dates, whitespace), plus the status and the names of the cookies set:
 * "equal as compared in TC-AUTH-030 (e)" (same status, body, headers and cookies set, as for NX-EQ).
 */
export const shape = (p: Pg): string =>
  JSON.stringify({
    status: p.status,
    cookies: p.headers.getSetCookie().map((c) => c.split("=")[0]),
    location: p.headers.get("location"),
    body: p.html.replace(/value="[^"]*"/g, 'value=""').replace(/[0-9a-f]{16,}/gi, "#").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, "T").replace(/\s+/g, " "),
  });
