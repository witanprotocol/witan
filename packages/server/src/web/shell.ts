// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What a signed-in page needs to wear the band of `layout.ts` (DESIGN-B DB-1): the name of the person, the anti-CSRF value of the sign-out form, and which
// places they may use. The app registers one source for the human routes; a route module built without it (a test of one page) renders the bare page.
import type { FastifyInstance, FastifyReply } from "fastify";
import type { AccountRecordStore } from "../accounts/store.js";
import type { PersonHandle } from "../directory/types.js";
import type { ShellInfo, ShellPlace } from "./layout.js";

export interface ShellSource {
  accounts: Pick<AccountRecordStore, "openRecord">;
  /** An admin or a steward of any scope (the people Home offers the approval lists to). */
  isPrivileged: (handle: PersonHandle) => Promise<boolean>;
  /** An enabled admin, read live (the people Home offers Administration to). */
  isAdmin: (handle: PersonHandle) => Promise<boolean>;
  /** Whether this server has the Brain pages. */
  brain?: boolean;
}

declare module "fastify" {
  interface FastifyInstance {
    shellSource?: ShellSource;
  }
}

/** Decorates the instance the human routes are registered on. Call it before the routes, so every one of them finds it. */
export function registerShellSource(app: FastifyInstance, source: ShellSource): void {
  app.decorate("shellSource", source);
}

/**
 * The band of a signed-in page, or nothing when no source was registered. The name is the one in the person's own sealed record (the handle when it does not
 * open, as the admin shell does). `csrf` is the page's own anti-CSRF token: a reply carries one token, so the band's Sign out form and the page's forms
 * must hold the same value (a second `issueCsrf` on a request with no cookie would mint another and the page's forms would be refused). `approvals` is the
 * number waiting, only where the page already knows it.
 *
 * It takes its own connections from the pool: call it only when the page holds none (after `ctx.abort()`), or ten requests that each hold one while waiting
 * for a second can starve the pool.
 */
export async function shellFor(reply: FastifyReply, handle: PersonHandle, current: ShellPlace | undefined, csrf: string, extra: { approvals?: number } = {}): Promise<ShellInfo | undefined> {
  const source = reply.server.shellSource;
  if (!source) return undefined;
  const [record, steward, admin] = await Promise.all([source.accounts.openRecord(handle), source.isPrivileged(handle), source.isAdmin(handle)]);
  return {
    signedInAs: record.kind === "ok" ? record.record.name : handle,
    csrf,
    current,
    brain: source.brain ?? false,
    steward,
    admin,
    ...(extra.approvals !== undefined ? { approvals: extra.approvals } : {}),
  };
}
