// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What a signed-in page needs to wear the band of `layout.ts` (DESIGN-B DB-1): the name of the person, the anti-CSRF value of the sign-out form, and which
// places they may use. The app registers one source for the human routes; a route module built without it (a test of one page) renders the bare page.
import type { FastifyInstance, FastifyReply } from "fastify";
import type { AccountRecordStore } from "../accounts/store.js";
import type { PersonHandle } from "../directory/types.js";
import type { ShellInfo, ShellPlace } from "./layout.js";
import { issueCsrf } from "./signin.js";

export interface ShellSource {
  accounts: Pick<AccountRecordStore, "openRecord">;
  /** An admin or a steward of any scope (the people Home offers the approval lists to). */
  isPrivileged: (handle: PersonHandle) => Promise<boolean>;
  /** An enabled admin, read live (the people Home offers Administration to). */
  isAdmin: (handle: PersonHandle) => Promise<boolean>;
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
 * open, as the admin shell does). `approvals` is the number waiting, only where the page already knows it.
 */
export async function shellFor(reply: FastifyReply, handle: PersonHandle, current: ShellPlace | undefined, extra: { approvals?: number } = {}): Promise<ShellInfo | undefined> {
  const source = reply.server.shellSource;
  if (!source) return undefined;
  const [record, steward, admin] = await Promise.all([source.accounts.openRecord(handle), source.isPrivileged(handle), source.isAdmin(handle)]);
  return {
    signedInAs: record.kind === "ok" ? record.record.name : handle,
    csrf: issueCsrf(reply),
    current,
    steward,
    admin,
    ...(extra.approvals !== undefined ? { approvals: extra.approvals } : {}),
  };
}
