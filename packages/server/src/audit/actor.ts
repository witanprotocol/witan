// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { userInfo as osUserInfo } from "node:os";
import type { RequestCtx } from "../authz/context.js";
import type { PageSession } from "../auth/sessions.js";
import type { ActorKind } from "./record.js";

/**
 * Actors come from verified context only (REQ-AUD-010, last paragraph). `AuditActor` is a branded type, built only in this file by the
 * constructors below; none takes a string or a handle. An import scan (`test/audit/actor.test.ts`) forbids a cast to `AuditActor` anywhere
 * else and a read of `os.userInfo` anywhere else.
 */
declare const auditActorBrand: unique symbol;

export type SessionKind = "mcp" | "page" | "recovery" | "none";

export interface AuditActor {
  readonly [auditActorBrand]: true;
  readonly kind: ActorKind;
  /** The person handle, an opaque staff ID, or empty for `system` and, under the OI-34 ruling B, for a local operator. */
  readonly actor: string;
  /** The client ID when the action came through an MCP access token. */
  readonly agent: string;
  readonly session: SessionKind;
  /** For a local operator only: whether the `actor` of the OI-34 ruling in force must be non-empty. */
  readonly localShape: "nonempty" | "empty";
}

/** A recovery session (2b): the one session that exists only to recover an account and may do almost nothing else. */
export interface RecoveryPageSession {
  readonly kind: "recovery";
  readonly handle: string;
}
/** A full page session (a `PageSession` of `src/auth/sessions.ts`, or its 2b successor with `kind: "full"`). */
export type FullPageSession = PageSession | (Pick<PageSession, "handle"> & { readonly kind: "full" });
export type AuditPageSession = FullPageSession | RecoveryPageSession;

function make(a: Omit<AuditActor, typeof auditActorBrand>): AuditActor {
  return a as AuditActor;
}

export function mcpActor(ctx: RequestCtx): AuditActor {
  if (!ctx.person) throw new TypeError("audit actor: no verified person");
  return make({ kind: "person", actor: ctx.person, agent: ctx.agent ?? "", session: "mcp", localShape: "nonempty" });
}

export function pageActor(session: AuditPageSession): AuditActor {
  if (!session.handle) throw new TypeError("audit actor: no verified person");
  const recovery = "kind" in session && session.kind === "recovery";
  return make({ kind: "person", actor: session.handle, agent: "", session: recovery ? "recovery" : "page", localShape: "nonempty" });
}

export function systemActor(): AuditActor {
  return make({ kind: "system", actor: "", agent: "", session: "none", localShape: "nonempty" });
}

// ---- OI-34: the `actor` of a local operator (spec/open-issues.md). Ruled B by the owner: the actor is empty. A and C stay so a change of ruling is one line. ----

/** A: the operating system user name (the text as it stands). B: empty. C: the fixed text `host`. */
export type Oi34Mode = "A" | "B" | "C";
/** The ruling in force. Set from here in the release entry point and from the test configuration in tests; no setter, no NODE_ENV switch. */
export const OI34: Oi34Mode = "B";

export class LocalOperatorUnavailable extends Error {
  constructor() {
    super("the operating system user of this command cannot be determined");
  }
}

export function localOperatorActorShape(mode: Oi34Mode): "nonempty" | "empty" {
  return mode === "B" ? "empty" : "nonempty";
}

/** The only reader of `os.userInfo()`. It never reads USER, LOGNAME or SUDO_USER, and under B and C it does not call it. */
export function localOperatorActorValue(mode: Oi34Mode, userInfo: () => { username: string } = osUserInfo): string {
  if (mode === "B") return "";
  if (mode === "C") return "host";
  let name: string;
  try {
    name = userInfo().username;
  } catch {
    throw new LocalOperatorUnavailable();
  }
  if (!name) throw new LocalOperatorUnavailable();
  return name;
}

export interface ActorFactoryOptions {
  oi34: Oi34Mode;
  /** Injected for tests. */
  userInfo?: () => { username: string };
}

export interface Actors {
  mcpActor: typeof mcpActor;
  pageActor: typeof pageActor;
  systemActor: typeof systemActor;
  localOperatorActor(): AuditActor;
}

export function createActors(opts: ActorFactoryOptions): Actors {
  return {
    mcpActor,
    pageActor,
    systemActor,
    localOperatorActor: () =>
      make({
        kind: "local_operator",
        actor: localOperatorActorValue(opts.oi34, opts.userInfo),
        agent: "",
        session: "none",
        localShape: localOperatorActorShape(opts.oi34),
      }),
  };
}
