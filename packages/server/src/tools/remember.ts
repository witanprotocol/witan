// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// brain_remember (REQ-TOOL-101 to 104, REQ-TOOL-007, REQ-ITEM-031, 041). Order: the arguments on their own (schema, size limits, label set); then the
// request context; then everything that needs stored state, all inside `writeVersion`: the agent's `write_private`, the target scope, the citations,
// and the write itself. Any refusal there is the one `NOT_FOUND`, and nothing is stored.
import type { TokenContext } from "../oauth/tokens.js";
import { failureClass } from "../authz/context.js";
import type { VersionMeta } from "../items/store.js";
import { indexTextOf } from "../items/sealing.js";
import { writeVersion, WriteUnavailable, type WriteSource } from "../items/write.js";
import { hasVisibleChar } from "../items/title.js";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, success, type ToolOutcome } from "./result.js";
import { validInput } from "./schemas.js";
import { establish, renderItems, withNames, type ToolDeps } from "./shared.js";
import type { WireItem } from "./wire.js";

export interface NoteArgs {
  title: string;
  content: string;
  target_scope_id?: string;
  label?: string;
  sources?: Array<{ type: "item"; item_id: string } | { type: "external"; uri: string; title?: string; accessed_at?: string }>;
}

export async function brainRemember(d: ToolDeps, token: TokenContext, args: unknown): Promise<ToolOutcome> {
  if (!validInput("brain_remember", args)) return INVALID_INPUT;
  const r = await writeNote(d, token, args as NoteArgs);
  return "item" in r ? success({ item: r.item }) : r;
}

/**
 * Writes one version from arguments that passed their schema: for `brain_remember`, and with `supersedes` for `brain_supersede`. A write that another call
 * overtook stored nothing and is tried once more, on a new context: everything is checked again, on what is there now.
 */
export async function writeNote(d: ToolDeps, token: TokenContext, a: NoteArgs, supersedes?: string, again = false): Promise<{ item: WireItem } | ToolOutcome> {
  if (!hasVisibleChar(a.title)) return INVALID_INPUT;
  // A label the deployment has not configured is a rule that depends only on the arguments and the configuration (REQ-ITEM-031).
  if (a.label !== undefined && !d.labels.some((l) => l.name === a.label)) return INVALID_INPUT;

  // Embedded before the request takes a connection and opens its transaction: the embedder may keep it waiting behind other work for a long time.
  let vector: number[] | undefined;
  const ctx = await establish(d, token, {
    embedder: true,
    creates: true,
    before: async () => {
      vector = (await d.embedder.embed([indexTextOf({ title: a.title, content: a.content })]))[0];
      if (!vector) throw new Error("the embedder returned no vector");
    },
  });
  if (ctx === "unavailable") return UNAVAILABLE;

  const sources: WriteSource[] = (a.sources ?? []).map((s) =>
    s.type === "item"
      ? { type: "item", itemId: s.item_id }
      : { type: "external", uri: s.uri, ...(s.title !== undefined ? { title: s.title } : {}), ...(s.accessed_at !== undefined ? { accessedAt: s.accessed_at } : {}) },
  );
  try {
    const r = await writeVersion(
      ctx,
      { keys: d.keys, ring: d.ring, clock: d.clock, embedder: d.embedder },
      { title: a.title, content: a.content, label: a.label ?? null, sources, ...(vector ? { vector } : {}), ...(a.target_scope_id !== undefined ? { targetScopeId: a.target_scope_id } : {}), ...(supersedes !== undefined ? { supersedes } : {}) },
      // Built before the commit, on the write's own transaction: the new version is returned even when the agent may not read `private`, with every
      // citation filtered as for any read (REQ-TOOL-104, REQ-RET-007), and a failure here stores nothing.
      async (w) => {
        const meta: VersionMeta = {
          id: w.versionId,
          orgId: ctx.org,
          scopeId: w.scopeId,
          scopeKind: "private",
          status: w.status,
          targetScopeId: w.targetScopeId,
          targetScopeKind: w.targetScopeKind,
          writerHandle: ctx.person,
          agentClientId: ctx.agent,
          agentLevel: w.agent.level,
          agentName: w.agent.name,
          agentWritten: true,
          trustLevel: "unreviewed",
          versionNumber: null,
          supersedes: supersedes ?? null,
          approverHandle: null,
          supersededAt: null,
          approvedAt: null,
          createdAt: w.createdAt,
        };
        const [item] = await renderItems(ctx, d, [{ meta, body: w.body, links: { declared: w.declared, observed: w.observed, successors: [] } }]);
        if (!item) throw new Error("the new version cannot be shown");
        return item;
      },
    );
    if (r.kind !== "written") return r.kind === "invalid_state" ? INVALID_STATE : NOT_FOUND;
    // The note is stored: a name that cannot be read now is left out, never a failure that makes the client write the note again.
    await withNames(d, [r.rendered]).catch((e: unknown) => d.log?.(`${supersedes === undefined ? "brain_remember" : "brain_supersede"}: display name left out: ${failureClass(e)}`));
    return { item: r.rendered };
  } catch (e) {
    if (e instanceof WriteUnavailable) {
      if (e.raced && !again) return writeNote(d, token, a, supersedes, true);
      d.log?.(`write unavailable: ${e.reason}`);
      return UNAVAILABLE;
    }
    throw e;
  }
}
