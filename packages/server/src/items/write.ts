// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The single write path of a version (REQ-TOOL-101 to 104, REQ-PROV-005, 007, 011, 012, REQ-SEC-070, REQ-AUTHZ-043). `brain_remember` calls it; nothing
// else stores an item version for a caller, and it can store `private` and `pending` versions only: there is no publish path outside the test
// seam (ruling #124), which seeds published versions through `sealVersion` on its own owner connection.
import pg from "pg";
import { failureClass, type RequestCtx } from "../authz/context.js";
import { checkCitations, checkPrivateWrite, checkTargetScope } from "../authz/pep.js";
import type { Clock } from "../clock.js";
import type { KeyService } from "../crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import type { KeyringStore } from "../keyring/store.js";
import { recordRequirements, requirementScopes } from "./declass.js";
import { insertListedScopes, listedScopesForWrite } from "./listed.js";
import { snapshotForWrite } from "./provenance.js";
import { record, recordedScope } from "./read-log.js";
import type { Embedder } from "../search/embedder.js";
import { index } from "../search/projection.js";
import { indexTextOf, sealVersion, type ExternalCitation, type ItemBody, type SealedVersion } from "./sealing.js";
import { agentSnapshot, insertCitations, insertEvents, insertProposal, insertSourceRows, insertVersion } from "./store.js";

/** The wire's `item_id` of an item citation names a version (an item's `id` on the wire is its version ID, REQ-ITEM-001). */
export type WriteSource = { type: "item"; itemId: string } | { type: "external"; uri: string; title?: string; accessedAt?: string };

export interface WriteInput {
  title: string;
  content: string;
  /** The label name as resolved by the tool against the configured label set, or null. */
  label: string | null;
  /** In declared order; the position of each is its index here. */
  sources: readonly WriteSource[];
  /** A group or org scope to propose into. Omitted for a private (T1) write. */
  targetScopeId?: string;
  /** The vector of `indexTextOf` of the title and content, when the caller embedded it before taking a connection. */
  vector?: number[];
}

export interface WriteDeps {
  keys: KeyService;
  ring: KeyringStore;
  clock: Clock;
  /** Embeds the new version for the search projection, whose row is inserted in the same transaction as the version (REQ-RET-010). */
  embedder: Embedder;
}

/** What a stored version consists of, as the write path knows it: what the caller sent and what the server set. */
export interface Written {
  versionId: string;
  itemId: string;
  scopeId: string;
  status: "private" | "pending";
  targetScopeId: string | null;
  targetScopeKind: "group" | "org" | null;
  createdAt: Date;
  /** What the caller sent: the result of a write holds nothing else of the content. */
  body: ItemBody;
  agent: { level: string; name: string | null };
  /** The declared item citations, by position (all of them were permitted a moment ago). */
  declared: Array<{ position: number; citedVersionId: string }>;
  /** The observed sources recorded for the version: versions the person was shown within the window, through any agent. Unfiltered. */
  observed: string[];
}

export type WriteResult<R = undefined> = { kind: "not_found" } | ({ kind: "written"; rendered: R } & Written);

/** The version, its source chain or its read log entry could not be stored, or the key service failed: nothing is stored, the tool answers `unavailable`. */
export class WriteUnavailable extends Error {
  /** Why, as a class only (see `failureClass`): for the operator's log, never for the caller. */
  constructor(readonly reason: string = "error") {
    super("");
  }
}

/**
 * Checks, seals, stores, records the read, commits. The request's transaction ends here on every outcome (commit, or rollback), and the result
 * is returned only after the commit. Order (REQ-AUTHZ-034, TOOL-102 to 104): the agent's `write_private`, the target scope, then the citations; any
 * refusal is the one `not_found` and stores nothing, in either database.
 *
 * Across the two databases the data key is written to the keyring first. After a definite rollback it is removed again; after a commit whose
 * outcome is unknown (the connection dropped once COMMIT was sent) it is left, because the version may exist and would then be unreadable
 * (a keyring row without an item row is harmless and the slice 5 sweeper takes it).
 */
export async function writeVersion(ctx: RequestCtx, deps: WriteDeps, input: WriteInput): Promise<WriteResult>;
/**
 * With `render`, the result the caller sends is built after the version is stored and recorded and before the transaction commits, on the same
 * transaction: a failure to build it rolls the whole write back and nothing is returned.
 */
export async function writeVersion<R>(ctx: RequestCtx, deps: WriteDeps, input: WriteInput, render: (w: Written) => Promise<R>): Promise<WriteResult<R>>;
export async function writeVersion<R>(ctx: RequestCtx, deps: WriteDeps, input: WriteInput, render?: (w: Written) => Promise<R>): Promise<WriteResult<R | undefined>> {
  let sealed: SealedVersion | undefined;
  let committing = false;
  try {
    if (!(await checkPrivateWrite(ctx))) return await refuse(ctx);

    let targetKind: "group" | "org" | null = null;
    if (input.targetScopeId !== undefined) {
      if (!(await checkTargetScope(ctx, input.targetScopeId))) return await refuse(ctx);
      const kind = (await ctx.scopeInfo([input.targetScopeId])).get(input.targetScopeId)?.kind;
      if (kind !== "group" && kind !== "org") return await refuse(ctx);
      targetKind = kind;
    }

    const cited = [...new Set(input.sources.flatMap((s) => (s.type === "item" ? [s.itemId] : [])))];
    const refs = await ctx.versionRefs(cited);
    // A pending version of another writer cannot be cited, whatever its visibility (REQ-TOOL-103, REQ-SEC-052).
    if (refs.some((r) => r.status === "pending" && r.writerHandle !== ctx.person)) return await refuse(ctx);
    if (!(await checkCitations(ctx, cited))) return await refuse(ctx);

    const snapshot = await snapshotForWrite(ctx.client, {
      person: ctx.person,
      privateScopeId: ctx.privateScopeId,
      declared: refs.map((r) => ({ versionId: r.id, recordedScopeId: recordedScope(r, ctx.person) })),
    });
    const listed = await listedScopesForWrite(ctx.client, { person: ctx.person, privateScopeId: ctx.privateScopeId, snapshot });
    const agent = await agentSnapshot(ctx.client, ctx.agent);
    if (!agent) throw new Error("agent entry missing");

    const external: ExternalCitation[] = [];
    const itemCites: Array<{ position: number; citedVersionId: string }> = [];
    input.sources.forEach((s, position) => {
      if (s.type === "item") itemCites.push({ position, citedVersionId: s.itemId });
      else external.push({ position, uri: s.uri, ...(s.title !== undefined ? { title: s.title } : {}), ...(s.accessedAt !== undefined ? { accessedAt: s.accessedAt } : {}) });
    });
    const body: ItemBody = { title: input.title, content: input.content, label: input.label, external };
    // Embedded before anything is stored in either database: a model that cannot run fails the write with nothing to clean up.
    const text = indexTextOf(body);
    const vector = input.vector ?? (await deps.embedder.embed([text]))[0];
    if (!vector) throw new Error("the embedder returned no vector");

    const versionId = mintId(ID_PREFIXES.version);
    const itemId = mintId(ID_PREFIXES.item);
    const status = input.targetScopeId === undefined ? "private" : "pending";
    const createdAt = deps.clock.now();
    sealed = await sealVersion(deps.keys, deps.ring, { versionId, orgId: ctx.org, scopeId: ctx.privateScopeId, scopeKind: "private", targetScopeId: input.targetScopeId ?? null, writerHandle: ctx.person, status, body });

    await insertVersion(ctx.client, {
      id: versionId,
      itemId,
      orgId: ctx.org,
      scopeId: ctx.privateScopeId,
      scopeKind: "private",
      status,
      targetScopeId: input.targetScopeId ?? null,
      targetScopeKind: targetKind,
      writerHandle: ctx.person,
      agentClientId: ctx.agent,
      agentLevel: agent.level,
      agentName: agent.name,
      createdAt,
      dekId: sealed.dekId,
      body: sealed.sealedBody,
    });
    await index(ctx.client, versionId, text, vector);
    await insertCitations(ctx.client, versionId, itemCites);
    await insertSourceRows(ctx.client, versionId, snapshot);
    await insertListedScopes(ctx.client, versionId, listed);
    await insertEvents(ctx.client, versionId, status === "pending" ? ["write", "propose"] : ["write"], ctx.person, createdAt);
    if (input.targetScopeId !== undefined) {
      // The declassification requirement of the proposal, from the snapshot just stored and the removed-source walk (REQ-WRT-037), in the same transaction.
      // Serialised with the reject of a source (migration 0056, final review S5): see `brain_propose`.
      await ctx.client.query("select witan_lock_proposal_sources($1)", [versionId]);
      const scopes = await requirementScopes(ctx.client, { rows: snapshot, listed, targetScopeId: input.targetScopeId, ownPrivateScopeId: ctx.privateScopeId });
      await insertProposal(ctx.client, versionId, ctx.person, input.targetScopeId, createdAt);
      await recordRequirements(ctx.client, versionId, scopes, createdAt);
    }
    // The new version is a version the result carries as an item: it is recorded in this transaction, before anything is sent (REQ-SEC-070 item 1).
    await record(ctx.client, ctx.person, [{ versionId, recordedScopeId: ctx.privateScopeId }]);

    const written: Written = {
      versionId,
      itemId,
      scopeId: ctx.privateScopeId,
      status,
      targetScopeId: input.targetScopeId ?? null,
      targetScopeKind: targetKind,
      createdAt,
      body,
      agent,
      declared: itemCites.map((c) => ({ position: c.position, citedVersionId: c.citedVersionId })),
      observed: snapshot.filter((r) => r.kind === "observed").map((r) => r.versionId),
    };
    const rendered = render ? await render(written) : undefined;

    committing = true;
    await ctx.commit(null);
    return { kind: "written", rendered, ...written };
  } catch (e) {
    await ctx.abort().catch(() => undefined);
    // An answer from the server (an error with a SQLSTATE) means the transaction did not commit. Anything else after COMMIT was sent is unknown.
    const outcomeUnknown = committing && !(e instanceof pg.DatabaseError);
    if (sealed && !outcomeUnknown) await sealed.discardNeverStoredKey().catch(() => undefined);
    throw new WriteUnavailable(failureClass(e));
  }
}

async function refuse(ctx: RequestCtx): Promise<{ kind: "not_found" }> {
  await ctx.abort();
  return { kind: "not_found" };
}
