// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The single write path of a version (REQ-TOOL-101 to 104, REQ-PROV-005, 007, 011, 012, REQ-SEC-070, REQ-AUTHZ-043). `brain_remember` calls it; nothing
// else stores an item version for a caller, and it can store `private` and `pending` versions only: there is no publish path outside the test
// seam (ruling #124), which seeds published versions through `sealVersion` on its own owner connection.
import pg from "pg";
import { failureClass, type RequestCtx } from "../authz/context.js";
import type { VersionRef } from "../authz/permit.js";
import { checkCitations, checkPrivateWrite, checkSupersede, checkTargetScope, checkVersion } from "../authz/pep.js";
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
import { agentSnapshot, insertCitations, insertEvents, insertProposal, insertSourceRows, insertVersion, predecessorScope } from "./store.js";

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
  /** The version this write corrects (`brain_supersede`). It decides where the new version goes, so `targetScopeId` is not given with it. */
  supersedes?: string;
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

/** `invalid_state`: only for a correction, of a version the caller may correct but that is in no state for it (REQ-WRT-033). */
export type WriteResult<R = undefined> = { kind: "not_found" } | { kind: "invalid_state" } | ({ kind: "written"; rendered: R } & Written);

/** The version, its source chain or its read log entry could not be stored, or the key service failed: nothing is stored, the tool answers `unavailable`. */
export class WriteUnavailable extends Error {
  /**
   * `reason`: why, as a class only (see `failureClass`): for the operator's log, never for the caller. `raced`: a row this write read or locks was changed by
   * another call that ended since the write began to read (40001), or the two locked rows in another order and PostgreSQL ended this one (40P01). A new write
   * sees that change, so the caller may try once more.
   */
  constructor(readonly reason: string = "error", readonly raced = false) {
    super("");
  }
}

/**
 * Checks, seals, stores, records the read, commits. The request's transaction ends here on every outcome (commit, or rollback), and the result
 * is returned only after the commit. Order (REQ-AUTHZ-034, TOOL-102 to 104): the agent's `write_private`, the target scope, then the citations; any
 * refusal is the one `not_found` and stores nothing, in either database. For a correction (REQ-TOOL-801) the permit to read and to correct the predecessor
 * takes the place of the first two, and its state is looked at last: that refusal is `invalid_state`.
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
    let predecessor: VersionRef | undefined;
    if (input.supersedes !== undefined) {
      predecessor = (await ctx.versionRefs([input.supersedes]))[0];
      if (!predecessor || !(await checkVersion(ctx, predecessor)) || !(await checkSupersede(ctx, predecessor))) return await refuse(ctx);
    } else if (!(await checkPrivateWrite(ctx))) return await refuse(ctx);

    // A correction of a published version is proposed to the scope that version is in (REQ-WRT-030). The `propose` grant is not asked for it (REQ-WRT-033).
    const targetScopeId = predecessor?.status === "published" ? predecessor.scopeId : input.targetScopeId;
    let targetKind: "group" | "org" | null = null;
    if (targetScopeId !== undefined) {
      if (!predecessor && !(await checkTargetScope(ctx, targetScopeId))) return await refuse(ctx);
      const kind = (await ctx.scopeInfo([targetScopeId])).get(targetScopeId)?.kind;
      if (kind !== "group" && kind !== "org") return await refuse(ctx);
      targetKind = kind;
    }

    const cited = [...new Set(input.sources.flatMap((s) => (s.type === "item" ? [s.itemId] : [])))];
    const refs = await ctx.versionRefs(cited);
    // A pending version of another writer cannot be cited, whatever its visibility (REQ-TOOL-103, REQ-SEC-052).
    if (refs.some((r) => r.status === "pending" && r.writerHandle !== ctx.person)) return await refuse(ctx);
    if (!(await checkCitations(ctx, cited))) return await refuse(ctx);

    if (predecessor && !(await correctable(ctx, predecessor))) return await refuse(ctx, "invalid_state");

    const snapshot = await snapshotForWrite(ctx.client, {
      person: ctx.person,
      privateScopeId: ctx.privateScopeId,
      // The predecessor counts as a declared source, listed or not (REQ-SEC-034, REQ-PROV-005). It is no citation: `sources` holds what the caller gave.
      declared: [...refs, ...(predecessor ? [predecessor] : [])].map((r) => ({ versionId: r.id, recordedScopeId: recordedScope(r, ctx.person) })),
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
    const status = targetScopeId === undefined ? "private" : "pending";
    const createdAt = deps.clock.now();
    // A private predecessor is replaced at once (T6). Before the data key is made, so that the later of two corrections leaves none.
    if (predecessor?.status === "private" && !(await supersedePrivate(ctx, predecessor.id, createdAt))) return await refuse(ctx, "invalid_state");
    const itemId = predecessor ? await itemIdOf(ctx, predecessor.id) : mintId(ID_PREFIXES.item);
    sealed = await sealVersion(deps.keys, deps.ring, { versionId, orgId: ctx.org, scopeId: ctx.privateScopeId, scopeKind: "private", targetScopeId: targetScopeId ?? null, writerHandle: ctx.person, status, body });

    await insertVersion(ctx.client, {
      id: versionId,
      itemId,
      orgId: ctx.org,
      scopeId: ctx.privateScopeId,
      scopeKind: "private",
      status,
      targetScopeId: targetScopeId ?? null,
      targetScopeKind: targetKind,
      supersedes: predecessor?.id ?? null,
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
    if (targetScopeId !== undefined) {
      // The declassification requirement of the proposal, from the snapshot just stored and the removed-source walk (REQ-WRT-037), in the same transaction.
      // Serialised with the reject or the delete of a source (migration 0090): see `brain_propose`.
      await ctx.client.query("select witan_lock_proposal_sources($1)", [versionId]);
      const scopes = await requirementScopes(ctx.client, { rows: snapshot, listed, targetScopeId: targetScopeId, ownPrivateScopeId: ctx.privateScopeId });
      await insertProposal(ctx.client, versionId, ctx.person, targetScopeId, createdAt);
      await recordRequirements(ctx.client, versionId, scopes, createdAt);
    }
    // The new version is a version the result carries as an item: it is recorded in this transaction, before anything is sent (REQ-SEC-070 item 1).
    await record(ctx.client, ctx.person, [{ versionId, recordedScopeId: ctx.privateScopeId }]);

    const written: Written = {
      versionId,
      itemId,
      scopeId: ctx.privateScopeId,
      status,
      targetScopeId: targetScopeId ?? null,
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
    throw new WriteUnavailable(failureClass(e), e instanceof pg.DatabaseError && (e.code === "40001" || e.code === "40P01"));
  }
}

async function refuse<K extends "not_found" | "invalid_state" = "not_found">(ctx: RequestCtx, kind: K = "not_found" as K): Promise<{ kind: K }> {
  await ctx.abort();
  return { kind };
}

/**
 * May this version, which the caller may correct, be corrected in the state it is in (REQ-WRT-033)? A published one, or a private one that is not itself a
 * correction of a version in a group or org scope: that one was returned, and it is proposed again or the shared version is corrected anew.
 */
async function correctable(ctx: RequestCtx, v: VersionRef): Promise<boolean> {
  if (v.status !== "private") return v.status === "published";
  const pred = await predecessorScope(ctx.client, v.id);
  return pred === null || (pred !== "unknown" && pred.kind === "private");
}

/**
 * T6. A version, or its search row, that another call changed since this one began to read is a serialization failure (the request reads at one point in time),
 * and the write is tried again on a new transaction, which looks at the state again.
 */
const supersedePrivate = async (ctx: RequestCtx, versionId: string, at: Date): Promise<boolean> =>
  (await ctx.client.query<{ ok: boolean }>("select witan_supersede_private($1, $2, $3) as ok", [versionId, at, ctx.agent])).rows[0]?.ok === true;

/** Every version of one note has the same item ID. */
async function itemIdOf(ctx: RequestCtx, versionId: string): Promise<string> {
  const id = (await ctx.client.query<{ item_id: string }>("select item_id from item_versions where id = $1", [versionId])).rows[0]?.item_id;
  if (!id) throw new Error("the predecessor is gone");
  return id;
}
