// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The only module that decrypts item-store data. Task 3 holds the scope names; Task 5 adds `sealVersion` and `openVersions`.
import { createSecretKey, randomBytes, type KeyObject } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { PagePermit, Permit } from "../authz/permit.js";
import { CryptoError, open, seal, sealedKeyId as sealedKeyIdOf, type CryptoFailure } from "../crypto/aead.js";
import { aad, info, UnknownLayout } from "../crypto/encoding.js";
import type { KeyService } from "../crypto/key-service.js";
import { deriveKey } from "../crypto/kdf.js";
import { ID_PREFIXES, mintId } from "../ids.js";
import type { KeyringStore, PersonKeyRecord, StoredWrap } from "../keyring/store.js";
import type { ReadAudit } from "./read-audit.js";
import type { SealedRow } from "./store.js";
import { wrapSpecOf, type WrapSpec, type WrapState, type WrapValues } from "./wrap-spec.js";

type Db = Pick<Pool | PoolClient, "query">;

const scopeKeyId = (orgKeyVersion: number): string => `scope-meta_${orgKeyVersion}`;
const scopeAad = (orgId: string, scopeId: string, orgKeyVersion: number, field: "name" | "description" = "name"): Buffer =>
  aad("scope", { org_id: orgId, scope_id: scopeId, field, org_key_version: orgKeyVersion });

/** A group or org scope name, sealed under the scope metadata key (REQ-CRYPT-124). The org key version rides in the sealed value's key ID. */
export function sealScopeName(keys: KeyService, scopeId: string, name: string): Buffer {
  const v = keys.orgKeyVersion;
  return seal(keys.scopeMetadataKey(v), scopeKeyId(v), Buffer.from(name, "utf8"), scopeAad(keys.currentOrgId, scopeId, v));
}

/** A group scope's description (slice 3, REQ-ADM-030), sealed as the name is but with `field` `description`, so neither value opens as the other. */
export function sealScopeDescription(keys: KeyService, scopeId: string, text: string): Buffer {
  const v = keys.orgKeyVersion;
  return seal(keys.scopeMetadataKey(v), scopeKeyId(v), Buffer.from(text, "utf8"), scopeAad(keys.currentOrgId, scopeId, v, "description"));
}

/** Opens a group scope's description: null when none is set, `undefined` when it fails to open. */
export function openScopeDescription(keys: KeyService, scopeId: string, sealed: Buffer | null): string | null | undefined {
  if (sealed === null) return null;
  try {
    const v = Number(/^scope-meta_(\d+)$/.exec(sealedKeyIdOf(sealed))?.[1]);
    return open(keys.scopeMetadataKey(v), sealed, scopeAad(keys.currentOrgId, scopeId, v, "description"), scopeKeyId(v)).toString("utf8");
  } catch {
    return undefined;
  }
}

/**
 * The organisation's name for the password rules (REQ-SEC-064: a context word of every new password), or null when none was set at setup (the default
 * `Organisation` is not a name). A name that does not open counts as none: the rule is a convenience of the blocklist, never a reason to refuse a sign-in.
 */
export async function readOrgName(keys: KeyService, db: Db): Promise<string | null> {
  const { rows } = await db.query<{ id: string; sealed_name: Buffer | null }>("select id, sealed_name from scopes where kind = 'org' limit 1");
  const row = rows[0];
  if (!row || row.sealed_name === null) return null;
  try {
    return (await openScopeNames(keys, db, [row.id])).get(row.id) ?? null;
  } catch {
    return null;
  }
}

/**
 * Opens the names of the given scopes: org and group scopes only (a private scope's name is the fixed `Private`, built by the caller).
 * Callers pass only the scope references REQ-ITEM-013 lets this caller see. A name that fails to open is left out of the map, and the
 * caller treats that as an integrity failure of the version (REQ-AUTHZ-043). `onFail` is told of each name that fails to open, for its alert (REQ-CRYPT-002).
 */
export async function openScopeNames(keys: KeyService, db: Db, scopeIds: readonly string[], onFail?: () => void): Promise<Map<string, string | undefined>> {
  const out = new Map<string, string | undefined>();
  if (scopeIds.length === 0) return out;
  const { rows } = await db.query<{ id: string; kind: string; sealed_name: Buffer | null }>(
    "select id, kind, sealed_name from scopes where id = any($1::text[]) and kind <> 'private'",
    [[...scopeIds]],
  );
  for (const r of rows) {
    if (r.sealed_name === null) {
      out.set(r.id, r.kind === "org" ? "Organisation" : undefined);
      continue;
    }
    try {
      const v = Number(/^scope-meta_(\d+)$/.exec(sealedKeyIdOf(r.sealed_name))?.[1]);
      out.set(r.id, open(keys.scopeMetadataKey(v), r.sealed_name, scopeAad(keys.currentOrgId, r.id, v), scopeKeyId(v)).toString("utf8"));
    } catch {
      out.set(r.id, undefined);
      onFail?.();
    }
  }
  return out;
}

// ---- Built-in group names (BP-33 Task 8; REQ-CRYPT-124) ------------------------------------------------------------------------------------

const groupKeyId = (orgKeyVersion: number): string => `scope-meta_${orgKeyVersion}`;
const groupAad = (orgId: string, groupId: string, orgKeyVersion: number): Buffer =>
  aad("directory_group", { org_id: orgId, group_id: groupId, field: "name", org_key_version: orgKeyVersion });

/** A group name sealed as `directory_group/1` under the scope metadata key; the group ID is in the AAD, so the value opens only in its own row. */
export function sealGroupName(keys: KeyService, groupId: string, name: string): Buffer {
  const v = keys.orgKeyVersion;
  return seal(keys.scopeMetadataKey(v), groupKeyId(v), Buffer.from(name, "utf8"), groupAad(keys.currentOrgId, groupId, v));
}

/**
 * Opens the names of the given groups. A name that does not open (moved from another row, a scope's name, tampered) is `undefined` for that ID and one
 * alert is raised for the call (REQ-AUTHZ-043); membership, mappings and access never go through here (REQ-PRIN-007), so a bad name changes no decision.
 */
export async function openGroupNames(keys: KeyService, db: Db, groupIds: readonly string[] | "all", report?: (reason: IntegrityReason) => Promise<void>): Promise<Map<string, string | undefined>> {
  const out = new Map<string, string | undefined>();
  const { rows } = await db.query<{ id: string; sealed_name: Buffer }>(
    groupIds === "all" ? "select id, sealed_name from groups" : "select id, sealed_name from groups where id = any($1::uuid[])",
    groupIds === "all" ? [] : [[...groupIds]],
  );
  let failed = false;
  for (const r of rows) {
    try {
      const v = Number(/^scope-meta_(\d+)$/.exec(sealedKeyIdOf(r.sealed_name))?.[1]);
      out.set(r.id, open(keys.scopeMetadataKey(v), r.sealed_name, groupAad(keys.currentOrgId, r.id, v), groupKeyId(v)).toString("utf8"));
    } catch {
      out.set(r.id, undefined);
      failed = true;
    }
  }
  if (failed && report) await report("auth_failed").catch(() => undefined);
  return out;
}

// ---- Item versions (Task 5; REQ-CRYPT-020 to 025, 058, 122, 125) ----------------------------------------------------------------------------

export interface ExternalCitation {
  /** Position among the declared citations (item and external together), so the declared order survives (REQ-PROV-005). */
  position: number;
  uri: string;
  title?: string;
  accessedAt?: string;
}

/** Everything of a version that is class S: one sealed record named `body` (REQ-CRYPT-125). */
export interface ItemBody {
  title: string;
  content: string;
  label: string | null;
  external: ExternalCitation[];
}

export interface SealInput {
  versionId: string;
  orgId: string;
  scopeId: string;
  writerHandle: string;
  /** The wrapping kind follows the status and the scope type together (REQ-CRYPT-122): a combination `wrapSpecOf` refuses cannot be sealed. */
  status: "private" | "pending" | "published" | "superseded" | "withheld";
  scopeKind: "private" | "group" | "org";
  /** The target scope of a `pending` version: it is born with it and the wrap binds it (REQ-CRYPT-032 item 2, 127). */
  targetScopeId?: string | null;
  body: ItemBody;
}

export interface SealedVersion {
  dekId: string;
  sealedBody: Buffer;
  /** Removes the data key again: for a version whose item row was definitely rolled back. Never for an unknown commit outcome. */
  discardNeverStoredKey(): Promise<void>;
}

const personWrapLabel = "witan/v1/person-wrap";
const personKeyId = (orgKeyVersion: number): string => `person-kw_${orgKeyVersion}`;
const personKeyAad = (orgId: string, handle: string, version: number, orgKeyVersion: number): Buffer =>
  aad("person_key", { org_id: orgId, person_handle: handle, person_key_version: version, org_key_version: orgKeyVersion });

export function unwrapPersonKey(keys: KeyService, rec: PersonKeyRecord): KeyObject {
  const raw = open(keys.personKeyWrappingKey(rec.orgKeyVersion), rec.wrapped, personKeyAad(keys.currentOrgId, rec.handle, rec.version, rec.orgKeyVersion), personKeyId(rec.orgKeyVersion));
  return createSecretKey(raw);
}

/** The writer's person key: made on the first write with `insert ... on conflict do nothing`, then read back, so two first writes at once agree. */
export async function personKeyFor(
  keys: KeyService,
  ring: KeyringStore,
  handle: string,
  /** What the key log records for a key made here (REQ-CRYPT-044): the trigger, the time, and the audited action's ID when there is one. */
  created: { trigger: string; at?: Date; actionId?: string } = { trigger: "first_use" },
): Promise<{ key: KeyObject; version: number }> {
  let rec = await ring.getPersonKey(handle);
  if (!rec) {
    const ov = keys.orgKeyVersion;
    const wrapped = seal(keys.personKeyWrappingKey(ov), personKeyId(ov), randomBytes(32), personKeyAad(keys.currentOrgId, handle, 1, ov));
    await ring.insertPersonKey({ handle, version: 1, wrapped, orgKeyVersion: ov }, { at: created.at ?? new Date(), orgId: keys.currentOrgId, trigger: created.trigger, actionId: created.actionId });
    rec = await ring.getPersonKey(handle);
    if (!rec) throw new Error("person key missing after insert");
  }
  return { key: unwrapPersonKey(keys, rec), version: rec.version };
}

/** Layout 2 (REQ-CRYPT-127): the only layout a server writes or accepts. Every value comes from the item row, never from the keyring record. */
const PERSON_LAYOUT = 2;
const SHARED_LAYOUT = 2;
const personWrapAad = (orgId: string, versionId: string, dekId: string, personKeyVersion: number, v: WrapValues, layout = PERSON_LAYOUT): Buffer =>
  aad(
    "item_dek_wrap_person",
    {
      org_id: orgId, version_id: versionId, dek_id: dekId, person_key_version: personKeyVersion, writer_handle: v.writerHandle ?? "", scope_id: v.scopeId,
      status_class: v.statusClass ?? "", target_scope_id: v.targetScopeId ?? "",
    },
    layout,
  );
const sharedWrapAad = (orgId: string, versionId: string, dekId: string, epoch: number, scopeId: string, layout = SHARED_LAYOUT): Buffer =>
  aad("item_dek_wrap_shared", { org_id: orgId, version_id: versionId, dek_id: dekId, epoch, scope_id: scopeId }, layout);

const bodyAad = (orgId: string, versionId: string, dekId: string): Buffer => aad("item_body", { org_id: orgId, version_id: versionId, field: "body", dek_id: dekId });

/**
 * Seals the body under a new random data key and stores the data key's wrap in the keyring first (the keyring write comes before the item
 * store transaction; a wrap without an item row is harmless). The caller inserts the item row with `dekId` and `sealedBody`.
 */
export async function sealVersion(keys: KeyService, ring: KeyringStore, a: SealInput): Promise<SealedVersion> {
  if (a.orgId !== keys.currentOrgId) throw new Error("sealing for another organisation");
  const dek = randomBytes(32);
  const dekId = mintId(ID_PREFIXES.dataKey);
  const sealedBody = seal(createSecretKey(dek), dekId, Buffer.from(JSON.stringify(a.body), "utf8"), bodyAad(a.orgId, a.versionId, dekId));
  const spec = wrapSpecOf({ status: a.status, scopeKind: a.scopeKind, scopeId: a.scopeId, writerHandle: a.writerHandle, targetScopeId: a.targetScopeId ?? null });
  if (!spec) throw new Error("no wrapping for this status and scope type");
  if (spec.kind === "person") {
    const pk = await personKeyFor(keys, ring, a.writerHandle);
    const wrapped = seal(deriveKey(pk.key, info(personWrapLabel)), `person-wrap_${pk.version}`, dek, personWrapAad(a.orgId, a.versionId, dekId, pk.version, spec.values));
    await ring.insertDataKey({ dekId, wrapKind: "person", wrapped, keyRef: pk.version, aadLayout: PERSON_LAYOUT, values: spec.values }, { person: { handle: a.writerHandle, version: pk.version } });
  } else {
    const epoch = await ring.currentSharedEpoch();
    if (epoch === null) throw new Error("no shared key epoch");
    const wrapped = seal(keys.sharedKey(epoch), `shared_${epoch}`, dek, sharedWrapAad(a.orgId, a.versionId, dekId, epoch, a.scopeId));
    await ring.insertDataKey({ dekId, wrapKind: "shared", wrapped, keyRef: epoch, aadLayout: SHARED_LAYOUT, values: spec.values }, { epoch });
  }
  return { dekId, sealedBody, discardNeverStoredKey: () => ring.deleteDataKey(dekId) };
}

/** Why a permitted version could not be opened. Content-free by construction: a code and nothing else. */
export type IntegrityReason = CryptoFailure | "bad_person_record" | "below_floor" | "missing_record" | "name_mismatch" | "missing_data_key" | "missing_person_key" | "unknown_layout" | "row_mismatch" | "bad_body" | "bad_state";

export class IntegrityFailure extends Error {
  constructor(readonly reason: IntegrityReason) {
    super(reason);
  }
}

export interface OpenContext {
  keys: KeyService;
  ring: KeyringStore;
  /** The read audit of the request (REQ-CRYPT-073): each version is noted in it at the moment its body is decrypted. */
  audit: ReadAudit;
  /** The sealed rows of exactly these versions, as the request's database session sees them. Called only with permitted IDs. */
  loadRows(ids: readonly string[]): Promise<SealedRow[]>;
  /** Records the failure content-free (an integrity alert and one failed-unwrap entry per key and hour). Never throws. */
  report(reason: IntegrityReason, keyId: string, row?: SealedRow): Promise<void>;
  /**
   * REQ-CRYPT-032 item 3: asked when the wrap of a version is missing. True when the row is still as the request read it (outside the request's snapshot).
   * False: the version moved on while the request ran, so it is left out without an alert. Absent: every missing wrap is an alert.
   */
  unchanged?(row: SealedRow): Promise<boolean>;
}

/**
 * A missing data key may only mean that the version changed state after the request took its snapshot (the old wrap is removed when a transition commits).
 * Ask whether the row is still as read; only if it is, look the wrap up once more, back to back with that check, and use it if it is there. `null`: the
 * version is not served and no alert is due (it changed); an IntegrityFailure from the second lookup is the caller's to report.
 */
export async function reopenAfterMiss(row: SealedRow, ctx: Pick<OpenContext, "unchanged">, again: () => Promise<ItemBody>): Promise<ItemBody | null> {
  if (ctx.unchanged && !(await ctx.unchanged(row))) return null;
  return again();
}

export interface OpenResult {
  opened: Map<string, ItemBody>;
  /** Permitted versions that failed an integrity check: the caller answers as for a hidden item (REQ-AUTHZ-043). */
  failed: string[];
}

function parseBody(plain: Buffer): ItemBody {
  let v: unknown;
  try {
    v = JSON.parse(plain.toString("utf8"));
  } catch {
    throw new IntegrityFailure("bad_body");
  }
  const o = typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  const ext = o?.["external"];
  if (!o || typeof o["title"] !== "string" || typeof o["content"] !== "string" || !(o["label"] === null || typeof o["label"] === "string") || !Array.isArray(ext)) {
    throw new IntegrityFailure("bad_body");
  }
  const external: ExternalCitation[] = [];
  for (const e of ext) {
    const c = typeof e === "object" && e !== null ? (e as Record<string, unknown>) : null;
    if (!c || !Number.isInteger(c["position"]) || (c["position"] as number) < 0 || typeof c["uri"] !== "string") throw new IntegrityFailure("bad_body");
    if (c["title"] !== undefined && typeof c["title"] !== "string") throw new IntegrityFailure("bad_body");
    if (c["accessedAt"] !== undefined && typeof c["accessedAt"] !== "string") throw new IntegrityFailure("bad_body");
    external.push({
      position: c["position"] as number,
      uri: c["uri"],
      ...(typeof c["title"] === "string" ? { title: c["title"] } : {}),
      ...(typeof c["accessedAt"] === "string" ? { accessedAt: c["accessedAt"] } : {}),
    });
  }
  return { title: o["title"], content: o["content"], label: o["label"] as string | null, external };
}

type WrapRing = Pick<KeyringStore, "getDataKey" | "getPersonKey">;

/**
 * Opens the data key wrap `dk` of one sealed row. The wrapping kind and every AAD value come from the row, never from the keyring record
 * (REQ-CRYPT-122); a wrap whose stored values do not match, or that was sealed with other values, does not authenticate. `subkeys` caches the person
 * wrapping subkeys of one request, so a person key is unwrapped once however many of their versions are checked.
 */
function openWrap(row: SealedRow, spec: WrapSpec, dk: StoredWrap, person: PersonKeyRecord | null, keys: KeyService, subkeys?: Map<string, KeyObject>): Buffer {
  try {
    if (spec.kind === "person") {
      if (!person) throw new IntegrityFailure("missing_person_key");
      const wrapAad = personWrapAad(row.orgId, row.id, row.dekId, dk.keyRef, spec.values, dk.aadLayout);
      const id = `${person.handle}:${person.version}`;
      let subkey = subkeys?.get(id);
      if (!subkey) {
        subkey = deriveKey(unwrapPersonKey(keys, person), info(personWrapLabel));
        subkeys?.set(id, subkey);
      }
      return open(subkey, dk.wrapped, wrapAad, `person-wrap_${dk.keyRef}`);
    }
    const wrapAad = sharedWrapAad(row.orgId, row.id, row.dekId, dk.keyRef, row.scopeId, dk.aadLayout);
    return open(keys.sharedKey(dk.keyRef), dk.wrapped, wrapAad, `shared_${dk.keyRef}`);
  } catch (e) {
    if (e instanceof CryptoError) throw new IntegrityFailure(e.reason);
    if (e instanceof UnknownLayout) throw new IntegrityFailure("unknown_layout");
    throw e;
  }
}

/** Selects and unwraps the data key of one sealed row (see `openWrap`). */
async function unwrapDek(row: SealedRow, keys: KeyService, ring: WrapRing): Promise<Buffer> {
  // A status and scope type that no wrap fits is an integrity failure.
  const spec = wrapSpecOf(row);
  if (!spec) throw new IntegrityFailure("bad_state");
  const dk = await ring.getDataKey(row.dekId, spec.kind, spec.values);
  if (!dk) throw new IntegrityFailure("missing_data_key");
  const person = spec.kind === "person" ? await ring.getPersonKey(row.writerHandle, dk.keyRef) : null;
  return openWrap(row, spec, dk, person, keys);
}

/** Unwraps the data key and opens the body of one sealed row. */
async function openRow(row: SealedRow, keys: KeyService, ring: WrapRing, decrypted: () => void = () => undefined): Promise<ItemBody> {
  const dek = await unwrapDek(row, keys, ring);
  try {
    const plain = open(createSecretKey(dek), row.body, bodyAad(row.orgId, row.id, row.dekId), row.dekId);
    decrypted();
    return parseBody(plain);
  } catch (e) {
    if (e instanceof CryptoError) throw new IntegrityFailure(e.reason);
    throw e;
  }
}

/** What a rewrap added and what it read: the new wrap (added or refreshed), and the old wrap with the `created_at` text it was read at. */
export interface Rewrapped {
  added: { wrapId: number; createdAtText: string; reused: boolean };
  old: { wrapId: number; createdAtText: string };
}

/**
 * The wrap step of a transition (REQ-CRYPT-032 item 3): opens the data key through the wrap that matches the locked row's own values, wraps it again
 * for the state the version is moving to, and adds that wrap with `ensureWrap` (a reused identical wrap is refreshed). The old wrap is NOT removed
 * here and nothing is removed on failure: the caller removes it with `removeWrapIfUntouched` after the item-store commit, and the sweep resolves
 * every other outcome (Cass C1). The data key buffer is zeroed before this returns, on every path. `row` is the locked row as it is now.
 */
export async function rewrapForState(keys: KeyService, ring: KeyringStore, row: SealedRow, to: WrapState): Promise<Rewrapped> {
  const from = wrapSpecOf(row);
  if (!from) throw new IntegrityFailure("bad_state");
  const dk = await ring.getDataKey(row.dekId, from.kind, from.values);
  if (!dk) throw new IntegrityFailure("missing_data_key");
  const person = from.kind === "person" ? await ring.getPersonKey(row.writerHandle, dk.keyRef) : null;
  const dek = openWrap(row, from, dk, person, keys);
  try {
    const spec = wrapSpecOf(to);
    if (!spec) throw new IntegrityFailure("bad_state");
    let added: Rewrapped["added"];
    if (spec.kind === "person") {
      const pk = await personKeyFor(keys, ring, to.writerHandle);
      const wrapped = seal(deriveKey(pk.key, info(personWrapLabel)), `person-wrap_${pk.version}`, dek, personWrapAad(row.orgId, row.id, row.dekId, pk.version, spec.values));
      added = await ring.ensureWrap({ dekId: row.dekId, wrapKind: "person", wrapped, keyRef: pk.version, aadLayout: PERSON_LAYOUT, values: spec.values }, { person: { handle: to.writerHandle, version: pk.version } });
    } else {
      const epoch = await ring.currentSharedEpoch();
      if (epoch === null) throw new Error("no shared key epoch");
      const wrapped = seal(keys.sharedKey(epoch), `shared_${epoch}`, dek, sharedWrapAad(row.orgId, row.id, row.dekId, epoch, to.scopeId));
      added = await ring.ensureWrap({ dekId: row.dekId, wrapKind: "shared", wrapped, keyRef: epoch, aadLayout: SHARED_LAYOUT, values: spec.values }, { epoch });
    }
    return { added, old: { wrapId: dk.wrapId, createdAtText: dk.createdAtText } };
  } finally {
    dek.fill(0);
  }
}

export type WrapCheck = { ok: true } | { ok: false; reason: IntegrityReason };

/**
 * Whether the data key wrap of each of these rows authenticates against the row's own values (REQ-CRYPT-122): the data key is unwrapped, the body is
 * not opened. A row a database writer changed to look readable fails here even when the wrap's stored values were changed to match, because the AAD
 * the wrap was sealed with still holds the old ones. The caller treats a failure as "not visible". A keyring or key service outage propagates.
 *
 * The keyring is asked in two queries however many rows there are (the wraps, and the keys of the persons whose private versions these are), the
 * person wrapping subkey is derived once per person key, and the rows are checked one after the other: a note with thousands of observed sources
 * must not take thousands of keyring connections from the pool the whole server shares.
 */
export async function wrapsAuthenticate(rows: readonly SealedRow[], keys: KeyService, ring: Pick<KeyringStore, "getDataKeys" | "personKeysOf">): Promise<Map<string, WrapCheck>> {
  const out = new Map<string, WrapCheck>();
  const todo: Array<{ row: SealedRow; spec: WrapSpec }> = [];
  for (const row of rows) {
    const spec = wrapSpecOf(row);
    if (spec) todo.push({ row, spec });
    else out.set(row.id, { ok: false, reason: "bad_state" });
  }
  const wraps = await ring.getDataKeys(todo.map(({ row, spec }) => ({ dekId: row.dekId, wrapKind: spec.kind, values: spec.values })));
  const handles = [...new Set(todo.filter((t) => t.spec.kind === "person").map((t) => t.row.writerHandle))];
  const persons = new Map((await ring.personKeysOf(handles)).map((p) => [`${p.handle}:${p.version}`, p]));
  const subkeys = new Map<string, KeyObject>();
  todo.forEach(({ row, spec }, i) => {
    const dk = wraps[i];
    try {
      if (!dk) throw new IntegrityFailure("missing_data_key");
      const person = spec.kind === "person" ? (persons.get(`${row.writerHandle}:${dk.keyRef}`) ?? null) : null;
      openWrap(row, spec, dk, person, keys, subkeys).fill(0);
      out.set(row.id, { ok: true });
    } catch (e) {
      if (!(e instanceof IntegrityFailure)) throw e;
      out.set(row.id, { ok: false, reason: e.reason });
    }
  });
  return out;
}

async function openOne(p: Permit | PagePermit, row: SealedRow, ctx: OpenContext): Promise<ItemBody> {
  // The row the access decision used must be the row being opened.
  if (row.scopeId !== p.scopeId || row.status !== p.status || row.writerHandle !== p.writerHandle) throw new IntegrityFailure("row_mismatch");
  return openRow(row, ctx.keys, ctx.ring, () => ctx.audit.decrypted(row.id));
}

declare const indexTextBrand: unique symbol;
/**
 * The text of a version as the search projection indexes it. Only `openForIndex` makes one and only `search/projection.ts` may import that, so
 * plaintext opened without an access decision (REQ-CRYPT-126) can reach the indexer and the embedder and nothing else: no wire item, log or
 * tool result takes this type.
 */
export type IndexText = { readonly text: string; readonly [indexTextBrand]: true };

/** The text indexed for a version: title and content. Used at write time and at rebuild, so both build the same projection row. */
export const indexTextOf = (b: Pick<ItemBody, "title" | "content">): string => `${b.title}\n${b.content}`;

export type IndexOpen = { ok: true; text: IndexText } | { ok: false; reason: IntegrityReason; keyId: string };

/**
 * REQ-CRYPT-126: opens one version for the projection rebuild, with no request and no access decision, through the rebuild's own keyring
 * connection. Records nothing in the read log. An integrity failure is returned, not thrown, so the rebuild can skip and report the version; a
 * keyring or key service error propagates and fails the rebuild (search stays unavailable).
 */
export async function openForIndex(row: SealedRow, d: { keys: KeyService; ring: Pick<KeyringStore, "getDataKey" | "getPersonKey"> }): Promise<IndexOpen> {
  try {
    const b = await openRow(row, d.keys, d.ring);
    return { ok: true, text: { text: indexTextOf(b) } as IndexText };
  } catch (e) {
    if (e instanceof IntegrityFailure) return { ok: false, reason: e.reason, keyId: row.dekId };
    throw e;
  }
}

/**
 * The only function that decrypts item data for a caller. Its input is a list of `Permit`s, which only the enforcement point can make, so no
 * version is opened that the two-principal check did not permit. An integrity failure leaves the version out of `opened` and reports it; a key
 * service or keyring outage is not an integrity failure and propagates (the caller answers `unavailable`).
 */
export async function openVersions(permitted: readonly (Permit | PagePermit)[], ctx: OpenContext): Promise<OpenResult> {
  const result: OpenResult = { opened: new Map(), failed: [] };
  if (permitted.length === 0) return result;
  const rows = new Map((await ctx.loadRows(permitted.map((p) => p.id))).map((r) => [r.id, r]));
  for (const p of permitted) {
    const row = rows.get(p.id);
    try {
      if (!row) throw new IntegrityFailure("row_mismatch");
      try {
        result.opened.set(p.id, await openOne(p, row, ctx));
      } catch (e) {
        if (!(e instanceof IntegrityFailure) || e.reason !== "missing_data_key") throw e;
        const body = await reopenAfterMiss(row, ctx, () => openOne(p, row, ctx));
        if (body) result.opened.set(p.id, body);
        else result.failed.push(p.id);
      }
    } catch (e) {
      if (!(e instanceof IntegrityFailure)) throw e;
      result.failed.push(p.id);
      await ctx.report(e.reason, row?.dekId ?? p.id, row);
    }
  }
  return result;
}
