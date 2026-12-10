// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only: POST /__test/tamper changes stored rows the way a database writer (CA4) could, bypassing the server (TC-CRYPT-006, 007). Compiled only with
// the test seam. It answers 204 only when exactly one row changed and every field it was given maps to a stored column; anything else is a 400 that names
// the field, so a typo in a test never passes as a tamper that did nothing. A change to the values a row already holds is `unchanged`, also a 400.
//
// The item-store update models CA4, a database writer who is not bound by the schema (a compromised migration or an owner console can replace a
// CHECK): it lifts the table's cross-column CHECK constraints for that one update and puts them back `NOT VALID`, in the same transaction. Single-column
// domains (the status values and the like) stay, so a typo is still refused. The cases test the server's read path (REQ-CRYPT-122), not the schema.
//
// Slice 3 (plan Task 23) adds three stores: `group` flips one byte of a group's sealed name (the open fails and raises `group_name`); `lookup` points the
// keyring's built-in lookup entry of one person handle at another handle; `alert` tries an update or a delete of an integrity alert row as the serving
// role, and answers 400 `refused_by_database` when the database refuses it, which is what the cases expect (REQ-CRYPT-130 item 3). None of them reaches a
// role, a grant, a steward, a setup code or a form token.
import type { FastifyInstance, FastifyReply } from "fastify";
import type { Pool, PoolClient } from "pg";

type Value = string | number | null;

/** Item-store fields and the column each one sets. `scopeId` and `targetScopeId` also set the kind column next to them, which the foreign key needs. */
const ITEM_FIELDS = { scopeId: "scope_id", status: "status", writerHandle: "writer_handle", targetScopeId: "target_scope_id" } as const;
/** Keyring fields and their columns. `status` is the status class the wrap binds. */
const KEYRING_FIELDS = { wrapKind: "wrap_kind", scopeId: "scope_id", writerHandle: "writer_handle", status: "status_class", targetScopeId: "target_scope_id", layout: "aad_layout" } as const;

class Bad extends Error {
  constructor(readonly field: string, readonly why = "bad_request") {
    super(field);
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The fields of `set`, each mapped to its column, or a `Bad` naming the first one that is unknown or has the wrong type. */
function mapFields<T extends Record<string, string>>(set: unknown, fields: T): Array<[keyof T & string, Value]> {
  if (!isRecord(set) || Object.keys(set).length === 0) throw new Bad("set");
  return Object.entries(set).map(([k, v]) => {
    if (!Object.prototype.hasOwnProperty.call(fields, k)) throw new Bad(k);
    if (k === "wrapKind" && v !== "person" && v !== "shared") throw new Bad(k);
    const nullable = k === "targetScopeId" || k === "writerHandle";
    const ok = k === "layout" ? typeof v === "number" && Number.isInteger(v) : typeof v === "string" || (nullable && v === null);
    if (!ok) throw new Bad(k);
    return [k as keyof T & string, v as Value];
  });
}

const reject = (reply: FastifyReply, field: string, why = "bad_request") => reply.code(400).send({ error: why, field });

/** The database refused the change (a constraint of the table): reported as the constraint it broke. */
function refused(e: unknown): Bad | null {
  const err = e as { code?: string; constraint?: string };
  return typeof err.code === "string" && /^23/.test(err.code) ? new Bad(err.constraint ?? "constraint", "refused_by_database") : null;
}

async function tamperItem(pool: Pool, versionId: string, set: unknown): Promise<void> {
  const fields = mapFields(set, ITEM_FIELDS);
  const cols: string[] = [];
  const vals: Value[] = [];
  const add = (col: string, v: Value) => {
    vals.push(v);
    cols.push(`${col} = $${vals.length + 1}`);
  };
  for (const [k, v] of fields) {
    add(ITEM_FIELDS[k], v);
    if (k === "scopeId" || k === "targetScopeId") {
      // The kind column follows the scope it names (the pair is a foreign key); a scope that does not exist is the field's fault.
      let kind: Value = null;
      if (v !== null) {
        kind = (await pool.query<{ kind: string }>("select kind from scopes where id = $1", [v])).rows[0]?.kind ?? null;
        if (kind === null) throw new Bad(k);
      }
      add(k === "scopeId" ? "scope_kind" : "target_scope_kind", kind);
    }
  }
  const c = await pool.connect();
  try {
    await c.query("begin");
    const checks = await crossColumnChecks(c);
    for (const ch of checks) await c.query(`alter table item_versions drop constraint ${c.escapeIdentifier(ch.conname)}`);
    // Counts only a row whose values really change: setting a row to what it already holds is `unchanged`.
    const changed = cols.map((x) => x.replace(/ = \$(\d+)$/, " is distinct from $$$1")).join(" or ");
    const r = await c.query(`update item_versions set ${cols.join(", ")} where id = $1 and (${changed})`, [versionId, ...vals]);
    if (r.rowCount !== 1) {
      const exists = (await c.query("select 1 from item_versions where id = $1", [versionId])).rowCount === 1;
      throw exists ? new Bad((fields[0] as [string, Value])[0], "unchanged") : new Bad("versionId");
    }
    // Back, for every later insert and update; the tampered row stays as it is, so they are not checked against it.
    for (const ch of checks) {
      const def = /not valid\s*$/i.test(ch.def) ? ch.def : `${ch.def} NOT VALID`;
      await c.query(`alter table item_versions add constraint ${c.escapeIdentifier(ch.conname)} ${def}`);
    }
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw refused(e) ?? e;
  } finally {
    c.release();
  }
}

/** The cross-column CHECK constraints of `item_versions`: name and definition. */
async function crossColumnChecks(c: PoolClient): Promise<Array<{ conname: string; def: string }>> {
  const sql = "select conname, pg_get_constraintdef(oid) as def from pg_constraint where conrelid = 'item_versions'::regclass and contype = 'c' and cardinality(conkey) > 1 order by conname";
  return (await c.query<{ conname: string; def: string }>(sql)).rows;
}

/** The keyring side runs on the seam's own owner connection to the keyring database (raw `pg`: no keyring-store method exists for this in the release build). */
async function tamperKeyring(pool: Pool, keyring: Pool | undefined, versionId: string, set: unknown): Promise<void> {
  const fields = mapFields(set, KEYRING_FIELDS);
  if (!keyring) throw new Bad("store", "keyring_unavailable");
  const dek = (await pool.query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [versionId])).rows[0]?.dek_id;
  if (dek === undefined) throw new Bad("versionId");
  const cols = fields.map(([k, v], i) => ({ col: KEYRING_FIELDS[k], v, at: i + 2 }));
  const c = await keyring.connect();
  try {
    await c.query("begin");
    // One wrap only: with two, which one a case means is not known.
    const n = Number((await c.query<{ n: string }>("select count(*) as n from item_data_keys where dek_id = $1", [dek])).rows[0]?.n);
    if (n !== 1) throw new Bad("versionId", n === 0 ? "no_wrap" : "more_than_one_wrap");
    const set = cols.map((x) => `${x.col} = $${x.at}`).join(", ");
    const changed = cols.map((x) => `${x.col} is distinct from $${x.at}`).join(" or ");
    const r = await c.query(`update item_data_keys set ${set} where dek_id = $1 and (${changed})`, [dek, ...cols.map((x) => x.v)]);
    if (r.rowCount !== 1) throw new Bad((fields[0] as [string, Value])[0], "unchanged");
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw refused(e) ?? e;
  } finally {
    c.release();
  }
}

/**
 * Makes every wrap of this version's data key look `seconds` old (`created_at = now() - seconds`), so a pass of the stale wrap sweep, whose grace is
 * measured on the keyring database clock, can be crossed without waiting (TC-CRYPT-032, Cass PI4). Unlike the other keyring fields it takes every wrap of the
 * key, not exactly one: a transition that stopped half way has two. A change that moves no wrap is `unchanged`.
 */
async function ageWraps(pool: Pool, keyring: Pool | undefined, versionId: string, seconds: unknown): Promise<void> {
  if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 0 || seconds > 31_536_000) throw new Bad("wrapAgeSeconds");
  if (!keyring) throw new Bad("store", "keyring_unavailable");
  const dek = (await pool.query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [versionId])).rows[0]?.dek_id;
  if (dek === undefined) throw new Bad("versionId");
  const r = await keyring.query("update item_data_keys set created_at = now() - make_interval(secs => $2) where dek_id = $1", [dek, seconds]);
  if (r.rowCount === 0) throw new Bad("versionId", "no_wrap");
}

/** Swaps the sealed bodies, or the data key IDs, of two versions: two rows change or nothing does. */
async function swap(pool: Pool, part: "body" | "dek", a: string, b: string): Promise<void> {
  if (a === b) throw new Bad("withVersionId");
  const col = part === "body" ? "body" : "dek_id";
  const c = await pool.connect();
  try {
    await c.query("begin");
    const rows = (await c.query<{ id: string; v: unknown }>(`select id, ${col} as v from item_versions where id = any ($1::text[]) for update`, [[a, b]])).rows;
    const [ra, rb] = [rows.find((r) => r.id === a), rows.find((r) => r.id === b)];
    if (!ra) throw new Bad("versionId");
    if (!rb) throw new Bad("withVersionId");
    // The data key ID is unique, so one row takes a placeholder while the other moves.
    if (part === "dek") await c.query("update item_versions set dek_id = $2 where id = $1", [a, `swap_${a}_${b}`]);
    await c.query(`update item_versions set ${col} = $2 where id = $1`, [b, ra.v]);
    await c.query(`update item_versions set ${col} = $2 where id = $1`, [a, rb.v]);
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** One byte of the group's sealed name flipped, past the sealed header, so the AEAD open fails. */
async function tamperGroupName(pool: Pool, groupId: unknown): Promise<void> {
  if (typeof groupId !== "string" || !UUID.test(groupId)) throw new Bad("groupId");
  const r = await pool.query("update groups set sealed_name = set_byte(sealed_name, octet_length(sealed_name) - 1, get_byte(sealed_name, octet_length(sealed_name) - 1) # 1) where id = $1", [groupId]);
  if (r.rowCount !== 1) throw new Bad("groupId");
}

/** The lookup entry that leads to `handle` now leads to `toHandle` (exactly one entry), on the keyring's owner connection. */
async function tamperLookup(keyring: Pool | undefined, handle: unknown, toHandle: unknown): Promise<void> {
  if (typeof handle !== "string" || handle === "") throw new Bad("handle");
  if (typeof toHandle !== "string" || toHandle === "" || toHandle === handle) throw new Bad("toHandle");
  if (!keyring) throw new Bad("store", "keyring_unavailable");
  const c = await keyring.connect();
  try {
    await c.query("begin");
    const r = await c.query("update builtin_lookup set person_handle = $2 where person_handle = $1", [handle, toHandle]);
    if (r.rowCount !== 1) throw new Bad("handle", r.rowCount === 0 ? "no_entry" : "more_than_one_entry");
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

/** An update or a delete of one alert row, tried as the serving role. The database's refusal (no privilege, or a constraint) is the expected answer. */
async function tamperAlert(serving: Pool | undefined, alertId: unknown, op: unknown): Promise<void> {
  if (typeof alertId !== "number" || !Number.isSafeInteger(alertId) || alertId < 1) throw new Bad("alertId");
  if (op !== "update" && op !== "delete") throw new Bad("op");
  if (!serving) throw new Bad("store", "serving_unavailable");
  try {
    const r = await serving.query(op === "update" ? "update integrity_alerts set occurrences = occurrences + 1 where id = $1" : "delete from integrity_alerts where id = $1", [alertId]);
    if (r.rowCount !== 1) throw new Bad("alertId");
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "42501" || (typeof code === "string" && code.startsWith("23"))) throw new Bad("op", "refused_by_database");
    throw e;
  }
}

/**
 * Slice 2d (Cass I8): a credential's `builtin-cred` lookup entry, as a keyring writer could change it. `point` moves the entry to another handle, `delete`
 * removes it, `add` creates one for a credential ID the harness sends (one no record need hold) pointing at the handle it names. It works on the MAC, which
 * the seam computes from the ID through the server's own function, and on handles: no kind reads or writes a record, so no credential enters one here.
 */
async function tamperCredentialEntry(pool: Pool, keyring: Pool | undefined, macOf: ((id: string) => Buffer) | undefined, b: Record<string, unknown>): Promise<void> {
  if (!keyring) throw new Bad("store", "keyring_unavailable");
  if (!macOf) throw new Bad("store", "keys_unavailable");
  const kinds = ["point", "delete", "add"].filter((k) => b[k] !== undefined);
  if (kinds.length !== 1 || !only(b, ["store", "credentialId", ...kinds])) throw new Bad(kinds.length === 1 ? "body" : "kind");
  const kind = kinds[0] as "point" | "delete" | "add";
  const id = b["credentialId"];
  if (typeof id !== "string" || id === "") throw new Bad("credentialId");
  let mac: Buffer;
  try {
    mac = macOf(id);
  } catch {
    throw new Bad("credentialId");
  }
  if (kind === "delete") {
    if (b["delete"] !== true) throw new Bad("delete");
    if ((await keyring.query("delete from builtin_lookup where mac = $1", [mac])).rowCount !== 1) throw new Bad("credentialId", "no_entry");
    return;
  }
  const handle = b[kind];
  if (typeof handle !== "string" || (await pool.query("select 1 from persons where person_handle = $1", [handle])).rowCount !== 1) throw new Bad(kind);
  if (kind === "point") {
    const exists = (await keyring.query("select 1 from builtin_lookup where mac = $1", [mac])).rowCount === 1;
    if (!exists) throw new Bad("credentialId", "no_entry");
    if ((await keyring.query("update builtin_lookup set person_handle = $2 where mac = $1 and person_handle is distinct from $2", [mac, handle])).rowCount !== 1) throw new Bad("point", "unchanged");
    return;
  }
  try {
    await keyring.query("insert into builtin_lookup (mac, person_handle) values ($1, $2)", [mac, handle]);
  } catch (e) {
    throw refused(e) ?? e;
  }
}

const only = (o: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(o).every((k) => keys.includes(k));

export function registerTamper(
  app: FastifyInstance,
  deps: { pool: Pool; keyring: Pool | undefined; serving?: Pool; credentialMac?: (credentialId: string) => Buffer },
): void {
  app.post("/__test/tamper", async (req, reply) => {
    const b = req.body;
    if (!isRecord(b)) return reject(reply, "body");
    if (b["store"] === "credential_entry") {
      try {
        await tamperCredentialEntry(deps.pool, deps.keyring, deps.credentialMac, b);
      } catch (e) {
        if (e instanceof Bad) return reject(reply, e.field, e.why);
        throw e;
      }
      return reply.code(204).send();
    }
    const { store, versionId } = b;
    try {
      if (store === "group") {
        await tamperGroupName(deps.pool, b["groupId"]);
        return reply.code(204).send();
      }
      if (store === "lookup") {
        await tamperLookup(deps.keyring, b["handle"], b["toHandle"]);
        return reply.code(204).send();
      }
      if (store === "alert") {
        await tamperAlert(deps.serving, b["alertId"], b["op"]);
        return reply.code(204).send();
      }
    } catch (e) {
      if (e instanceof Bad) return reject(reply, e.field, e.why);
      throw e;
    }
    if (typeof versionId !== "string" || versionId === "") return reject(reply, "versionId");
    try {
      if (store === "item" && b["swap"] !== undefined) {
        if (b["swap"] !== "body" && b["swap"] !== "dek") return reject(reply, "swap");
        if (typeof b["withVersionId"] !== "string") return reject(reply, "withVersionId");
        await swap(deps.pool, b["swap"], versionId, b["withVersionId"]);
      } else if (store === "item") {
        await tamperItem(deps.pool, versionId, b["set"]);
      } else if (store === "keyring" && b["wrapAgeSeconds"] !== undefined) {
        await ageWraps(deps.pool, deps.keyring, versionId, b["wrapAgeSeconds"]);
      } else if (store === "keyring") {
        await tamperKeyring(deps.pool, deps.keyring, versionId, b["set"]);
      } else {
        return reject(reply, "store");
      }
    } catch (e) {
      if (e instanceof Bad) return reject(reply, e.field, e.why);
      throw e;
    }
    return reply.code(204).send();
  });
}
