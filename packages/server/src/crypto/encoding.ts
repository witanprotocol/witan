// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors

/**
 * Encodings of REQ-CRYPT-121. `lp(x)` is the byte length of x as 4 bytes big-endian, then x. Text is UTF-8, integers are
 * unsigned decimal ASCII without leading zeros. An HKDF `info` and an AAD are concatenations of `lp` of their parts, so two
 * different sets of parts never give the same bytes.
 */
export type Part = string | number | Uint8Array;

export function lp(x: Part): Buffer {
  let body: Buffer;
  if (typeof x === "number") {
    if (!Number.isSafeInteger(x) || x < 0) throw new RangeError("lp: integers are unsigned and safe");
    body = Buffer.from(String(x), "ascii");
  } else if (typeof x === "string") {
    body = Buffer.from(x, "utf8");
  } else {
    body = Buffer.from(x);
  }
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length, 0);
  return Buffer.concat([head, body]);
}

/** The HKDF `info`: label first, then the parts, each length-prefixed (REQ-CRYPT-121 item 1). */
export function info(label: string, ...parts: Part[]): Buffer {
  return Buffer.concat([lp(label), ...parts.map(lp)]);
}

export const AAD_LABEL = "witan/v1/aad";
export const FORMAT_V1 = 1;
export const ALG_AES256GCM = 1;

/**
 * The record types an AEAD operation can bind, each with the values it binds in a fixed order (REQ-CRYPT-121 item 3, REQ-CRYPT-022).
 * The type name carries the layout number (`item_dek_wrap_person/2`), so the layout is itself bound in the AAD. A reader accepts only
 * the layouts in `layouts`, and a writer uses the last one. Wrapped item data keys are on layout 2 only (REQ-CRYPT-127): layout 1 of an
 * earlier draft is never accepted. This table is the one place the lists live, and `encoding.test.ts` pins it.
 */
export const RECORD_TYPES = {
  /** The org key wrapped by the KEK (REQ-CRYPT-035, 033). */
  org_key: { layouts: [1], fields: ["org_id", "kek_id", "kek_version", "org_key_version"] },
  /** A person key wrapped by the person key-wrapping key. */
  person_key: { layouts: [1], fields: ["org_id", "person_handle", "person_key_version", "org_key_version"] },
  /**
   * An item data key wrapped under the writer's person wrapping subkey (REQ-CRYPT-022, 127, layout 2): the values every AEAD operation binds
   * (org, version, key ID, and the person key version), then the writer, the scope, the status class and the target scope (empty for class `private`).
   */
  item_dek_wrap_person: {
    layouts: [2],
    fields: ["org_id", "version_id", "dek_id", "person_key_version", "writer_handle", "scope_id", "status_class", "target_scope_id"],
  },
  /** An item data key wrapped under a shared key epoch (layout 2): the common values and the epoch, then the scope. */
  item_dek_wrap_shared: { layouts: [2], fields: ["org_id", "version_id", "dek_id", "epoch", "scope_id"] },
  /** The one sealed record per version, named `body` (REQ-CRYPT-125). */
  item_body: { layouts: [1], fields: ["org_id", "version_id", "field", "dek_id"] },
  /** A scope or group name sealed under the scope metadata key (REQ-CRYPT-124). */
  scope: { layouts: [1], fields: ["org_id", "scope_id", "field", "org_key_version"] },
  /**
   * A built-in group's name (REQ-CRYPT-124): its own type, so a scope's sealed name cannot be moved into a group row nor a group's into a scope (TC-CRYPT-007).
   * `field` is the fixed value `name`.
   */
  directory_group: { layouts: [1], fields: ["org_id", "group_id", "field", "org_key_version"] },
  /** The brain token signing private key sealed under the signing-key wrapping key (REQ-CRYPT-123). */
  signing_key: { layouts: [1], fields: ["org_id", "kid", "alg", "org_key_version"] },
  /**
   * The sealed person record (REQ-CRYPT-111 item 1): the built-in account record as one authenticated value. `field` is the fixed value `account`;
   * the person key version is bound so a record cannot be moved under another key version (Cass PB2).
   */
  person_record: { layouts: [1], fields: ["org_id", "person_handle", "field", "person_key_version"] },
  /** The sealed detail of an audit record (REQ-AUD-013): the record ID is the action ID, a slash and the record's `seq`; the key ID is the epoch. */
  audit_detail: { layouts: [1], fields: ["org_id", "record_id", "field", "epoch"] },
  /** A read audit record (REQ-CRYPT-074): the four fields that stay in clear are bound, so a row whose handle or day was changed fails to open. `field` is `record`. */
  read_audit_record: { layouts: [1], fields: ["org_id", "record_id", "field", "key_id", "person_handle", "day"] },
  /** A read audit period key wrapped by a shared key epoch (REQ-CRYPT-074): `week` is the Monday of its week (UTC). */
  read_audit_period_key: { layouts: [1], fields: ["org_id", "key_id", "week", "epoch"] },
  /** A pagination cursor (REQ-AUTHZ-038). */
  cursor: { layouts: [1], fields: ["org_id", "person_handle", "agent_id", "query_hash", "day"] },
} as const satisfies Record<string, { layouts: readonly number[]; fields: readonly string[] }>;

export type RecordTypeName = keyof typeof RECORD_TYPES;

export class UnknownLayout extends Error {
  constructor() {
    super("unknown record layout");
  }
}

/**
 * `lp("witan/v1/aad") || lp(format) || lp(alg) || lp(record_type/layout) || lp(field1) || ...`. Every value of the record type must be
 * given, and no other; a layout outside the code-fixed set throws, whatever a stored row says.
 */
export function aad(type: RecordTypeName, values: Readonly<Record<string, Part>>, layout?: number): Buffer {
  const def = RECORD_TYPES[type];
  layout ??= def.layouts[def.layouts.length - 1] as number;
  if (!(def.layouts as readonly number[]).includes(layout)) throw new UnknownLayout();
  const given = Object.keys(values);
  if (given.length !== def.fields.length || !def.fields.every((f) => Object.hasOwn(values, f))) {
    throw new TypeError(`aad: ${type} binds exactly ${def.fields.join(", ")}`);
  }
  return Buffer.concat([
    lp(AAD_LABEL),
    lp(FORMAT_V1),
    lp(ALG_AES256GCM),
    lp(`${type}/${layout}`),
    ...def.fields.map((f) => lp(values[f] as Part)),
  ]);
}
