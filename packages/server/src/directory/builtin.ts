// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { Algorithm, hash, verify } from "@node-rs/argon2";
import type { Pool, PoolClient } from "pg";
import type { AccountLookup, Directory, DirectoryFacts, PersonHandle } from "./types.js";

const B32 = "abcdefghijklmnopqrstuvwxyz234567";

/** RFC 4648 base32 (lowercase, no padding) of 128 random bits. */
export function newPersonHandle(): PersonHandle {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of randomBytes(16)) {
    value = ((value << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out as PersonHandle;
}

export const ARGON2_OPTIONS = { algorithm: Algorithm.Argon2id } as const;

export function hashPassword(password: string): Promise<string> {
  return hash(password, ARGON2_OPTIONS);
}

export interface BuiltinDirectoryOptions {
  /** Injectable for tests; defaults to Argon2 verify. */
  verify?: (hash: string, password: string) => Promise<boolean>;
}

export class BuiltinDirectory implements Directory {
  private readonly verifyFn: (hash: string, password: string) => Promise<boolean>;
  private dummyHash: Promise<string> | undefined;

  constructor(
    private readonly pool: Pool,
    opts: BuiltinDirectoryOptions = {},
  ) {
    this.verifyFn = opts.verify ?? ((h, p) => verify(h, p));
  }

  private dummy(): Promise<string> {
    this.dummyHash ??= hashPassword(randomBytes(16).toString("hex"));
    return this.dummyHash;
  }

  async lookupAccount(username: string): Promise<AccountLookup | null> {
    const { rows } = await this.pool.query<{ person_handle: string; password_hash: string; status: string }>(
      `select p.person_handle, u.password_hash, u.status
         from users u join persons p on p.id = u.person_id
        where lower(u.username) = lower($1)`,
      [username],
    );
    const row = rows[0];
    return row ? { handle: row.person_handle as PersonHandle, passwordHash: row.password_hash, status: row.status === "active" ? "active" : "disabled" } : null;
  }

  async credentialUnchanged(handle: PersonHandle, passwordHash: string, within: Pick<PoolClient, "query">): Promise<boolean> {
    const { rows } = await within.query<{ password_hash: string; status: string }>(
      "select u.password_hash, u.status from users u join persons p on p.id = u.person_id where p.person_handle = $1",
      [handle],
    );
    return rows[0]?.password_hash === passwordHash && rows[0]?.status === "active";
  }

  async verifyPassword(passwordHash: string | null, password: string): Promise<boolean> {
    // Same work for known and unknown users, so timing does not reveal which usernames exist.
    return this.verifyFn(passwordHash ?? (await this.dummy()), password).catch(() => false);
  }

  async authenticate(username: string, password: string): Promise<PersonHandle | null> {
    const row = await this.lookupAccount(username);
    const ok = await this.verifyPassword(row?.passwordHash ?? null, password);
    if (!row || !ok || row.status !== "active") return null;
    return row.handle;
  }

  async facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts> {
    const { rows } = await (within ?? this.pool).query<{ status: string; group_ids: string[] | null }>(
      `select u.status,
              coalesce((select array_agg(gm.group_id::text order by gm.group_id)
                          from group_members gm where gm.person_id = p.id), '{}') as group_ids
         from persons p join users u on u.person_id = p.id
        where p.person_handle = $1`,
      [handle],
    );
    const row = rows[0];
    if (!row) return { status: "disabled", groupIds: [] };
    return { status: row.status === "active" ? "active" : "disabled", groupIds: row.group_ids ?? [] };
  }
}
