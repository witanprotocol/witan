// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { Algorithm, hash, verify } from "@node-rs/argon2";
import type { Pool, PoolClient } from "pg";
import { Credentials, type CredentialDeps, type SetupOpen, type VerifyResult } from "../accounts/credentials.js";
import type { AccountRecordStore } from "../accounts/store.js";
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
  /**
   * What sign-in needs: the keys (lookup key), the keyring (lookup entries) and the sealed-record store. Without all three the directory answers `facts`
   * only, and `lookupAccount`, `verifyAccount` and `authenticate` throw.
   */
  keys?: CredentialDeps["keys"];
  ring?: CredentialDeps["ring"];
  accounts?: AccountRecordStore;
}

export class BuiltinDirectory implements Directory {
  private readonly verifyFn: (hash: string, password: string) => Promise<boolean>;
  private readonly credentials: Credentials | undefined;
  private readonly accounts: AccountRecordStore | undefined;
  private dummyHash: Promise<string> | undefined;

  constructor(
    private readonly pool: Pool,
    opts: BuiltinDirectoryOptions = {},
  ) {
    this.verifyFn = opts.verify ?? ((h, p) => verify(h, p));
    this.accounts = opts.accounts;
    if (opts.keys && opts.ring && opts.accounts) {
      this.credentials = new Credentials({ pool, keys: opts.keys, ring: opts.ring, accounts: opts.accounts, verifyPassword: (h, p) => this.verifyPassword(h, p), hashPassword });
    }
  }

  private creds(): Credentials {
    if (!this.credentials) throw new Error("this directory was built without the sign-in service");
    return this.credentials;
  }

  private dummy(): Promise<string> {
    // The dummy hash is made with the same Argon2id options a real one is, so a check against it takes as long.
    this.dummyHash ??= hashPassword(randomBytes(16).toString("hex"));
    return this.dummyHash;
  }

  async lookupAccount(username: string): Promise<AccountLookup | null> {
    return this.creds().find(username);
  }

  async verifyAccount(handle: PersonHandle | null, typedName: string, password: string): Promise<VerifyResult> {
    return this.creds().verify(handle, typedName, password);
  }

  async openForSetup(handle: PersonHandle | null, typedName: string): Promise<SetupOpen> {
    return this.creds().openForSetup(handle, typedName);
  }

  async credentialUnchanged(handle: PersonHandle, passwordEpoch: number, within: Pick<PoolClient, "query">): Promise<boolean> {
    const { rows } = await within.query<{ status: string }>("select u.status from users u join persons p on p.id = u.person_id where p.person_handle = $1", [handle]);
    if (rows[0]?.status !== "active" || !this.accounts) return false;
    const again = await this.accounts.openRecord(handle, { tx: within as PoolClient, lock: "share" });
    return again.kind === "ok" && again.record.passwordEpoch === passwordEpoch;
  }

  async verifyPassword(passwordHash: string | null, password: string): Promise<boolean> {
    // Same work for known and unknown users, so timing does not reveal which usernames exist.
    return this.verifyFn(passwordHash ?? (await this.dummy()), password).catch(() => false);
  }

  async authenticate(username: string, password: string): Promise<PersonHandle | null> {
    const account = await this.lookupAccount(username);
    const result = await this.verifyAccount(account?.handle ?? null, username, password);
    if (!account || result.kind !== "ok" || account.status !== "active") return null;
    return account.handle;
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
