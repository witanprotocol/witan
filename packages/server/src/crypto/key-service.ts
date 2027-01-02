// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHmac, createSecretKey, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import pg from "pg";
import { writeAlertNow } from "../alerts/raise.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import { surviveLostConnections } from "../db/lost-connection.js";
import { runtimeConfig } from "../db/roles.js";
import { AuditUnavailable, UnknownAuditEpoch } from "../audit/errors.js";
import { startMarkerTag } from "../audit/mac.js";
import { createKeyringOwner, createKeyringStore, type AuditEpochRow, type KeyringOwner, type KeyringStore, type OrgKeyRecord } from "../keyring/store.js";
import { CryptoError } from "./aead.js";
import { info, lp } from "./encoding.js";
import { deriveKey } from "./kdf.js";
import { erasureLogKey } from "../keyring/erasure-log.js";
import { KekIdMismatch, KeyFileError, LocalKeyProvider } from "./local-provider.js";
import type { KeyProvider } from "./provider.js";

/** The server cannot start (REQ-CRYPT-120). The message names the path and the check that failed and holds no key material. */
export class StartupRefusal extends Error {
  constructor(
    readonly check: string,
    message: string,
  ) {
    super(message);
  }
}

/** The key service cannot serve now: item tools answer `unavailable` before any lookup (REQ-CRYPT-034). */
export class KeyServiceUnavailable extends Error {
  constructor() {
    super("key service unavailable");
  }
}

/** How long the cached org key may be served after its last successful unwrap (REQ-CRYPT-034). */
export const REFRESH_MS = 15 * 60_000;
/**
 * How often the key is unwrapped again. Shorter than the bound on purpose: the timer ticks every 30 seconds and the unwrap takes time, so a refresh due
 * at the bound itself leaves a lapse of up to a tick in which every request answers `unavailable` although the key provider is fine. 12 minutes
 * leaves three minutes (several failed attempts, one a minute) before the bound.
 */
const REFRESH_EVERY_MS = 12 * 60_000;
const RETRY_AFTER_FAILURE_MS = 60_000;
const DEFAULT_HOST_PATH = "witan-kek in your secrets folder (WITAN_SECRETS_DIR; default deploy/compose/secrets)";

// Texts follow the brand strategist's wording (BP-23). Where one conflicts with a requirement, the requirement wins: the mode check is
// "writable by a user other than its owner" (REQ-CRYPT-119 item 4), not "mode must be 0400".
function keyFileRefusal(e: KeyFileError): StartupRefusal {
  const p = e.path;
  switch (e.check) {
    case "missing":
      return new StartupRefusal(
        "key_file_missing",
        [
          `witan: cannot start. The key file is missing: ${p}`,
          "",
          "This brain already has a key, and the server cannot read any data without",
          "the matching key file. It will not create a new one.",
          "",
          "Restore your key file from your backup to that path, then start again.",
          `In the compose setup the file is ${DEFAULT_HOST_PATH}.`,
        ].join("\n"),
      );
    case "malformed":
      return new StartupRefusal(
        "key_file_malformed",
        `witan: cannot start. The key file at ${p} is not a valid key file.\nIt must be a single line of text, as created by Witan. Restore it from your backup.`,
      );
    case "writable_by_others":
      return new StartupRefusal(
        "key_file_mode",
        `witan: cannot start. The key file at ${p} can be written by users other than its owner.\nFix the file permissions, then start again. On Windows, keep the deployment folder inside the WSL file system.`,
      );
    case "not_regular":
      return new StartupRefusal("key_file_not_regular", `witan: cannot start. The key file at ${p} is not a regular file.\nRestore your key file from your backup to that path, then start again.`);
    default:
      return new StartupRefusal("key_file_unreadable", `witan: cannot start. The key file at ${p} cannot be read.\nFix its permissions or restore it from your backup, then start again.`);
  }
}

const kekMismatchRefusal = (path: string) =>
  new StartupRefusal(
    "kek_mismatch",
    `witan: cannot start. The key file at ${path} does not belong to this brain.\nRestore the key file that was created when this brain was set up.`,
  );
const orgMismatchRefusal = () =>
  new StartupRefusal(
    "org_mismatch",
    "witan: cannot start. The keyring belongs to another organisation than this database (a keyring from another deployment).\nPoint the server at the keyring that was created with this database.",
  );
const keyCheckRefusal = (path: string) =>
  new StartupRefusal(
    "key_check",
    `witan: cannot start. The key file at ${path} matches this brain's key record, but the key check failed: the key could not be opened or does not verify.\nRestore the key file and the keyring from the same backup.`,
  );
const keyringLostRefusal = () =>
  new StartupRefusal(
    "keyring_lost",
    [
      "witan: cannot start. The keyring has no org key, but this brain already holds data (sealed data, audit records, accounts or an organisation record) or other keys.",
      "The keyring is lost, or the server points at the wrong one. The way back is a restore from backup: witan restore (see docs/audit-log.md).",
      "The server never creates a new org key over existing data.",
    ].join("\n"),
  );

/** REQ-CRYPT-027: no debugger port and no heap snapshots in production, because each is a way to read keys out of memory. */
export function refuseDebugOptions(env: NodeJS.ProcessEnv, execArgv: readonly string[]): void {
  if (env["NODE_ENV"] !== "production") return;
  const all = [...execArgv, ...(env["NODE_OPTIONS"] ?? "").split(/\s+/)];
  if (all.some((a) => /^--(inspect|inspect-brk|inspect-wait|inspect-port|heapsnapshot-signal|heapsnapshot-near-heap-limit)(=|$)/.test(a))) {
    throw new StartupRefusal(
      "debug_options",
      "witan: cannot start. A debugger or heap snapshot option is set while NODE_ENV=production (REQ-CRYPT-027).\nRemove --inspect, --heapsnapshot-signal and --heapsnapshot-near-heap-limit from the command line and NODE_OPTIONS.",
    );
  }
}

/** HMAC-SHA-256 under the KCV subkey over a fixed label and the org ID (REQ-CRYPT-033). */
export function computeKcv(orgKey: KeyObject, orgId: string): Buffer {
  const kcvKey = deriveKey(orgKey, info("witan/v1/kcv"));
  return createHmac("sha256", kcvKey).update(Buffer.concat([lp("witan/v1/kcv-check"), lp(orgId)])).digest();
}

/**
 * The audit key of an epoch and its two subkeys (REQ-CRYPT-071): the audit key comes from the org key with `info("witan/v1/audit", orgId, epoch)`,
 * the MAC and seal subkeys from the audit key. The audit key itself is never used for a MAC or a seal.
 */
export function deriveAuditKeys(orgKey: KeyObject, orgId: string, epoch: number): { auditKey: KeyObject; macKey: KeyObject; sealKey: KeyObject } {
  const auditKey = deriveKey(orgKey, info("witan/v1/audit", orgId, epoch));
  return { auditKey, macKey: deriveKey(auditKey, info("witan/v1/audit-mac")), sealKey: deriveKey(auditKey, info("witan/v1/audit-seal")) };
}

/**
 * Creates org key v1, shared epoch 1, audit epoch 1, the start marker (a tag under the audit MAC subkey of epoch 1, REQ-AUD-025) and the `created`
 * log entry in one keyring transaction (REQ-CRYPT-120 item 5). Never a second org key. Only first-run setup calls it: no server path creates an org key.
 */
export async function createOrgKey(deps: {
  ring: KeyringOwner;
  provider: KeyProvider;
  orgId: string;
  clock: Clock;
  trigger: "setup";
}): Promise<{ created: boolean; record: OrgKeyRecord }> {
  const orgKey = randomBytes(32);
  try {
    const wrapped = deps.provider.wrap(orgKey, { orgId: deps.orgId, orgKeyVersion: 1 });
    const keyObject = deriveFromRaw(orgKey);
    const kcv = computeKcv(keyObject, deps.orgId);
    const markerTag = startMarkerTag(deriveAuditKeys(keyObject, deps.orgId, 1).macKey, deps.orgId);
    return await deps.ring.createOrgKey(
      { version: 1, orgId: deps.orgId, kekId: wrapped.kekId, kekVersion: wrapped.kekVersion, wrapped: wrapped.blob, kcv },
      { event: "created", at: deps.clock.now(), keyId: `ok_${deps.orgId}_1`, kekId: wrapped.kekId, orgId: deps.orgId, trigger: deps.trigger, count: 1 },
      { tag: markerTag },
    );
  } finally {
    orgKey.fill(0);
  }
}

const deriveFromRaw = (raw: Buffer): KeyObject => createSecretKey(Buffer.from(raw));

/** `cli`: a setup, restore or verify command that unwraps the org key to derive the audit keys; it is a real unwrap and is logged as one. */
type Trigger = "startup" | "pickup" | "periodic" | "cli";

export type Evaluation =
  | { kind: "pending" }
  | { kind: "ready"; orgKey: KeyObject; record: OrgKeyRecord };

/** The checks of REQ-CRYPT-120 items 1 to 3 and 6 for an existing org key record. Throws a `StartupRefusal`; logs a failed unwrap. */
async function checkRecord(
  d: { provider: KeyProvider; ring: KeyringStore; clock: Clock; kekFile: string; trigger: Trigger },
  record: OrgKeyRecord,
  orgId: string | null,
): Promise<Evaluation> {
  const fail = async (r: StartupRefusal, always: boolean): Promise<never> => {
    // At startup only an unwrap or key-check failure is a failed unwrap; later checks record every failure (REQ-CRYPT-120 item 7).
    if (always || d.trigger !== "startup") {
      await d.ring.log({ event: "unwrap_failed", at: d.clock.now(), kekId: record.kekId, trigger: d.trigger, reason: r.check }).catch(() => undefined);
    }
    throw r;
  };
  let current: string;
  try {
    current = d.provider.currentKekId();
  } catch (e) {
    if (e instanceof KeyFileError) return fail(keyFileRefusal(e), false);
    throw e;
  }
  if (current !== record.kekId) return fail(kekMismatchRefusal(d.kekFile), false);
  // An org key with no org row yet: setup was interrupted between its halves. The KCV is never checked against the keyring's own org ID.
  if (orgId === null) return { kind: "pending" };
  if (record.orgId !== orgId) return fail(orgMismatchRefusal(), false);
  let orgKey: KeyObject;
  try {
    orgKey = d.provider.unwrap(record.kekId, record.kekVersion, record.wrapped, { orgId, orgKeyVersion: record.version });
  } catch (e) {
    if (e instanceof KeyFileError) return fail(keyFileRefusal(e), false);
    if (e instanceof KekIdMismatch) return fail(kekMismatchRefusal(d.kekFile), false);
    if (e instanceof CryptoError) return fail(keyCheckRefusal(d.kekFile), true);
    throw e;
  }
  const kcv = computeKcv(orgKey, orgId);
  if (kcv.length !== record.kcv.length || !timingSafeEqual(kcv, record.kcv)) return fail(keyCheckRefusal(d.kekFile), true);
  await d.ring.log({ event: "unwrap", at: d.clock.now(), keyId: `ok_${record.orgId}_${record.version}`, kekId: record.kekId, orgId: record.orgId, trigger: d.trigger });
  return { kind: "ready", orgKey, record };
}

export interface KeyServiceDeps {
  clock: Clock;
  provider: KeyProvider;
  kekFile: string;
  log: (msg: string) => void;
  /** The running server's keyring connection (the app role in a full deployment). */
  ring: KeyringStore;
  /** Reads the org ID from the item store; null when setup has not created the org row. Used by the pickup path only. */
  readOrgId: () => Promise<string | null>;
  close?: () => Promise<void>;
  /**
   * Milliseconds on a monotonic clock, which a step of the wall clock does not move (REQ-CRYPT-034). Injectable so a test can drive the two clocks
   * apart; the default is `performance.now`.
   */
  monotonicMs?: () => number;
}

/** The person record subkey: HKDF(person key, "witan/v1/person-record") (REQ-CRYPT-111 item 1). A pure function of the person key. */
export function personRecordKey(personKey: KeyObject): KeyObject {
  return deriveKey(personKey, info("witan/v1/person-record"));
}

/** Holds the unwrapped org key as an opaque key object in memory only, and re-checks it every 15 minutes (REQ-CRYPT-034, 120 item 7). */
export class KeyService {
  private orgKey: KeyObject | undefined;
  private record: OrgKeyRecord | undefined;
  private orgId: string | null = null;
  private lastOkMs: number | undefined;
  private nextAttemptMs = 0;
  /** The same two moments on the monotonic clock, and the earliest next try after a failed one (so an expired key is not retried on every tick). */
  private lastOkMono: number | undefined;
  private nextAttemptMono = 0;
  private retryNotBeforeMono = 0;
  private hooksFailed = false;
  /** The `audit_epochs` rows as last read, or undefined before the first read. */
  private auditEpochRows: readonly AuditEpochRow[] | undefined;
  private readonly readyHooks: Array<() => Promise<void> | void> = [];

  constructor(private readonly d: KeyServiceDeps) {}

  private mono(): number {
    return (this.d.monotonicMs ?? (() => performance.now()))();
  }

  /** Records a successful unwrap on both clocks. */
  private markUnwrapped(): void {
    this.lastOkMs = this.d.clock.now().getTime();
    this.nextAttemptMs = this.lastOkMs + REFRESH_EVERY_MS;
    this.lastOkMono = this.mono();
    this.nextAttemptMono = this.lastOkMono + REFRESH_EVERY_MS;
    this.retryNotBeforeMono = 0;
  }

  /** Runs once after an unlock, at startup or at pickup: the signing key is created here (Task 2). */
  onReady(hook: () => Promise<void> | void): void {
    this.readyHooks.push(hook);
  }

  adopt(ev: Evaluation, orgId: string | null): void {
    this.orgId = orgId;
    if (ev.kind === "ready") {
      this.orgKey = ev.orgKey;
      this.record = ev.record;
      this.markUnwrapped();
    }
  }

  /** Waiting for setup: no item request is served, `/healthz` stays healthy so `compose up --wait` and the smoke test do not hang. */
  setupPending(): boolean {
    return this.orgKey === undefined && this.lastOkMs === undefined;
  }

  /**
   * Computed from the clocks on every request, not only from the timer (REQ-CRYPT-034). The age of the last unwrap is measured twice. On the injected
   * wall clock it must be within the bound and not negative: a last unwrap that lies after "now" (the clock went back) gives no age to measure, so
   * the key counts as unchecked until the next unwrap (TC-CRYPT-008). On the monotonic clock, which a step of the wall clock does not move, it must
   * be within the bound too: a wall clock stepped back or corrected cannot bring an expired key back, or extend a young one.
   */
  serving(): boolean {
    if (this.lastOkMs === undefined || this.lastOkMono === undefined) return false;
    const age = this.d.clock.now().getTime() - this.lastOkMs;
    return age >= 0 && age <= REFRESH_MS && this.mono() - this.lastOkMono <= REFRESH_MS;
  }

  healthy(): boolean {
    return this.setupPending() || this.serving();
  }

  get currentOrgId(): string {
    if (!this.orgId) throw new KeyServiceUnavailable();
    return this.orgId;
  }

  get orgKeyVersion(): number {
    if (!this.record) throw new KeyServiceUnavailable();
    return this.record.version;
  }

  private key(label: string, ...parts: Array<string | number>): KeyObject {
    if (!this.serving() || !this.orgKey || !this.orgId) throw new KeyServiceUnavailable();
    return deriveKey(this.orgKey, info(label, ...parts));
  }

  // Every derivation takes its version, epoch or day as a parameter; none assumes epoch 1 (REQ-CRYPT-042).
  personKeyWrappingKey(orgKeyVersion = this.orgKeyVersion): KeyObject {
    return this.key("witan/v1/person-kw", this.currentOrgId, orgKeyVersion);
  }
  sharedKey(epoch: number): KeyObject {
    return this.key("witan/v1/shared", this.currentOrgId, epoch);
  }
  signingKeyWrappingKey(orgKeyVersion = this.orgKeyVersion): KeyObject {
    return this.key("witan/v1/signing-kw", this.currentOrgId, orgKeyVersion);
  }
  scopeMetadataKey(orgKeyVersion = this.orgKeyVersion): KeyObject {
    return this.key("witan/v1/scope-meta", this.currentOrgId, orgKeyVersion);
  }
  /** The key of the built-in name lookup entries and the counters of unknown names (REQ-CRYPT-111 items 2 and 3): HKDF(org key, "witan/v1/lookup" || org ID || version). */
  lookupKey(orgKeyVersion = this.orgKeyVersion): KeyObject {
    return this.key("witan/v1/lookup", this.currentOrgId, orgKeyVersion);
  }
  /**
   * The built-in lookup entry of an account name (REQ-CRYPT-111 item 2): HMAC-SHA-256 under the lookup key over `lp("witan/v1/builtin-name") || lp(N)`,
   * its full 32 bytes, with N the key form of the name (REQ-PRIN-027). It finds an account at sign-in and is the uniqueness rule for names. Never an
   * identifier, a counter key, a log field or an audit field.
   */
  builtinNameMac(keyForm: string): Buffer {
    return createHmac("sha256", this.lookupKey()).update(lp("witan/v1/builtin-name")).update(lp(keyForm)).digest();
  }
  /**
   * The built-in lookup entry of a WebAuthn credential (REQ-CRYPT-111 item 2, REQ-CRYPT-121): over `lp("witan/v1/builtin-cred") || lp(C)` with C the raw
   * credential ID bytes, never a text form of them; the full 32 bytes. Called only through `credentialMac` (accounts/credential-mac.ts), which decodes
   * the ID strictly first; a scan test pins that.
   */
  builtinCredMac(credentialId: Buffer): Buffer {
    if (!Buffer.isBuffer(credentialId) || credentialId.length === 0) throw new TypeError("a credential ID is at least one byte");
    return createHmac("sha256", this.lookupKey()).update(lp("witan/v1/builtin-cred")).update(lp(credentialId)).digest();
  }
  /** The counter key of a name that leads to no account (REQ-CRYPT-111 item 3): its own label, so no counter row joins to an entry (hex, 32 bytes). */
  guardMac(keyForm: string): string {
    return createHmac("sha256", this.lookupKey()).update(lp("witan/v1/builtin-name-guard")).update(lp(keyForm)).digest("hex");
  }
  /** The setup counter key of a name that leads to no account (REQ-CRYPT-111 item 3, #316): a label of its own, apart from its password counter (hex). */
  setupGuardMac(keyForm: string): string {
    return createHmac("sha256", this.lookupKey()).update(lp("witan/v1/builtin-setup-guard")).update(lp(keyForm)).digest("hex");
  }
  /** The key of the tags in the file copy of the erasure log (REQ-CRYPT-132 item 2). */
  erasureLogKey(): KeyObject {
    if (!this.serving() || !this.orgKey) throw new KeyServiceUnavailable();
    return erasureLogKey(this.orgKey, this.currentOrgId, this.orgKeyVersion);
  }
  paginationKey(day: number): KeyObject {
    return this.key("witan/v1/page", this.currentOrgId, day);
  }


  /** Sets the audit epoch rows read from the keyring (unlock, pickup and every refresh). */
  adoptAuditEpochs(rows: readonly AuditEpochRow[]): void {
    this.auditEpochRows = rows;
  }

  private async loadAuditEpochs(): Promise<void> {
    try {
      this.adoptAuditEpochs(await this.d.ring.auditEpochs());
    } catch {
      // A failed read keeps the rows held; with none held, `auditEpoch()` refuses.
    }
  }

  /**
   * The current audit epoch: the one `audit_epochs` row whose org key version is the current org key version. None, or more than one, refuses; the
   * highest epoch is never taken (Cass N6).
   */
  auditEpoch(): number {
    if (!this.record || !this.auditEpochRows) throw new AuditUnavailable("audit_epoch");
    const rows = this.auditEpochRows.filter((r) => r.orgKeyVersion === this.record?.version);
    if (rows.length !== 1) throw new AuditUnavailable("audit_epoch");
    return (rows[0] as AuditEpochRow).epoch;
  }

  private auditKeys(epoch: number): ReturnType<typeof deriveAuditKeys> {
    // Only the current epoch is derived: the archive of earlier epochs belongs to org key rotation, which is not built.
    if (epoch !== this.auditEpoch()) throw new UnknownAuditEpoch();
    if (!this.serving() || !this.orgKey || !this.orgId) throw new KeyServiceUnavailable();
    return deriveAuditKeys(this.orgKey, this.orgId, epoch);
  }
  /** The audit MAC subkey: the chain, the chain floor tag and the start marker tag use only this key (REQ-CRYPT-071). */
  auditMacKey(epoch: number): KeyObject {
    return this.auditKeys(epoch).macKey;
  }
  /** The audit seal subkey: used only for the sealed detail of a record. */
  auditSealKey(epoch: number): KeyObject {
    return this.auditKeys(epoch).sealKey;
  }

  /** Runs due work on the injected clock: the pickup while setup is pending, and the 15-minute re-check of the key. */
  async tick(): Promise<void> {
    const now = this.d.clock.now().getTime();
    if (this.setupPending()) {
      await this.pickup();
      return;
    }
    if (this.hooksFailed) await this.runReadyHooks();
    // Due on the wall clock or on the monotonic one (a wall clock stepped back or standing still must not postpone it), and at once when either age
    // has put the cached key out of its bound: a clock that went back leaves the last unwrap in its future, and a wall clock stepped far ahead leaves
    // it far in the past. After a failed try the next one waits a minute, so an expired key does not hit the provider on every tick.
    const mono = this.mono();
    if (now >= this.nextAttemptMs || mono >= this.nextAttemptMono || (!this.serving() && mono >= this.retryNotBeforeMono)) await this.refresh();
  }

  /**
   * Runs the ready hooks (the signing key is loaded or created in one). A hook that fails is logged, by a fixed text only, and run again by the next
   * tick, because the key is already adopted by then and nothing else would ever bring the hook back.
   */
  private async runReadyHooks(): Promise<void> {
    this.hooksFailed = false;
    for (const h of this.readyHooks) {
      try {
        await h();
      } catch {
        this.hooksFailed = true;
        this.d.log("a start-up step after the key was unlocked failed; it is retried every 30 seconds");
        return;
      }
    }
  }

  private async pickup(): Promise<void> {
    let orgId: string | null;
    let rec: OrgKeyRecord | null;
    try {
      orgId = await this.d.readOrgId();
      rec = await this.d.ring.getOrgKey();
    } catch {
      return;
    }
    if (!rec) return; // The pickup path never creates an org key.
    try {
      const ev = await checkRecord({ ...this.d, trigger: "pickup" }, rec, orgId);
      this.adopt(ev, orgId);
      if (ev.kind === "ready") {
        await this.loadAuditEpochs();
        await this.runReadyHooks();
      }
    } catch (e) {
      if (!(e instanceof StartupRefusal)) return;
      this.d.log(e.message.split("\n")[0] ?? "key check failed");
    }
  }

  /** The periodic unwrap, with the checks of REQ-CRYPT-120 items 1 to 3 and 6. A failure keeps the cached key until 15 minutes after the last success. */
  async refresh(): Promise<void> {
    const now = this.d.clock.now().getTime();
    try {
      const rec = await this.d.ring.getOrgKey();
      if (!rec) throw new StartupRefusal("no_record", "the org key record is gone");
      const ev = await checkRecord({ ...this.d, trigger: "periodic" }, rec, this.orgId);
      if (ev.kind === "ready") {
        this.markUnwrapped();
        await this.loadAuditEpochs();
        return;
      }
      throw new StartupRefusal("pending", "unexpected pending state");
    } catch (e) {
      this.nextAttemptMs = now + RETRY_AFTER_FAILURE_MS;
      this.nextAttemptMono = this.mono() + RETRY_AFTER_FAILURE_MS;
      this.retryNotBeforeMono = this.nextAttemptMono;
      if (e instanceof StartupRefusal) this.d.log(e.message.split("\n")[0] ?? "key refresh failed");
      else this.d.log("key refresh failed: the keyring or the key provider did not answer");
    }
  }

  async close(): Promise<void> {
    await this.d.close?.();
  }
}

export interface UnlockOptions {
  /** First-run setup only: the org ID the item store will hold once setup commits, so the service serves before the org row exists. */
  assumeOrgId?: string;
  log?: (msg: string) => void;
  provider?: KeyProvider;
}

/** The sealed-row check for the "never create an org key over existing data" rule. Runs on the owner connection, so RLS cannot hide rows. */
export async function sealedRowsExist(item: { query(text: string): Promise<{ rows: Record<string, unknown>[]; rowCount: number | null }> }): Promise<boolean> {
  const { rows } = await item.query("select to_regclass('public.item_versions')::text as t");
  if (rows[0]?.["t"]) {
    const r = await item.query("select 1 from item_versions limit 1");
    if ((r.rowCount ?? 0) > 0) return true;
  }
  return false;
}


type Q = { query(text: string): Promise<{ rows: Record<string, unknown>[]; rowCount: number | null }> };

/** Whether the table exists and holds a row. Runs on the owner connection, so row-level security cannot hide rows (REQ-CRYPT-120 item 4: the whole store). */
async function tableHoldsRow(db: Q, table: string): Promise<boolean> {
  const { rows } = await db.query(`select to_regclass('public.${table}')::text as t`);
  if (!rows[0]?.["t"]) return false;
  return ((await db.query(`select 1 from ${table} limit 1`)).rowCount ?? 0) > 0;
}

/** The content-free integrity alert of a lost keyring (kind `keyring`, no subject), written at start-up on the owner connection (REQ-CRYPT-130). */
async function alertKeyringLost(db: pg.Client, at: Date): Promise<void> {
  await writeAlertNow(db, { kind: "keyring", subject: { type: "none" } }, at);
}

/**
 * The item store holds data a lost keyring would orphan (REQ-CRYPT-120 item 4, fix round 1 item 6): any sealed version, any audit record, any user and
 * any organisation record. With no org key in the keyring, the server and setup refuse, and name a restore; neither creates a key.
 */
export async function itemStoreHoldsData(db: Q): Promise<boolean> {
  for (const t of ["item_versions", "audit_records", "users", "org"]) if (await tableHoldsRow(db, t)) return true;
  return false;
}

/** Any account of any kind (user, agent or a person row nobody can sign in as), in the whole store: first-run setup may resume only with none (OI-35). */
export async function accountExists(db: Q): Promise<boolean> {
  for (const t of ["users", "agents", "persons"]) if (await tableHoldsRow(db, t)) return true;
  return false;
}

/** What the setup, restore and verify commands need of the keys without a running server: the audit keys of the current epoch. */
export interface OwnerAuditKeys {
  orgId: string;
  epoch: number;
  macKey: KeyObject;
  sealKey: KeyObject;
  /** The current org key version, and its key for the tags of the erasure log's copy (REQ-CRYPT-132). */
  orgKeyVersion: number;
  erasureLogKey: KeyObject;
}

/**
 * Unwraps the org key as the CLI does (owner keyring credentials, the key file) and derives the audit keys of the current epoch. Works without an
 * org row in the item store (the keyring's own org ID is used), so `witan audit finish-setup` can finish a setup that stopped between its halves.
 * Returns null when the keyring holds no org key. Throws a `StartupRefusal` for a failed key check; never creates anything.
 */
export async function ownerAuditKeys(cfg: Config, clock: Clock, opts: { log?: (m: string) => void; provider?: KeyProvider } = {}): Promise<OwnerAuditKeys | null> {
  const log = opts.log ?? ((m: string) => console.log(m));
  const ring = await createKeyringOwner(cfg);
  try {
    const record = await ring.getOrgKey();
    if (record === null) return null;
    const provider = opts.provider ?? new LocalKeyProvider(cfg.kekFile, (m) => log(m));
    const ev = await checkRecord({ provider, ring, clock, kekFile: cfg.kekFile, trigger: "cli" }, record, record.orgId);
    if (ev.kind !== "ready") return null;
    const rows = (await ring.auditEpochs()).filter((r) => r.orgKeyVersion === record.version);
    if (rows.length !== 1) throw new AuditUnavailable("audit_epoch");
    const epoch = (rows[0] as AuditEpochRow).epoch;
    const { macKey, sealKey } = deriveAuditKeys(ev.orgKey, record.orgId, epoch);
    return { orgId: record.orgId, epoch, macKey, sealKey, orgKeyVersion: record.version, erasureLogKey: erasureLogKey(ev.orgKey, record.orgId, record.version) };
  } finally {
    await ring.close();
  }
}

/**
 * Startup order step "unlock keys" (Task 1): REQ-CRYPT-120. Every query here runs on owner connections that are closed before it returns.
 * Throws a `StartupRefusal` on any failed check.
 */
export async function unlockKeys(cfg: Config, clock: Clock, opts: UnlockOptions = {}): Promise<KeyService> {
  const log = opts.log ?? ((m: string) => console.log(m));
  const provider = opts.provider ?? new LocalKeyProvider(cfg.kekFile, (m) => log(m));
  const item = new pg.Client({ connectionString: cfg.databaseUrl });
  await item.connect();
  const ownerRing = await createKeyringOwner(cfg);
  try {
    const orgRow = await item.query<{ org_id: string }>("select org_id from org");
    const orgId = orgRow.rows[0]?.org_id ?? opts.assumeOrgId ?? null;
    const record = await ownerRing.getOrgKey();
    const common = { provider, ring: ownerRing, clock, kekFile: cfg.kekFile };
    if (record === null) {
      if ((await itemStoreHoldsData(item)) || (await ownerRing.otherKeysExist())) {
        await alertKeyringLost(item, clock.now()).catch(() => undefined);
        throw keyringLostRefusal();
      }
      // No org key and no data at all: setup has not run. The server never creates an org key (REQ-AUD-025, call 10); `witan setup` does, and the
      // pickup path adopts it.
      return makeService(runtimeConfig(cfg), clock, provider, log, { kind: "pending" }, orgId);
    }
    const ev = await checkRecord({ ...common, trigger: "startup" }, record, orgId);
    const service = makeService(runtimeConfig(cfg), clock, provider, log, ev, orgId);
    if (ev.kind === "ready") service.adoptAuditEpochs(await ownerRing.auditEpochs());
    return service;
  } finally {
    await item.end().catch(() => undefined);
    await ownerRing.close();
  }
}

function makeService(cfg: Config, clock: Clock, provider: KeyProvider, log: (m: string) => void, ev: Evaluation, orgId: string | null): KeyService {
  const ring = createKeyringStore(cfg);
  const itemPool = new pg.Pool({ connectionString: cfg.databaseUrl, max: 1, connectionTimeoutMillis: 2000 });
  surviveLostConnections(itemPool);
  const ks = new KeyService({
    clock,
    provider,
    kekFile: cfg.kekFile,
    log,
    ring,
    readOrgId: async () => (await itemPool.query<{ org_id: string }>("select org_id from org")).rows[0]?.org_id ?? null,
    close: async () => {
      await ring.close();
      await itemPool.end().catch(() => undefined);
    },
  });
  ks.adopt(ev, orgId);
  return ks;
}

