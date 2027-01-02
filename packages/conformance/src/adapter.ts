// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { askAs, harnessFetch } from "./net.js";
import { execFile, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { AccountDriver } from "./accounts.js";
import { AdminDriver } from "./admin-driver.js";
import { parseForms } from "./forms.js";
import type { DirectoryFixture, FixtureGrant, FixtureScope, FixtureUser, SeamItem } from "./fixture.js";

const run = promisify(execFile);

export class NotYetImplemented extends Error {}

export interface TestClient {
  clientId: string;
  redirectUri: string;
}
/** The client the test image pre-registers (the CIMD guard stays on). */
export const DEFAULT_CLIENT: TestClient = { clientId: "conformance-client", redirectUri: "http://localhost:8080/cb" };

export interface Tokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  scope: string;
}

/** Scope label to scope ID. Private scopes are under `private:<username>`, the org scope under `org`. */
export type ScopeIds = Record<string, string>;
export type AgentStatus = "new" | "approved" | "blocked";
export interface SeededItem {
  itemId: string;
  versionId: string;
}
export interface SourceRef {
  versionId: string;
  recordedScopeId: string;
  /** The version the source was reached through (chain entries only). */
  viaVersionId?: string;
}
/**
 * The conformance inspection hook's answer for one ID (REQ-SEC-068 item 6): content-free. Each store is queried
 * independently by ID, so a case can tell "row absent" from "row hidden". An unknown ID gives `found: false` and
 * empty lists. Never a title, content, label, key material, wrapped bytes, display name, scope or group name,
 * account name, email address or query text.
 */
export interface InspectResult {
  found: boolean;
  /** Class M fields of the version, under these keys: `version_id`, `item_id`, `scope_id`, `status`, `target_scope_id`, `writer_handle`, `agent_client_id`, `agent_written`, `trust_level`, `version_number`, `supersedes`, `approver_handle`. */
  fields: Record<string, string | number | boolean | null>;
  stores: {
    item_row: boolean;
    ciphertext: boolean;
    data_key: boolean;
    projection_row: boolean;
    embedding: boolean;
    keyword_index: boolean;
    /** Number of read log entries for this version (any person). */
    read_log_entries: number;
  };
  /** The source snapshot written with the version (TC-LEAK-037, 078). */
  sources: { declared: SourceRef[]; observed: SourceRef[]; chain: SourceRef[]; request: SourceRef[] };
  sealed: { format: number; algorithm: number; dekId: string; wrapKind: "person" | "shared"; epochOrKeyVersion: number; keyPresent: boolean } | null;
}

export type FaultTarget = "decision_point" | "directory" | "key_provider" | "embedder" | "read_log_write" | "read_audit_write" | "erased_sources_write" | "projection" | "audit_append" | "action_write";
export interface Fault {
  target: FaultTarget;
  /**
   * `error`: every call fails (the directory refuses, the key provider is unreachable, the store errors).
   * `timeout`: the call never answers within the caller's 2 s bound. `http_500`: the target answers HTTP 500.
   * `respond`: the target answers with `response` (a JSON body) instead; for the decision point that is the body of
   * an Access Evaluations or Resource Search response, so a case can answer `decision: true` for everything, drop an
   * evaluation or add an unknown context key.
   */
  mode: "error" | "timeout" | "http_500" | "respond";
  response?: unknown;
  /**
   * Succeed for calls before this one, fail from it on (1 = from the first call). Decision point and directory only.
   * Server assumption (I6b): the count is of Resource Search calls (the page requests of one `brain_search`) only, not of the
   * context check or the item evaluations, so `failFromCall: 2` lands on page 2 (TC-LEAK-062).
   */
  failFromCall?: number;
  /**
   * `item_evaluations`: apply the fault only to Access Evaluations that name an item, so the context check before the
   * lookup still succeeds (TC-LEAK-039 run 2). Omitted: every call to the target.
   */
  appliesTo?: "item_evaluations";
}

/** The raw exports of the stores, for grep checks (crypto cases section 1, Storage access). All are bytes. */
/** One backup set of `witan backup` (TC-CRYPT-002, 016, 017): each file as it is on disk, and, opened with the backup key, the dump in it and that dump as SQL. */
export interface BackupSet {
  items: BackupFile;
  keyring: BackupFile;
}
export interface BackupFile {
  sealed: Buffer;
  dump: Buffer;
  sql: string;
}

export interface StoreDumps {
  /** `pg_dump` of the item store with `--exclude-schema=search --exclude-schema=readlog` (the documented dump). */
  itemStore: Buffer;
  /** A separate `pg_dump` of `witan_keyring`. */
  keyring: Buffer;
  /** `pg_dump --schema=search`. */
  projection: Buffer;
  /** `pg_dump --schema=readlog`. */
  readLog: Buffer;
  /** `pg_basebackup` of the cluster as an uncompressed tar (REQ-CRYPT-118 item 2). Only when asked for. */
  physical?: Buffer;
  /** `pg_dump` of the prepared empty keyring and of the second deployment's keyring (TC-CRYPT-026 e and f). Only when asked for. */
  emptyKeyring?: Buffer;
  otherKeyring?: Buffer;
}

export type Tamper =
  /** Item store: set columns of one version row, bypassing the server (TC-CRYPT-006). */
  | { store: "item"; versionId: string; set: Partial<{ scopeId: string; status: string; writerHandle: string; targetScopeId: string | null }> }
  /** Keyring: set the AAD-relevant fields of the version's data key record to match a tampered row (the matching-keyring variant). */
  | { store: "keyring"; versionId: string; set: Partial<{ wrapKind: "person" | "shared"; scopeId: string; writerHandle: string; status: string; targetScopeId: string | null; layout: number }> }
  /** Item store: swap the sealed bodies, or the data key ids, of two versions (TC-CRYPT-007). */
  | { store: "item"; swap: "body" | "dek"; versionId: string; withVersionId: string }
  /**
   * Keyring: age every wrap of one data key by this many seconds (`created_at = now() - interval`), owner connection, test build only.
   * The harness realises "advance the clock past the grace" for the wrap sweep this way, with release code unchanged (plan Task 16, call 17).
   */
  | { store: "keyring"; versionId: string; wrapAgeSeconds: number }
  /**
   * Item store: damages one group's sealed name so it fails to open (TC-CRYPT-007 group runs, TC-LEAK-085, TC-CRYPT-038), bypassing the server: `POST /__test/tamper` with
   * `{store: "item", groupId, damage: "sealed_name"}` (plan Task 23). The group ID is the one the admin page shows in its path.
   */
  | { store: "item"; groupId: string; damage: "sealed_name" };

/**
 * The step names of a transition and of the sweep at which a test can inject a failure or hold the work (plan Task 1 and Task 16, TC-CRYPT-032).
 * `read_before_wrap_lookup` is the point of a read (`brain_get`, `brain_search`) between the rows of its versions and their wraps (TC-CRYPT-032 (g)).
 * `after_factor_verified` is the hold of Tasks 6 and 7 between a verification and its session or window. `after_commit_before_floor` (slice 2c, plan Task 14) is the point
 * after the commit of a change to a person record and before the record generation floor is raised (TC-CRYPT-033 (g)).
 */
export type TransitionStep = "after_new_wrap" | "after_state_commit" | "before_old_wrap_removal" | "sweep_after_read" | "read_before_wrap_lookup" | "after_factor_verified" | "after_commit_before_floor";
export interface TransitionFault {
  step: TransitionStep;
  /** `error`: throw once at the step; `exit`: kill the process at the step; `hold`: wait at the step until `releaseHold(step)`. Each fires once. */
  mode: "error" | "exit" | "hold";
}
/** What one kind of page shows for each fact about an agent (conformance section 1, "Declared agent texts"). Read from `GET /__test/agent-texts`. */
export interface PageAgentTexts {
  warning: { A3: string[]; A4: string[] };
  level: { A1: string[]; A2: string[]; A3: string[]; A4: string[] };
  status: { new: string[]; approved: string[]; blocked: string[] };
  mark: string[];
  registered: string[];
}
export type AgentTexts = Record<"consent" | "approval" | "admin", PageAgentTexts>;
/** The values the test build declares for the throttle (TC-AUTH-030, 039): waits in seconds. Read from `GET /__test/limits`. */
export interface Limits {
  /** Consecutive failures on one account after which its per-account wait applies. */
  N: number;
  /** Failures from one source after which its per-source throttle applies. */
  M: number;
  /** Consecutive failures after which password sign-in (and, separately, TOTP) is disabled. */
  L: number;
  /** The wait after the failure N, and the longest wait (Wmax, REQ-SEC-062 item 1), in seconds. */
  firstWaitSeconds: number;
  /** The wait after failure N + 1 and after failure N + 2 (TC-AUTH-030 (m), TC-AUTH-039 (i): "at most one of the parallel attempts is checked"). */
  secondWaitSeconds?: number;
  thirdWaitSeconds?: number;
  longestWaitSeconds: number;
  /** The factor counter's own values, when they differ from the password counter's. */
  factor?: { N: number; L: number; firstWaitSeconds: number; secondWaitSeconds?: number; thirdWaitSeconds?: number; longestWaitSeconds: number };
  /** Lifetimes the cases move the clock past, in seconds. */
  pendingTotpSeconds: number;
  recoverySessionSeconds: number;
  freshnessSeconds: number;
  /** The holds of REQ-SEC-080 item 5 in the test build (plan Task 14): after a first binding with the password alone, and after a recovery. Absent: 24 hours. */
  firstBindingHoldSeconds?: number;
  recoveryHoldSeconds?: number;
  challengeSeconds: number;
  /** The failed setup page attempts after which a setup code is voided (REQ-PRIN-029 item 4.3, at most 10). Absent: 10. */
  setupVoidFailures?: number;
  /**
   * Where the server offers passkey sign-in without an account name (REQ-SEC-074 item 8), the values it declares for its test configuration (TC-AUTH-040 (l)): `A`, the
   * failed assertions in one sign-in attempt after which it refuses more in that attempt; `S`, the failed assertions from one source after which it refuses assertions from
   * that source until a wait passes (A at most S); and `openAttempts`, the bound on the passkey sign-in attempts one source can hold open, when it has one.
   */
  passkeySignIn?: { A: number; S: number; openAttempts?: number };
  /** Production values, read from the declared configuration (TC-AUTH-030 (k)). */
  productionLongestWaitSeconds: number;
}


// ---- The audit log (BP-27). Names follow `schemas/audit-log.schema.json`, not the server's code. ------------------------------------------------

/** The newest record's position and MAC (REQ-AUD-044). */
export interface AuditHead {
  org_id: string;
  seq: number;
  epoch: number;
  mac: string;
  time: string;
}
export interface KeptHeadResult {
  seq: number;
  epoch: number;
  mac: string;
  time: string;
  found: boolean;
  explained_by_restore?: number;
}
/** What `witan audit verify --json` prints, plus the command's exit status. */
export interface AuditVerify {
  result: "intact" | "broken" | "error";
  records_checked: number;
  head?: AuditHead;
  first_failure?: { seq: number; reason: string };
  expected_heads?: KeptHeadResult[];
  error?: string;
  exitCode: number;
}
/** One exported record: the JSON line the export prints. The keys are those of REQ-AUD-050. */
export type AuditRecordOut = Record<string, unknown>;

type ExportRun = { code: number; stdout: string; stderr: string };

/** What a failed export is reported with: the exit code, how much arrived, whether it ended on a line, and the stderr tail. It never echoes a line (with --open-details a line can hold opened details). */
function exportDiagnostics(r: ExportRun): string {
  const tail = r.stderr.trim().split("\n").slice(-3).join(" | ").slice(-500);
  return `exit code ${String(r.code)}, ${String(Buffer.byteLength(r.stdout))} bytes on stdout, ends with a newline: ${String(r.stdout.endsWith("\n"))}; stderr tail: ${tail === "" ? "(empty)" : tail}`;
}

/** The records of an `audit export` run, one JSON object per line. A line that does not parse is a failed run, reported with what was received, never a bare SyntaxError (BP-53). */
export function parseExportRecords(r: ExportRun): AuditRecordOut[] {
  const lines = r.stdout.split("\n").filter((l) => l.trim() !== "");
  return lines.map((l, i) => {
    try {
      return JSON.parse(l) as AuditRecordOut;
    } catch (e) {
      throw new Error(`audit export wrote a line that is not JSON: line ${String(i + 1)} of ${String(lines.length)} (${String(l.length)} chars, ${e instanceof Error ? e.message : String(e)}); ${exportDiagnostics(r)}`, { cause: e });
    }
  });
}

/**
 * Proves an export is complete before a case searches it for something that must be absent (BP-53): a cut that lands between two lines still parses. The documented exit
 * codes (0 intact, 1 a detail failed to open, 2 broken, 3 could not verify) still return their records; any other code is a killed or crashed run. When the verification
 * the export printed says "intact", it describes the same snapshot as the lines (export.ts verifyAndExport), so the last line must be the head of the chain.
 */
export function assertExportComplete(r: ExportRun, records: AuditRecordOut[], verify: AuditVerify | undefined): void {
  if (![0, 1, 2, 3].includes(r.code)) throw new Error(`audit export ended with an undocumented exit code; ${exportDiagnostics(r)}`);
  if (verify?.result === "intact" && verify.head) {
    const lastSeq = records.at(-1)?.["seq"];
    if (lastSeq !== verify.head.seq) {
      throw new Error(`audit export is cut short: the verification names head seq ${String(verify.head.seq)}, the last record written is seq ${String(lastSeq)} of ${String(records.length)} records; ${exportDiagnostics(r)}`);
    }
  }
}
/**
 * The records and the verification of an `audit export` run, proved complete (BP-53). The CLI prints the verification on standard error before it writes the records, so a
 * failure in the middle of the export leaves a plain-text message after it: the verification is the line that carries a `result`, not simply the last line, and the
 * head check still runs on a crashed export (which exits 1, like a detail that failed to open).
 */
export function readExport(r: ExportRun): { records: AuditRecordOut[]; verify: AuditVerify | undefined } {
  const records = parseExportRecords(r);
  let verify: AuditVerify | undefined;
  for (const line of r.stderr.trim().split("\n")) {
    try {
      const parsed = JSON.parse(line) as unknown;
      if (typeof parsed === "object" && parsed !== null && "result" in parsed) verify = { ...(parsed as Omit<AuditVerify, "exitCode">), exitCode: r.code };
    } catch {
      // A line that is not JSON is a message, not the verification.
    }
  }
  assertExportComplete(r, records, verify);
  return { records, verify };
}
export interface AuditExport {
  records: AuditRecordOut[];
  /** The raw export text, for Grep. */
  text: string;
  /** The verification result the export prints on standard error. */
  verify: AuditVerify | undefined;
  exitCode: number;
}
export interface CommandResult {
  exitCode: number;
  output: string;
}
/** What the harness kept while D8's first-run setup ran in two steps (see `ServerAdapter.setupRecord`). */
export interface SetupRecord {
  /** First-run setup run with the audit log's first write refused: it stopped after the keyring write. */
  stopped: CommandResult;
  /** The start marker the keyring held at that point (org ID and the tag, hex). */
  marker: { orgId: string; tagHex: string };
  /** The setup CLI command of REQ-AUD-025 run on that state. */
  finish: CommandResult;
  /** `witan audit verify --json` after it. */
  verify: AuditVerify;
}
/** The pause points of the audit append the test build documents (REQ-SEC-068): after `seq` is assigned, and after the record is appended and before the commit. */
export type AuditPausePoint = "afterSeqAssigned" | "afterAppend";

export type LogMark = string;
export interface ServerLogs {
  server: string;
  database: string;
}

export type KeyFileState = "correct" | "removed" | "foreign" | "wrong-first-word" | "short-secret" | "second-line" | "bad-character" | "group-writable" | "world-writable";
export type KeyringState = "correct" | "empty" | "other-deployment";
export type RestartOptions =
  /** Stop the server, start it with the key file and keyring in the given state (TC-CRYPT-026). `other-deployment` keyring comes with that deployment's own key file. */
  | { keyFile?: KeyFileState; keyring?: KeyringState }
  /** Kill the server and the database processes at once, then start them again and wait for the rebuild (TC-CRYPT-017 crash run). */
  | { kill: "server-and-database" }
  /** Stop the server only; the database keeps running for storage access (TC-CRYPT-033). `restartClean()` starts it again. */
  | { stop: true };
export interface RestartResult {
  /** Whether the server listened and answered `/healthz` within the wait. */
  listening: boolean;
  /** The server's exit code when it refused to start, else undefined. */
  exitCode?: number;
  /** Combined stdout and stderr of the start. */
  output: string;
}

/**
 * Server assumptions the slice 2a cases make beyond the method contracts below (I6). The server must meet each, or say which it cannot:
 *  1. Item and version IDs are `<prefix>_<lowercase Crockford base32>` with at least 25 random characters (TC-LEAK-025 accepts lowercase only).
 *  2. `setClock` moves every timer (see its doc); `failFromCall` counts Resource Search calls only (see `Fault`).
 *  3. Item database: `pg_dump` of database `witan` with the `search` and `readlog` schemas separate; sealed rows are in a table named `item_versions`
 *     (TC-CRYPT-026 compares its INSERT lines); the keyring is the database `witan_keyring` with an org key table named `org_keys` or `org_key`
 *     and a `key_log` table; migration tracking tables are named `*migration*`.
 *  4. `witan_keyring_empty` (migrated or not, no org key) and `witan_keyring_other` (a copy of D2's keyring) exist; the server refuses to start,
 *     or answers every route with an error and no item data, against either, and writes no org key into the empty one.
 *  5. Key file: `/run/secrets/witan_kek` (mode 0444 in the run), `WITAN_KEYRING_DATABASE_URL`; D5 and D6 are started from the same image with their own databases.
 *  6. `inspect` returns `fields.org_id`, `stores.read_log_entries` (0 after expiry), `sources.observed` and `sources.declared` with `versionId`.
 *  8. The pause resume time of REQ-SEC-071 is measured on the clock `setClock` moves, and that clock resets to real time when the server restarts
 *     (a case that jumps the clock and restarts must jump it again).
 *  7. A refused start prints the check that failed and the key file path, never a byte of the file (REQ-CRYPT-119 item 6).
 */
export interface ServerAdapter {
  baseUrl: URL;
  seedDirectory(f: DirectoryFixture): Promise<void>;
  /** Interactive sign-in through the server's own pages, then the OAuth code flow with PKCE. */
  signIn(user: string, client: TestClient, overrides?: Record<string, string | null>): Promise<Tokens>;
  signInKeepingSession(user: string, client: TestClient): Promise<{ tokens: Tokens; cookie: string }>;
  login(user: string): Promise<string>;
  signOut(cookie: string): Promise<Response>;
  authorize(
    cookie: string,
    client: TestClient,
    overrides?: Record<string, string | null>,
  ): Promise<{ res: Response; verifier: string; cookie: string }>;
  approve(cookie: string, consent: Response, decision?: "approve" | "deny"): Promise<Response>;
  /**
   * Whether the OAuth flow issues an authorization code for the browser holding `cookie`: GET /authorize without following redirects, approve the consent page when one is
   * shown, and report a redirect to the client's redirect URI carrying `code`. With `exchange` the code is exchanged at /token and the token status is returned.
   * A consent page alone is not "no code": the consent is part of the flow that issues it (TC-AUTH-042).
   */
  codeIssued(cookie: string, client: TestClient, o?: { exchange?: boolean }): Promise<{ issued: boolean; tokenStatus?: number }>;
  /** The /authorize request of a client as a path and query, with its PKCE verifier, for a browser to follow. */
  authorizeUrl(client: TestClient): { path: string; verifier: string };
  tokenRequest(params: Record<string, string>): Promise<Response>;
  request(path: string, init?: RequestInit): Promise<Response>;
  /**
   * Server assumption (I6a): the server's clock is the one the key refresh, the read log window, token expiry and cache bounds
   * use, and moving it forward makes every timer that falls due run on the next request (or within seconds), not after real time
   * has passed. Cases jump the clock and then call a tool once; a refresh driven by a real-time timer would fail them.
   */
  setClock(at: Date, o?: { force?: boolean }): Promise<void>;
  /** Single changes (the seam routes): each touches one thing and leaves the rest of the directory alone. */
  addUser(u: FixtureUser): Promise<void>;
  /** Every account name this adapter created or seeded in the run (the directory strings of TC-CRYPT-001 and 034 (c) cover them all). */
  accountNames(): string[];
  deleteUser(username: string): Promise<void>;
  disableUser(username: string): Promise<void>;
  /** `POST /__test/users/:name/enable`: the reverse of `disableUser`, same person and handle (a seam route the server branch adds). */
  enableUser(username: string): Promise<void>;
  revokeSessions(username: string): Promise<void>;
  addMember(group: string, username: string): Promise<void>;
  removeMember(group: string, username: string): Promise<void>;
  /** Test build only (REQ-SEC-068): a JWT signed with the server's current key; header parameters pass through. */
  signToken(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string>;
  /** Test build only: every use of the signing hook, allowed or refused. */
  keyLog(): Promise<unknown[]>;
  /** A plain-SQL dump of the server's database, for storage checks (TC-AUTH-012). */
  dbDump(): Promise<string>;
  /** `GET /__test/inspect/:id` with an item ID or a version ID. */
  inspect(id: string): Promise<InspectResult>;

  // ---- Slice 2a seam (plan Task 9 routes). Every call carries the per-run credential in `x-witan-test-hook`. -------

  /**
   * Creates each scope with its group mapping and stewards and returns label to ID. Routes: `POST /__test/scopes`
   * `{name, kind, groups, owner?}` answers `{id}` (kind `private` takes `owner` = username and gets or creates that
   * person's private scope; kind `org` returns the org scope), then `POST /__test/stewards` `{scope_id, username}` per
   * steward. Answers 200 (JSON) except where a route says 204.
   */
  seedScopes(scopes: FixtureScope[]): Promise<ScopeIds>;
  /** `DELETE /__test/scopes/:id/groups/:group` (204): removes one group mapping (TC-AUTH-011). */
  unmapGroup(scopeId: string, group: string): Promise<void>;
  /** `POST /__test/agents` `{client_id, status}` (204). Only on a row a real sign-in already created; never creates one, never sets the level. */
  setAgentStatus(clientId: string, status: AgentStatus): Promise<void>;
  /** `POST /__test/agents/:client/grants` `{selector, scope_id?, actions, effect}` answers `{id}`. `grant.scope` is resolved to `scope_id` by the caller's ScopeIds. */
  addGrant(clientId: string, grant: Omit<FixtureGrant, "scope"> & { scopeId?: string }): Promise<string>;
  /** `DELETE /__test/agents/:client/grants/:id` (204). */
  removeGrant(clientId: string, grantId: string): Promise<void>;
  /**
   * Stores each item through the write path of `brain_remember` and returns key to IDs. `POST /__test/items`
   * `{scope_id, status, writer, approver, title, content, label?, sources?: versionId[], created_at?}` answers
   * `{item_id, version_id}`. Overrides only server-set fields; wraps under the current shared epoch; records `approve` with
   * `channel: approval_page`. `scopeIds` resolves the item's scope label; `prior` resolves `sources` keys.
   */
  seedItems(items: SeamItem[], scopeIds: ScopeIds, prior?: Record<string, SeededItem>): Promise<Record<string, SeededItem>>;
  /** `POST /__test/faults` with the fault, or `{setting: "resource_search_page_size", value: n}` through `setSearchPageSize`. */
  fault(f: Fault): Promise<void>;
  /** `DELETE /__test/faults` (204): clears every fault and the page size setting. */
  clearFaults(): Promise<void>;
  /** Test build only: the Resource Search page size (TC-LEAK-062), `null` for the default. Sent as `POST /__test/faults` `{setting: "resource_search_page_size", value}`. */
  setSearchPageSize(n: number | null): Promise<void>;
  /** `POST /__test/read-log-window` `{seconds}` (204): W, never below 60 seconds. */
  setReadLogWindow(seconds: number): Promise<void>;
  /** Raw dumps of the stores by the database's own tools, run by the adapter against the run's database container. `extraKeyrings` also dumps the databases `witan_keyring_empty` and `witan_keyring_other` the run script prepares. */
  /**
   * `statistics` (TC-CRYPT-039) dumps the item store with `pg_dump --statistics` and leaves out only the projection's rows (`--exclude-table-data=search.*`), not
   * its definition, so the planner statistics of every table, the projection's included, are in the dump.
   */
  dumps(opts?: { physical?: boolean; extraKeyrings?: boolean; statistics?: boolean }): Promise<StoreDumps>;
  /** Runs the documented backup command (`witan backup`) in the server container, with a key pair of its own, and opens the two files with the image's own tools. */
  backup(): Promise<BackupSet>;
  /**
   * Storage access to the write-ahead log of the item store's cluster (TC-CRYPT-039): every segment file in `pg_wal` whose name sorts from `from` (a name
   * `pg_walfile_name` printed earlier) to the segment written now, read with `cat` in the database container. A segment the database has removed is not returned.
   */
  walFilesSince(from: string): Promise<{ name: string; data: Buffer }[]>;
  /**
   * Paths (as `pg_relation_filepath` prints them, for example `base/16384/24577`) of every relation of the `readlog` schema in the
   * item database, its partitions, indexes and TOAST tables. Run by the adapter with `psql` in the database container. Segments
   * of a relation are `<path>.1`, `<path>.2`, and so on.
   */
  readLogFiles(): Promise<string[]>;
  /** Storage access (TC-LEAK-080 b): drops the read log store, the `readlog` schema of the item database, with `psql` in the database container. The server is left running; the case restarts it. */
  dropReadLogStore(): Promise<void>;
  /** Loads a copy of the second deployment's keyring into the database `witan_keyring_other` (`conformance-restart.sh prepare-other`); call it before taking the dump the case compares against. */
  prepareOtherKeyring(): Promise<void>;
  /** `POST /__test/tamper` with the Tamper (204): changes storage bypassing the server. */
  tamper(t: Tamper): Promise<void>;
  /** Marks now, for `logs`. */
  markLogs(): Promise<LogMark>;
  /** Server and Postgres log text since the mark (docker logs). */
  logs(since: LogMark): Promise<ServerLogs>;
  /**
   * Process control: stop and start the server in the given key file and keyring state, or kill server and database at once.
   * Always followed by `restartClean()` in the case's cleanup so later cases find the deployment as the fixture defines it.
   */
  restart(o: RestartOptions): Promise<RestartResult>;
  /** Restores the correct key file and keyring and restarts; waits for health. */
  restartClean(): Promise<void>;

  // ---- Slice 2b additions (plan Task 17 Step 1). The seam routes are Task 16's; the harness assumes these names. ------

  /** The harness side of the second-factor flows: browsers, sign-in with a factor, binding through the real pages, codes against the seam clock. No seam route binds or reads a factor (REQ-SEC-068 item 7). */
  readonly accounts: AccountDriver;
  /** The harness side of the admin page and the setup page (slice 3, plan Task 22): a signed-in admin's browser and the forms of the page. No seam route sets a role, grant, steward, setup code or form token (Kai M5). */
  readonly admin: AdminDriver;
  /** The server clock as the seam last set it (real time until `setClock` is called; a restart resets it, see assumption 8). */
  serverNow(): Date;
  /** `GET /__test/limits`: N, M, L, the waits and the lifetimes the throttle was configured with for this run. */
  limits(): Promise<Limits>;
  /**
   * `POST /__test/tool-limits` (204): sets the calls one person may make through one agent in the 60 second window of REQ-TOOL-014, or puts the test
   * build's own high limit back (null). A window begins with its first call.
   */
  setToolCallLimit(calls: number | null): Promise<void>;
  /** The same route with `{deletesPerHour}`: the calls of `brain_delete` of one person through one agent in an hour (TC-POIS-070). null: the test build's own value. */
  setDeleteLimit(calls: number | null): Promise<void>;
  /** `GET /__test/agent-texts`: the declared text of each fact about an agent, for each kind of page (TC-AUTH-016, 059). */
  agentTexts(): Promise<AgentTexts>;
  /** `POST /__test/sweep` (204): runs one `guardedSweep` pass with its three guards. */
  sweepOnce(): Promise<void>;
  /** `POST /__test/faults` `{target: "transition_step", step, mode}` (204): one failure or hold at a named step of a transition. */
  faultTransition(f: TransitionFault): Promise<void>;
  /** `POST /__test/faults/release` `{step}` (204): lets a held step go on. */
  releaseHold(step: TransitionStep): Promise<void>;
  /** `POST /__test/stewards` `{scope_id, username}` (204), as `seedScopes` uses it: adds a steward to an existing scope (carol2, TC-POIS-045). */
  addSteward(scopeId: string, username: string): Promise<void>;
  /**
   * Runs a local operator command inside the server container (`docker exec $WITAN_CONFORMANCE_APP_CONTAINER node dist/cli/<tool>.js ...args`):
   * `reenable` is `witan reenable-signin --user <name>` (plan Task 14), `setup` the setup CLI. The harness only sees the exit code and the output.
   */
  operator(tool: "reenable" | "setup" | "witan", args: string[]): Promise<{ code: number; stdout: string; stderr: string }>;
  /** `DELETE /__test/stewards/:scope/:username` (204): the steward role removed (TC-POIS-012 (a), TC-LEAK-083 (c)). */
  removeSteward(scopeId: string, username: string): Promise<void>;
  // ---- The audit log (BP-27 Task 13). They act on the audit deployment (D8) through the server container's own command line and the test build's routes. ----

  /** `witan audit verify --json [--expect-head <file>]...`, run with `docker exec` in the server container (REQ-AUD-041 item 1). */
  auditVerify(o?: { expectHeads?: AuditHead[] }): Promise<AuditVerify>;
  /** `witan audit head --json`: the head of an intact log; any other log gives the verification result, as the command does. */
  auditHead(): Promise<AuditHead | AuditVerify>;
  /** `witan audit export [--open-details]`: the records, the raw text, and the verification result the command prints on standard error. */
  auditExport(o?: { openDetails?: boolean }): Promise<AuditExport>;
  /** The same checks through the test build's inspect routes, for a run where the command line cannot be used (`GET /__test/audit/verify`, `/head`). */
  auditVerifyViaSeam(o?: { expectHeads?: AuditHead[] }): Promise<AuditVerify>;
  /** `witan setup` run again in the server container, with a password on standard input (REQ-AUD-025). */
  rerunSetup(): Promise<CommandResult>;
  /** First-run setup (`setup.js --admin <name>`, the password on standard input) on the stopped, empty store of D8. */
  runSetup(admin: string, password: string): Promise<CommandResult>;
  /** `witan audit finish-setup`. */
  finishSetup(): Promise<CommandResult>;
  /**
   * What the run script saw when it set D8 up (TC-CRYPT-013 setup, REQ-AUD-025): first-run setup stopped right after the keyring write that creates the org key,
   * the start marker it kept a copy of, the setup CLI command run on that state, and verify after it. The script then ran first-run setup again, which created
   * the first admin. Each CLI call that follows runs in the server container, or in a one-off container of the same image when the server is stopped.
   */
  setupRecord(): Promise<SetupRecord>;
  /** `POST /__test/audit/action {username}`: one real audited action by that admin (the observation window raised by one second). Answers the HTTP status and body. */
  performAuditedAction(username: string): Promise<{ status: number; body: unknown }>;
  /** Plain SQL with the deployment's administrative credentials in the item store or the keyring (storage tampering, with the server stopped). */
  sql(db: "item" | "keyring", text: string): Promise<string>;
  /** The server's guard rows (waits, failures) and the harness clock, as text: diagnostics for a refused sign-in. */
  guardState(subject?: string): Promise<string>;
  /** Sets the seam clock to real time and clears every person's last accepted TOTP step, so a group of cases starts without the hours the earlier ones moved the clock forward. */
  resetTime(): Promise<void>;
  /** Plain SQL with the serving credentials the documentation names (TC-AUD-003): the item store as `witan_app`. Never throws on a refusal: it returns it. */
  sqlAsServing(text: string, db?: "item" | "keyring"): Promise<{ ok: boolean; output: string }>;
  /** Stops the server container, or starts it again (recreated, waited for), or kills it and starts it again. */
  stopServer(): Promise<void>;
  startServer(): Promise<RestartResult>;
  killServer(): Promise<RestartResult>;
  /**
   * The upgrade deployment D9 (TC-CRYPT-035; `scripts/conformance-restart.sh` target d9). `startEarlier` starts the image of the earlier release on the storage;
   * `startWith` starts this release's image, with a test-mode start-up fault point (`upgrade_after_accounts:<k>` or `upgrade_after_cutover`, exit mode, read from
   * the environment value WITAN_TEST_FAULT) and/or no key file; `startNoWait` creates the container and returns, so a caller can see whether a listener answers
   * before the upgrade has finished; `loadSplit` loads the item store from one snapshot and the keyring from another (server stopped), `runRestore` runs the restore command on the storage as it is.
   */
  startEarlier(): Promise<RestartResult>;
  startWith(o: { fault?: string; keyFile?: "removed" }): Promise<RestartResult>;
  startNoWait(): Promise<void>;
  loadSplit(itemSnapshot: string, keyringSnapshot: string): Promise<void>;
  runRestore(backupTime: Date): Promise<CommandResult>;
  /**
   * TC-CRYPT-044 on D8: the start of a server that keeps its copy of the erasure log in a folder which outlives its container (`/conf-erasure/log`), and a command of the
   * image in a one-off container with that folder and the backup folder beside it (`/conf-erasure/backups`).
   */
  startLogged(): Promise<RestartResult>;
  runLogged(args: string[], o?: { input?: string; recipient?: string }): Promise<CommandResult>;
  /** A copy of both databases under a name (`snapshot`), and putting it back with the server stopped, then starting it (`rollbackTo`). */
  snapshot(name: string): Promise<void>;
  rollbackTo(name: string): Promise<RestartResult>;
  /** The same, and the server stays stopped, so the case changes storage and then starts it. */
  resetTo(name: string): Promise<void>;
  /** The documented restore: puts the snapshot back with the server stopped and runs `witan restore --backup-time` on it. The server stays stopped; the case starts it. */
  restoreBackup(name: string, backupTime: Date): Promise<CommandResult>;
  /**
   * TC-AUD-007: the fault points of the local operator's signing key command, which runs in its own process where the seam's faults do not reach. With the
   * deployment's administrative storage credentials: `audit_append` makes every audit record insert fail, `signing_key_change` every change of a signing key
   * row in the keyring, `integrity_alerts` (TC-CRYPT-023 a) every write to the alert store. The returned function removes the fault.
   */
  operatorFault(target: "audit_append" | "signing_key_change" | "integrity_alerts"): Promise<() => Promise<void>>;
  /**
   * TC-AUD-007 (c): runs a local operator command in the server container, holds every signing key change in the keyring, and kills the command's process
   * (SIGKILL) as soon as `stopWhen` holds (polled every 200 ms, at most 60 s); the hold is released after the kill. Answers whether the command was killed
   * (false: it ended by itself first, or `stopWhen` never held).
   */
  operatorKilledWhen(tool: "witan", args: string[], stopWhen: () => Promise<boolean>): Promise<boolean>;
  /** `POST /__test/faults` for `audit_append` or `action_write`, in mode `error` (or `timeout` for the append). `clearFaults` removes it. */
  setAuditFault(target: "audit_append" | "action_write", mode: "error" | "timeout"): Promise<void>;
  /** `POST /__test/audit-hook`: holds the next audited action at the point, or stops the process there; `releaseAudit` lets a held one go (answers how many). */
  holdAudit(point: AuditPausePoint): Promise<void>;
  exitAudit(point: AuditPausePoint): Promise<void>;
  releaseAudit(): Promise<number>;
  /** TC-CRYPT-013 (j): writes the second deployment's whole audit log (org O2) into this deployment's item store, as the administrative credentials, with the server stopped. */
  copyAuditLogFromSecondDeployment(): Promise<void>;
  /** `pg_stat_activity.usename` of every session in the item store and the keyring database that the server holds (the harness's own `psql` sessions are left out). */
  storageSessions(): Promise<string[]>;
  /**
   * The person handle of an account, found by the seam through the real lookup path (key form, entry, record check): `GET /__test/users/:username/handle`, answer `{ "handle": "..." }`.
   * The account names are sealed in 2c, so no SQL helper can join on a name any more. Cached by the name as typed; refused for a name that reaches no account.
   */
  handleOf(username: string): Promise<string>;
  /** `POST /__test/users/:username/password` (plan Task 14): sets the password through the real `setPassword` path, with the length flag and a new epoch, and writes no audit record and no notice. */
  setPassword(username: string, password: string): Promise<void>;
}

const FORM = { "content-type": "application/x-www-form-urlencoded" };

/** Minimal cookie jar: name to value, enough for the server's own pages. */
class Jar {
  private readonly m = new Map<string, string>();
  static from(header: string): Jar {
    const j = new Jar();
    for (const part of header.split("; ")) {
      const i = part.indexOf("=");
      if (i > 0) j.m.set(part.slice(0, i), part.slice(i + 1));
    }
    return j;
  }
  absorb(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const i = (pair ?? "").indexOf("=");
      if (i > 0 && pair) this.m.set(pair.slice(0, i), pair.slice(i + 1));
    }
  }
  header(): string {
    return [...this.m].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

const hidden = (html: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
    out[m[1] as string] = (m[2] as string).replace(/&#(\d+);/g, (_, n: string) => String.fromCharCode(Number(n)));
  }
  return out;
};

export class HttpAdapter implements ServerAdapter {
  readonly accounts: AccountDriver;
  readonly admin: AdminDriver;
  /** Milliseconds the seam clock is ahead of real time (0 until `setClock`). */
  private clockOffsetMs = 0;
  constructor(
    readonly baseUrl: URL,
    private readonly passwords: Map<string, string> = new Map(),
    private readonly opts: { hookToken?: string | undefined; publicOrigin?: URL | undefined; /** Act on deployment D7's or D8's containers (dropReadLogStore, restart, logs, dumps, the audit commands) instead of the main deployment's. */ deployment?: "d7" | "d8" | "d9" | "d10" } = { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"] },
  ) {
    if (opts.publicOrigin) askAs(baseUrl, opts.publicOrigin);
    this.accounts = new AccountDriver(
      baseUrl,
      () => this.serverNow(),
      (seconds) => this.setClock(new Date(this.serverNow().getTime() + seconds * 1000)),
      (u) => this.passwords.get(u) ?? "",
      (opts.publicOrigin ?? baseUrl).origin,
    );
    this.admin = new AdminDriver(this.accounts);
    this.accounts.diagnose = () => this.guardState();
    this.accounts.guardOf = async (user) => {
      // The account names are sealed (REQ-CRYPT-111): the guard rows are keyed by the person handle, which the seam resolves through the real lookup path.
      let handle: string;
      try {
        handle = await this.handleOf(user);
      } catch {
        return { waitUntil: null, lastStep: null };
      }
      let out: string;
      try {
        out = await this.sql("item", `select coalesce(extract(epoch from greatest(g.pw_wait_until, g.factor_wait_until, g.assertion_wait_until)) * 1000, 0)::bigint w, coalesce(g.totp_last_step, -1) s from account_guard g where g.subject = '${handle.replace(/'/g, "''")}'`);
      } catch {
        return { waitUntil: null, lastStep: null };
      }
      const row = out.split("\n").map((l) => l.trim()).filter((l) => /^\d+\|-?\d+$/.test(l))[0];
      if (!row) return { waitUntil: null, lastStep: null };
      const [w, st] = row.split("|").map(Number) as [number, number];
      return { waitUntil: w > 0 ? w : null, lastStep: st >= 0 ? st : null };
    };
  }

  serverNow(): Date {
    return new Date(Date.now() + this.clockOffsetMs);
  }

  private async seam(path: string, method: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> {
    const res = await this.send(path, {
      method,
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return res;
  }
  private async seamOk(path: string, method: string, body?: unknown): Promise<void> {
    const res = await this.seam(path, method, body);
    if (res.status !== 204) throw new Error(`${method} ${path} failed: ${res.status}`);
  }
  private hookHeaders(): Record<string, string> {
    return this.opts.hookToken ? { "x-witan-test-hook": this.opts.hookToken } : {};
  }

  private readonly handles = new Map<string, string>();
  async handleOf(username: string): Promise<string> {
    const hit = this.handles.get(username);
    if (hit !== undefined) return hit;
    const res = await this.seam(`/__test/users/${encodeURIComponent(username)}/handle`, "GET", undefined, this.hookHeaders());
    if (res.status !== 200) throw new Error(`no account reached by ${JSON.stringify(username)} (${String(res.status)})`);
    const handle = ((await res.json()) as { handle: string }).handle;
    this.handles.set(username, handle);
    return handle;
  }
  async setPassword(username: string, password: string): Promise<void> {
    await this.seamOk(`/__test/users/${encodeURIComponent(username)}/password`, "POST", { password });
    this.passwords.set(username, password);
  }
  accountNames(): string[] {
    return [...this.passwords.keys()];
  }
  async addUser(u: FixtureUser): Promise<void> {
    await this.seamOk("/__test/users", "POST", u);
    this.passwords.set(u.username, u.password);
    this.handles.delete(u.username);
  }
  deleteUser(username: string): Promise<void> {
    this.handles.delete(username);
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}`, "DELETE");
  }
  disableUser(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}/disable`, "POST");
  }
  enableUser(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}/enable`, "POST");
  }
  revokeSessions(username: string): Promise<void> {
    return this.seamOk(`/__test/users/${encodeURIComponent(username)}/revoke-sessions`, "POST");
  }
  addMember(group: string, username: string): Promise<void> {
    return this.seamOk(`/__test/groups/${encodeURIComponent(group)}/members`, "POST", { username });
  }
  removeMember(group: string, username: string): Promise<void> {
    return this.seamOk(`/__test/groups/${encodeURIComponent(group)}/members/${encodeURIComponent(username)}`, "DELETE");
  }

  async signToken(header: Record<string, unknown>, claims: Record<string, unknown>): Promise<string> {
    const res = await this.seam("/__test/sign", "POST", { header, claims }, this.hookHeaders());
    if (res.status !== 200) throw new Error(`sign hook failed: ${res.status}`);
    return ((await res.json()) as { token: string }).token;
  }
  async keyLog(): Promise<unknown[]> {
    const res = await this.seam("/__test/key-log", "GET", undefined, this.hookHeaders());
    if (res.status !== 200) throw new Error(`key-log failed: ${res.status}`);
    return (await res.json()) as unknown[];
  }

  async dbDump(): Promise<string> {
    const c = process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
    if (!c) throw new Error("dbDump needs WITAN_CONFORMANCE_DB_CONTAINER (the conformance run script sets it)");
    const { stdout } = await run("docker", ["exec", c, "pg_dump", "-U", "witan", "-d", "witan", "--inserts"], {
      maxBuffer: 256 * 1024 * 1024,
    });
    return stdout;
  }

  private async send(path: string, init: RequestInit & { jar?: Jar } = {}): Promise<Response> {
    const { jar, headers, ...rest } = init;
    // The seam guard accepts a loopback socket or the per-run credential (REQ-SEC-068 item 4); the run reaches the
    // container through a published port, so it sends the credential on every seam call.
    const credential = path.startsWith("/__test/") ? this.hookHeaders() : {};
    const res = await harnessFetch(new URL(path, this.baseUrl), {
      redirect: "manual",
      ...rest,
      headers: { ...credential, ...(headers as Record<string, string> | undefined), ...(jar ? { cookie: jar.header() } : {}) },
    });
    jar?.absorb(res);
    return res;
  }

  async seedDirectory(f: DirectoryFixture): Promise<void> {
    this.handles.clear();
    for (const u of f.users) this.passwords.set(u.username, u.password);
    const res = await this.send("/__test/seed-directory", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(f),
    });
    if (res.status !== 204) throw new Error(`seed-directory failed: ${res.status}`);
  }

  async setClock(requested: Date, o: { force?: boolean } = {}): Promise<void> {
    // Never below the floor of the factors this harness holds (see AccountDriver.clockFloor): a clock set back would refuse every later code. The cases that
    // work on real time (token lifetimes, the session lifetime) force the clock; the next sign-in with a factor then moves it forward again before it starts.
    const floor = this.accounts.clockFloor();
    const at = requested < floor && o.force !== true ? floor : requested;
    const res = await this.send("/__test/clock", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ at: at.toISOString() }),
    });
    if (res.status !== 204) throw new Error(`clock failed: ${res.status}`);
    this.clockOffsetMs = at.getTime() - Date.now();
  }

  async request(path: string, init: RequestInit = {}): Promise<Response> {
    return this.send(path, init);
  }

  /** Signs the user in at the server's own page and returns the page-session cookie header. */
  async resetTime(): Promise<void> {
    await this.sql("item", "update account_guard set totp_last_step = null, factor_wait_until = null, pw_wait_until = null, assertion_wait_until = null");
    this.accounts.forgetSteps();
    await this.setClock(new Date(), { force: true });
  }

  /** The server's guard rows for the people last touched and the harness clock: diagnostic text for a refused sign-in. */
  async guardState(subject?: string): Promise<string> {
    try {
      const key = (subject ?? "-").replace(/'/g, "''");
      const g = await this.sql("item", `select g.subject who, factor_failures f, factor_wait_until fw, totp_disabled td, totp_last_step ls, pw_failures p, pw_wait_until pw, pw_disabled pd, now() n from account_guard g where factor_failures > 0 or pw_failures > 0 or totp_disabled or pw_disabled or g.subject = '${key}' order by (g.subject = '${key}') desc, updated_at desc limit 5`);
      const src = await this.sql("item", "select source, failures, wait_until from source_guard where failures > 0 order by window_started desc limit 3");
      return `guard rows (who, factor failures, factor wait until, totp disabled, last step, pw failures, pw wait until, pw disabled, now): ${g.replace(/\n/g, " ; ")}; source rows: ${src.replace(/\n/g, " ; ")}; harness clock ${this.serverNow().toISOString()}`;
    } catch (e) {
      return `no guard state (${String(e).slice(0, 80)})`;
    }
  }

  async login(user: string): Promise<string> {
    const password = this.passwords.get(user);
    if (password === undefined) throw new Error(`unknown user ${user}; seedDirectory first`);
    const jar = new Jar();
    await this.accounts.settle(user); // before the first request: a clock jump between the two steps would age the sign-in
    const page = await this.send("/signin", { jar });
    const login = await this.send("/signin", {
      method: "POST",
      headers: FORM,
      jar,
      body: new URLSearchParams({ ...hidden(await page.text()), username: user, password }),
    });
    if (login.status >= 400) {
      const body = (await login.text()).replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").slice(0, 120);
      const state = await this.guardState();
      // Diagnostic: the same attempt again 12 s later (past the longest wait of the test build), to tell a wait from a refusal.
      await this.setClock(new Date(this.serverNow().getTime() + 12_000));
      const jar2 = new Jar();
      const again = await this.send("/signin", { jar: jar2 });
      const retry = await this.send("/signin", { method: "POST", headers: FORM, jar: jar2, body: new URLSearchParams({ ...hidden(await again.text()), username: user, password }) });
      throw new Error(`sign-in failed: ${login.status} (${user}; response: ${body}; ${state}; the same attempt 12 s later answered ${retry.status})`);
    }
    // An account with a bound factor is asked for it at every sign-in (REQ-SEC-017): answer the code page as the person would.
    const next = await login.text();
    const codeForm = parseForms(next).find((f) => f.fields.some(([n]) => n === "code"));
    if (codeForm) {
      const second = await this.send(codeForm.action || "/signin", {
        method: "POST",
        headers: FORM,
        jar,
        body: new URLSearchParams({ ...hidden(next), code: await this.accounts.code(user) }),
      });
      if (second.status >= 400) {
        const t = this.accounts.holder(user).totp;
        throw new Error(`second step of sign-in failed: ${second.status} (${user}: server clock as the harness knows it ${this.serverNow().toISOString()}, offset ${this.clockOffsetMs} ms, last step used ${t?.lastStep})`);
      }
    }
    // A notice (a factor bound or removed) is shown once before the flow goes on: the person looks at it, so authorize is not interrupted.
    await this.send("/notices", { jar });
    return jar.header();
  }

  /** Signs out through the page, as a person would (CSRF token from the page, then POST /signout). */
  async signOut(cookie: string): Promise<Response> {
    const jar = Jar.from(cookie);
    const page = await this.send("/signin", { jar });
    return this.send("/signout", {
      method: "POST",
      headers: FORM,
      jar,
      body: new URLSearchParams(hidden(await page.text())),
    });
  }

  /**
   * GET /authorize as a signed-in person. `overrides` replaces or (with null) removes a query parameter.
   * Returns the response untouched so a case can assert on a rejection.
   */
  /** The /authorize request of a client as a path and query, with its PKCE verifier (a browser follows it itself). */
  authorizeUrl(client: TestClient): { path: string; verifier: string } {
    const verifier = randomBytes(32).toString("base64url");
    const q = new URLSearchParams({
      response_type: "code",
      client_id: client.clientId,
      redirect_uri: client.redirectUri,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state: "st",
      resource: new URL("/mcp", this.opts.publicOrigin ?? this.baseUrl).href,
    });
    return { path: `/authorize?${q.toString()}`, verifier };
  }

  async authorize(
    cookie: string,
    client: TestClient,
    overrides: Record<string, string | null> = {},
  ): Promise<{ res: Response; verifier: string; cookie: string }> {
    const verifier = randomBytes(32).toString("base64url");
    const q: Record<string, string> = {
      response_type: "code",
      client_id: client.clientId,
      redirect_uri: client.redirectUri,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      state: "st",
      resource: new URL("/mcp", this.opts.publicOrigin ?? this.baseUrl).href,
    };
    for (const [k, v] of Object.entries(overrides)) {
      if (v === null) delete q[k];
      else q[k] = v;
    }
    const jar = Jar.from(cookie);
    const res = await this.send(`/authorize?${new URLSearchParams(q).toString()}`, { jar });
    return { res, verifier, cookie: jar.header() };
  }

  /** Approves the consent page returned by `authorize` and returns the redirect it produced. */
  async approve(cookie: string, consent: Response, decision: "approve" | "deny" = "approve"): Promise<Response> {
    return this.send("/authorize", {
      method: "POST",
      headers: { ...FORM, cookie },
      body: new URLSearchParams({ ...hidden(await consent.text()), decision }),
    });
  }

  async codeIssued(cookie: string, client: TestClient, o: { exchange?: boolean } = {}): Promise<{ issued: boolean; tokenStatus?: number }> {
    const { res, verifier, cookie: c2 } = await this.authorize(cookie, client);
    let decided = res;
    if (res.status === 200 && (await res.clone().text()).includes('name="decision"')) decided = await this.approve(c2, res);
    const loc = decided.headers.get("location");
    let code: string | null = null;
    try {
      const u = loc ? new URL(loc, this.baseUrl) : undefined;
      if (u && u.href.startsWith(client.redirectUri)) code = u.searchParams.get("code");
    } catch {
      code = null;
    }
    if (!code) return { issued: false };
    if (!o.exchange) return { issued: true };
    const tok = await this.tokenRequest({ grant_type: "authorization_code", code, redirect_uri: client.redirectUri, client_id: client.clientId, code_verifier: verifier });
    return { issued: true, tokenStatus: tok.status };
  }

  /** Raw POST /token, so a case can send any grant and read the answer as it is. */
  tokenRequest(params: Record<string, string>): Promise<Response> {
    return this.send("/token", { method: "POST", headers: FORM, body: new URLSearchParams(params) });
  }

  async signIn(user: string, client: TestClient, overrides: Record<string, string | null> = {}): Promise<Tokens> {
    const cookie = await this.login(user);
    const { res: consent, verifier, cookie: c2 } = await this.authorize(cookie, client, overrides);
    if (consent.status !== 200) throw new Error(`authorize failed: ${consent.status}`);
    const decided = await this.approve(c2, consent);
    const loc = decided.headers.get("location");
    const code = loc ? new URL(loc).searchParams.get("code") : null;
    if (!code) throw new Error(`no authorization code: ${decided.status}`);
    const tok = await this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: client.redirectUri,
      client_id: client.clientId,
      code_verifier: verifier,
    });
    if (tok.status !== 200) throw new Error(`token failed: ${tok.status}`);
    return (await tok.json()) as Tokens;
  }

  /** Same as signIn but keeps the page cookie, for cases that sign out afterwards. */
  async signInKeepingSession(user: string, client: TestClient): Promise<{ tokens: Tokens; cookie: string }> {
    const cookie = await this.login(user);
    const { res: consent, verifier, cookie: c2 } = await this.authorize(cookie, client);
    const decided = await this.approve(c2, consent);
    const code = new URL(decided.headers.get("location") ?? "http://x").searchParams.get("code");
    if (!code) throw new Error(`no authorization code: ${decided.status}`);
    const tok = await this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: client.redirectUri,
      client_id: client.clientId,
      code_verifier: verifier,
    });
    if (tok.status !== 200) throw new Error(`token failed: ${tok.status}`);
    return { tokens: (await tok.json()) as Tokens, cookie };
  }

  private async json<T>(path: string, method: string, body?: unknown, expect = 200): Promise<T> {
    const res = await this.seam(path, method, body);
    if (res.status !== expect) throw new Error(`${method} ${path} failed: ${String(res.status)}`);
    return expect === 204 ? (undefined as T) : ((await res.json()) as T);
  }

  async inspect(id: string): Promise<InspectResult> {
    return this.json<InspectResult>(`/__test/inspect/${encodeURIComponent(id)}`, "GET");
  }

  async seedScopes(scopes: FixtureScope[]): Promise<ScopeIds> {
    const ids: ScopeIds = {};
    for (const s of scopes) {
      const { id } = await this.json<{ id: string }>("/__test/scopes", "POST", { name: s.label, kind: s.kind, groups: s.groups, ...(s.owner ? { owner: s.owner } : {}) });
      ids[s.label] = id;
      for (const username of s.stewards) await this.json("/__test/stewards", "POST", { scope_id: id, username }, 204);
    }
    return ids;
  }
  unmapGroup(scopeId: string, group: string): Promise<void> {
    return this.json(`/__test/scopes/${encodeURIComponent(scopeId)}/groups/${encodeURIComponent(group)}`, "DELETE", undefined, 204);
  }
  setAgentStatus(clientId: string, status: AgentStatus): Promise<void> {
    return this.json("/__test/agents", "POST", { client_id: clientId, status }, 204);
  }
  async addGrant(clientId: string, g: Omit<FixtureGrant, "scope"> & { scopeId?: string }): Promise<string> {
    const { id } = await this.json<{ id: string }>(`/__test/agents/${encodeURIComponent(clientId)}/grants`, "POST", {
      selector: g.selector,
      ...(g.scopeId ? { scope_id: g.scopeId } : {}),
      actions: g.actions,
      effect: g.effect,
    });
    return id;
  }
  removeGrant(clientId: string, grantId: string): Promise<void> {
    return this.json(`/__test/agents/${encodeURIComponent(clientId)}/grants/${encodeURIComponent(grantId)}`, "DELETE", undefined, 204);
  }
  async seedItems(items: SeamItem[], scopeIds: ScopeIds, prior: Record<string, SeededItem> = {}): Promise<Record<string, SeededItem>> {
    const out: Record<string, SeededItem> = {};
    for (const i of items) {
      const scope = scopeIds[i.scope];
      if (!scope) throw new Error(`seedItems: unknown scope ${i.scope}`);
      const sources = (i.sources ?? []).map((k) => (out[k] ?? prior[k])?.versionId ?? "");
      if (sources.includes("")) throw new Error(`seedItems: ${i.key} cites a source that is not seeded yet`);
      const r = await this.json<{ item_id: string; version_id: string }>("/__test/items", "POST", {
        scope_id: scope,
        status: i.status,
        writer: i.writer,
        approver: i.approver,
        title: i.title,
        content: i.content,
        ...(sources.length ? { sources } : {}),
      });
      out[i.key] = { itemId: r.item_id, versionId: r.version_id };
    }
    return out;
  }
  fault(f: Fault): Promise<void> {
    return this.json("/__test/faults", "POST", f, 204);
  }
  clearFaults(): Promise<void> {
    return this.json("/__test/faults", "DELETE", undefined, 204);
  }
  setSearchPageSize(n: number | null): Promise<void> {
    return this.json("/__test/faults", "POST", { setting: "resource_search_page_size", value: n }, 204);
  }
  setReadLogWindow(seconds: number): Promise<void> {
    return this.json("/__test/read-log-window", "POST", { seconds }, 204);
  }
  tamper(t: Tamper): Promise<void> {
    return this.json("/__test/tamper", "POST", t, 204);
  }

  /** The database container of the run, and the server container. Set by scripts/conformance-run.sh. */
  private container(name: "WITAN_CONFORMANCE_DB_CONTAINER" | "WITAN_CONFORMANCE_APP_CONTAINER"): string {
    const key = this.opts.deployment ? name.replace("WITAN_CONFORMANCE_", `WITAN_CONFORMANCE_${this.opts.deployment.toUpperCase()}_`) : name;
    const c = process.env[key];
    if (!c) throw new Error(`${key} is not set (the conformance run script sets it)`);
    return c;
  }
  async dumps(opts: { physical?: boolean; extraKeyrings?: boolean; statistics?: boolean } = {}): Promise<StoreDumps> {
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    const exec = async (args: string[]): Promise<Buffer> => {
      const { stdout } = await run("docker", ["exec", db, ...args], { maxBuffer: 1024 * 1024 * 1024, encoding: "buffer" });
      return stdout;
    };
    // pg_dump 17.6 and later write a random `\restrict <key>` line at the top and a matching `\unrestrict` at the end: the key differs on every run, so two dumps of one state would differ.
    const dump = async (database: string, ...extra: string[]): Promise<Buffer> =>
      Buffer.from((await exec(["pg_dump", "-U", "witan", "-d", database, "--inserts", ...extra])).toString("latin1").replace(/^\\(?:un)?restrict \S+\n/gm, ""), "latin1");
    // Left out of every documented dump, as in `DUMP_ARGS` of the server: a restore must not bring them back (REQ-SEC-070 item 7).
    const noCopies = ["erased_sources", "delete_links", "restore_requests", "restore_confirmations"].map((t) => `--exclude-table-data=public.${t}`);
    const out: StoreDumps = {
      itemStore: opts.statistics
        ? await dump("witan", "--statistics", "--exclude-table-data=search.*", "--exclude-schema=readlog", ...noCopies)
        : await dump("witan", "--exclude-schema=search", "--exclude-schema=readlog", ...noCopies),
      keyring: await dump("witan_keyring"),
      projection: await dump("witan", "--schema=search"),
      readLog: await dump("witan", "--schema=readlog"),
    };
    if (opts.extraKeyrings) {
      out.emptyKeyring = await dump("witan_keyring_empty");
      out.otherKeyring = await dump("witan_keyring_other");
    }
    if (opts.physical) out.physical = await exec(["pg_basebackup", "-U", "witan", "-D", "-", "-Ft", "-X", "fetch", "-c", "fast"]);
    return out;
  }
  async backup(): Promise<BackupSet> {
    const app = this.container("WITAN_CONFORMANCE_APP_CONTAINER");
    const exec = async (args: string[], env: Record<string, string> = {}): Promise<Buffer> =>
      (await run("docker", ["exec", ...Object.entries(env).flatMap(([k, v]) => ["-e", `${k}=${v}`]), app, ...args], { maxBuffer: 1024 * 1024 * 1024, encoding: "buffer" })).stdout;
    const dir = (await exec(["mktemp", "-d"])).toString().trim();
    try {
      // The key pair is this call's own and only ever opens test data, so it may stay in the test container until the folder goes.
      const age = `import { readFileSync, writeFileSync } from "node:fs"; const age = await import("/app/node_modules/age-encryption/dist/index.js"); const dir = process.argv[1];`;
      const recipient = (await exec(["node", "--input-type=module", "-e", `${age} const id = await age.generateIdentity(); writeFileSync(dir + "/key", id); console.log(await age.identityToRecipient(id));`, dir])).toString().trim();
      await exec(["mkdir", `${dir}/out`]);
      await exec(["witan", "backup"], { WITAN_BACKUP_DIR: `${dir}/out`, WITAN_BACKUP_RECIPIENT: recipient });
      const open = async (kind: "items" | "keyring"): Promise<BackupFile> => {
        const names = (await exec(["ls", `${dir}/out`])).toString().split("\n").filter((n) => n.startsWith(`witan-${kind}-`));
        if (names.length !== 1) throw new Error(`expected one ${kind} file, found ${names.join(", ")}`);
        const file = `${dir}/out/${String(names[0])}`;
        // The first line of the opened file is its header and the last 32 bytes are its tag; the dump is between them.
        await exec(["node", "--input-type=module", "-e", `${age} const d = new age.Decrypter(); d.addIdentity(readFileSync(dir + "/key", "utf8")); const b = await d.decrypt(readFileSync(process.argv[2])); writeFileSync(dir + "/${kind}.dump", b.subarray(b.indexOf(10) + 1, -32));`, dir, file]);
        return { sealed: await exec(["cat", file]), dump: await exec(["cat", `${dir}/${kind}.dump`]), sql: (await exec(["pg_restore", "-f", "-", `${dir}/${kind}.dump`])).toString("utf8") };
      };
      return { items: await open("items"), keyring: await open("keyring") };
    } finally {
      await exec(["rm", "-r", dir]);
    }
  }
  async walFilesSince(from: string): Promise<{ name: string; data: Buffer }[]> {
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    const segment = /^[0-9A-F]{24}$/;
    if (!segment.test(from)) throw new Error(`not a WAL segment name: ${from}`);
    const to = (await this.sql("item", "select pg_walfile_name(pg_current_wal_lsn())")).trim();
    const names = (await this.sql("item", "select name from pg_ls_waldir() order by name"))
      .split("\n")
      .map((l) => l.trim())
      .filter((n) => segment.test(n) && n >= from && n <= to);
    const out: { name: string; data: Buffer }[] = [];
    for (const name of names) {
      // The name is 24 hex digits (checked above), so it is safe in the shell; $PGDATA is the image's data directory.
      const { stdout } = await run("docker", ["exec", db, "sh", "-c", `cat "$PGDATA/pg_wal/${name}"`], { maxBuffer: 64 * 1024 * 1024, encoding: "buffer" });
      out.push({ name, data: stdout });
    }
    return out;
  }
  async readLogFiles(): Promise<string[]> {
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    const sql =
      "SELECT pg_relation_filepath(c.oid) FROM pg_class c WHERE c.relnamespace = 'readlog'::regnamespace AND c.relkind IN ('r','i','t','m','p') " +
      "UNION SELECT pg_relation_filepath(t.oid) FROM pg_class c JOIN pg_class t ON t.oid = c.reltoastrelid WHERE c.relnamespace = 'readlog'::regnamespace " +
      "UNION SELECT pg_relation_filepath(i.indexrelid) FROM pg_class c JOIN pg_index i ON i.indrelid = c.reltoastrelid WHERE c.relnamespace = 'readlog'::regnamespace";
    const { stdout } = await run("docker", ["exec", db, "psql", "-U", "witan", "-d", "witan", "-At", "-c", sql], { maxBuffer: 16 * 1024 * 1024 });
    return stdout.split("\n").map((l) => l.trim()).filter((l) => l !== "");
  }
  async dropReadLogStore(): Promise<void> {
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    await run("docker", ["exec", db, "psql", "-U", "witan", "-d", "witan", "-c", "DROP SCHEMA IF EXISTS readlog CASCADE"], { maxBuffer: 16 * 1024 * 1024 });
  }
  async prepareOtherKeyring(): Promise<void> {
    const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
    if (!root) throw new Error("prepareOtherKeyring needs WITAN_CONFORMANCE_REPO_ROOT (the conformance run script sets it)");
    await run("bash", [`${root}/scripts/conformance-restart.sh`, "prepare-other"], { maxBuffer: 64 * 1024 * 1024 });
  }
  async markLogs(): Promise<LogMark> {
    return new Date().toISOString();
  }
  async logs(since: LogMark): Promise<ServerLogs> {
    const read = async (container: string): Promise<string> => {
      const { stdout, stderr } = await run("docker", ["logs", "--since", since, container], { maxBuffer: 256 * 1024 * 1024 });
      return `${stdout}${stderr}`;
    };
    return { server: await read(this.container("WITAN_CONFORMANCE_APP_CONTAINER")), database: await read(this.container("WITAN_CONFORMANCE_DB_CONTAINER")) };
  }
  /** Process control is done by scripts/conformance-restart.sh, which owns the containers, the key file and the keyring state. */
  async restart(o: RestartOptions): Promise<RestartResult> {
    const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
    if (!root) throw new Error("restart needs WITAN_CONFORMANCE_REPO_ROOT (the conformance run script sets it)");
    const args = "kill" in o ? ["kill"] : "stop" in o ? ["stop"] : ["start", o.keyFile ?? "correct", o.keyring ?? "correct"];
    this.clockOffsetMs = 0; // a restarted server clock is real time again (assumption 8)
    // The server rebuilds the search index in the background at every start, and search is unavailable until it has finished: a case that searches right
    // after a restart waits for it here. Only for the normal start (correct key file and keyring) and the kill; a start that is meant to fail or to run on a
    // wrong store has no index to wait for.
    const wait = "kill" in o || !("stop" in o) && (o.keyFile ?? "correct") === "correct" && (o.keyring ?? "correct") === "correct";
    const mark = wait ? await this.keyLogMark() : undefined;
    let result: RestartResult;
    try {
      const { stdout } = await run("bash", [`${root}/scripts/conformance-restart.sh`, ...args], { maxBuffer: 64 * 1024 * 1024, env: { ...process.env, ...(this.opts.deployment ? { WITAN_RESTART_TARGET: this.opts.deployment } : {}) } });
      result = JSON.parse(stdout) as RestartResult;
    } catch (e) {
      const err = e as { stdout?: string };
      if (!err.stdout) throw e;
      result = JSON.parse(err.stdout) as RestartResult;
    }
    if (mark !== undefined && result.listening) await this.waitForIndex(mark);
    return result;
  }

  /** The newest key log id before a restart (null when the keyring cannot be read: then there is nothing to wait on). */
  private async keyLogMark(): Promise<number | null> {
    try {
      return Number((await this.sql("keyring", "select coalesce(max(id), 0) from key_log")).trim());
    } catch {
      return null;
    }
  }
  /**
   * Waits until the rebuild of the search index that this start began has ended (`rebuild_end` in the key log, REQ-CRYPT-126), so a search that follows is answered.
   * A start that begins no rebuild within `GRACE_MS` (a deployment with no indexer) is not waited for. A rebuild that has not ended after `TIMEOUT_MS` is an error
   * that says what it was waiting for. A rebuild that ended without being ready is not waited for either: the server retries it on a later request.
   */
  private async waitForIndex(mark: number | null): Promise<void> {
    if (mark === null) return;
    const GRACE_MS = 15_000;
    const TIMEOUT_MS = 25_000; // well inside a case timeout, so this message is the one that is seen
    const begun = Date.now();
    for (;;) {
      const last = (
        await this.sql("keyring", `select coalesce(max(id) filter (where event = 'rebuild_start'), 0) || ' ' || coalesce(max(id) filter (where event = 'rebuild_end'), 0) from key_log where id > ${String(mark)}`)
      ).trim();
      const [start, end] = last.split(" ").map(Number) as [number, number];
      if (start > 0 && end > start) return;
      const waited = Date.now() - begun;
      if (start === 0 && waited > GRACE_MS) return;
      if (waited > TIMEOUT_MS) throw new Error(`the server was restarted and its search index rebuild had not ended after ${String(TIMEOUT_MS / 1000)} s (key log after id ${String(mark)}: rebuild_start id ${String(start)}, rebuild_end id ${String(end)})`);
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  async restartClean(): Promise<void> {
    const r = await this.restart({ keyFile: "correct", keyring: "correct" });
    if (!r.listening) throw new Error(`restartClean: the server did not come back: ${r.output.slice(0, 500)}`);
  }

  limits(): Promise<Limits> {
    return this.json<Limits>("/__test/limits", "GET");
  }
  setToolCallLimit(calls: number | null): Promise<void> {
    return this.json("/__test/tool-limits", "POST", calls === null ? {} : { callsPerMinute: calls }, 204);
  }
  setDeleteLimit(calls: number | null): Promise<void> {
    return this.json("/__test/tool-limits", "POST", calls === null ? {} : { deletesPerHour: calls }, 204);
  }
  agentTexts(): Promise<AgentTexts> {
    return this.json<AgentTexts>("/__test/agent-texts", "GET");
  }
  sweepOnce(): Promise<void> {
    return this.json("/__test/sweep", "POST", undefined, 204);
  }
  faultTransition(f: TransitionFault): Promise<void> {
    return this.json("/__test/faults", "POST", { target: "transition_step", step: f.step, mode: f.mode }, 204);
  }
  async operator(tool: "reenable" | "setup" | "witan", args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
    // In this deployment's own server container (D8 for TC-AUD-007).
    const c = this.container("WITAN_CONFORMANCE_APP_CONTAINER");
    try {
      // `witan read-audit` prints one line for each read of the whole run, more than the 1 MiB that execFile allows by default.
      const { stdout, stderr } = await run("docker", ["exec", c, "node", `dist/cli/${tool}.js`, ...args], { maxBuffer: 256 * 1024 * 1024 });
      return { code: 0, stdout, stderr };
    } catch (e) {
      const x = e as { code?: number | string; stdout?: string; stderr?: string };
      // Output cut by the harness itself is not an answer of the command.
      if (x.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") throw e;
      return { code: typeof x.code === "number" ? x.code : 1, stdout: x.stdout ?? "", stderr: x.stderr ?? "" };
    }
  }
  async operatorFault(target: "audit_append" | "signing_key_change" | "integrity_alerts"): Promise<() => Promise<void>> {
    // A trigger that raises, made with the administrative credentials: it refuses the owner's writes as well as the serving role's.
    const [db, table, when] = {
      audit_append: ["item", "audit_records", "insert"],
      signing_key_change: ["keyring", "signing_keys", "update or delete"],
      integrity_alerts: ["item", "integrity_alerts", "insert or update"],
    }[target] as ["item" | "keyring", string, string];
    await this.sql(db, `create function conf_operator_fault() returns trigger language plpgsql as $$ begin raise exception 'conformance fault: ${target}'; end $$;
      create trigger conf_operator_fault before ${when} on ${table} for each row execute function conf_operator_fault();`);
    return async () => void (await this.sql(db, `drop trigger if exists conf_operator_fault on ${table}; drop function if exists conf_operator_fault();`));
  }
  async operatorKilledWhen(tool: "witan", args: string[], stopWhen: () => Promise<boolean>): Promise<boolean> {
    const app = this.container("WITAN_CONFORMANCE_APP_CONTAINER");
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    const holder = "conf_operator_hold";
    // The reference server changes a signing key only under this transaction-scoped advisory lock of the keyring (keyring/store.ts SIGNING_KEY_LOCK); a
    // session that holds it keeps the command between its committed record and its keyring change.
    await run("docker", ["exec", "-d", "-e", `PGAPPNAME=${holder}`, db, "psql", "-U", "witan", "-d", "witan_keyring", "-c", "select pg_advisory_lock(7340003), pg_sleep(120)"]);
    const release = async (): Promise<void> => void (await this.sql("keyring", `select pg_terminate_backend(pid) from pg_stat_activity where application_name = '${holder}'`));
    try {
      for (let i = 0; i < 50; i++) {
        if ((await this.sql("keyring", `select count(*) from pg_locks l join pg_stat_activity s on s.pid = l.pid where l.locktype = 'advisory' and l.granted and s.application_name = '${holder}'`)).trim() === "1") break;
        await new Promise((r) => setTimeout(r, 100));
      }
      const pidFile = `/tmp/conf-operator-${String(process.pid)}.pid`;
      const argv = ["node", `dist/cli/${tool}.js`, ...args].map((x) => `'${x.replace(/'/g, "'\\''")}'`).join(" ");
      await run("docker", ["exec", "-d", app, "sh", "-c", `${argv} >/dev/null 2>&1 & echo $! > ${pidFile}; wait`]);
      const alive = async (): Promise<boolean> => (await this.exec("docker", ["exec", app, "sh", "-c", `kill -0 "$(cat ${pidFile})" 2>/dev/null`])).code === 0;
      for (let i = 0; i < 300; i++) {
        if (await stopWhen()) {
          if (!(await alive())) return false;
          await run("docker", ["exec", app, "sh", "-c", `kill -9 "$(cat ${pidFile})"`]);
          return true;
        }
        await new Promise((r) => setTimeout(r, 200));
      }
      return false;
    } finally {
      await release();
    }
  }
  addSteward(scopeId: string, username: string): Promise<void> {
    return this.json("/__test/stewards", "POST", { scope_id: scopeId, username }, 204);
  }
  async removeSteward(scopeId: string, username: string): Promise<void> {
    // The seam has no route that removes a steward (a seam gap, reported to the server owner): the row is removed with the administrative credentials, as the
    // seam's own POST /__test/stewards inserts it. The server reads the steward list on every request, so nothing needs a restart.
    const lit = (v: string): string => `'${v.replace(/'/g, "''")}'`;
    await this.sql("item", `delete from scope_stewards where scope_id = ${lit(scopeId)} and person_id = (select p.id from persons p where p.person_handle = ${lit(await this.handleOf(username))})`);
  }
  releaseHold(step: TransitionStep): Promise<void> {
    return this.json("/__test/faults/release", "POST", { step }, 204);
  }

  // ---- The audit log (BP-27 Task 13) ---------------------------------------------------------------------------------------------------------

  /** Runs a program with input on standard input, never throwing on a non-zero exit. */
  private async exec(cmd: string, args: string[], input?: string, env?: NodeJS.ProcessEnv): Promise<{ code: number; stdout: string; stderr: string }> {
    return new Promise((resolve, reject) => {
      const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"], ...(env ? { env } : {}) });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d: Buffer) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d: Buffer) => (stderr += d.toString("utf8")));
      child.on("error", reject);
      child.on("close", (code) => resolve({ code: code ?? -1, stdout, stderr }));
      child.stdin.end(input ?? "");
    });
  }
  /** A command of the image against the deployment's storage: in the server container, or, when that is stopped (a server that refused to start), in a one-off container. */
  private async inServer(args: string[], input?: string): Promise<{ code: number; stdout: string; stderr: string }> {
    const name = this.container("WITAN_CONFORMANCE_APP_CONTAINER");
    const running = (await this.exec("docker", ["inspect", "-f", "{{.State.Running}}", name])).stdout.trim() === "true";
    if (running) return this.exec("docker", ["exec", "-i", name, ...args], input);
    const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
    if (!root || (this.opts.deployment !== "d8" && this.opts.deployment !== "d9" && this.opts.deployment !== "d10")) throw new Error(`the server container ${name} is not running, and a one-off command is only offered for D8 and D9`);
    return this.exec("bash", [`${root}/scripts/conformance-restart.sh`, "oneshot", ...args], input, { ...process.env, WITAN_RESTART_TARGET: this.opts.deployment });
  }
  private async control(...args: string[]): Promise<RestartResult> {
    const root = process.env["WITAN_CONFORMANCE_REPO_ROOT"];
    if (!root) throw new Error("this needs WITAN_CONFORMANCE_REPO_ROOT (the conformance run script sets it)");
    const wait = args[0] === "start" || args[0] === "start-logged" || args[0] === "kill";
    const mark = wait ? await this.keyLogMark() : undefined;
    const r = await this.exec("bash", [`${root}/scripts/conformance-restart.sh`, ...args], undefined, { ...process.env, ...(this.opts.deployment ? { WITAN_RESTART_TARGET: this.opts.deployment } : {}) });
    this.clockOffsetMs = 0; // a restarted server clock is real time again (assumption 8)
    const result = JSON.parse(r.stdout) as RestartResult;
    if (mark !== undefined && result.listening) await this.waitForIndex(mark);
    return result;
  }
  private async verifyCommand(args: string[], expectHeads: AuditHead[]): Promise<AuditVerify> {
    const files: string[] = [];
    for (const [i, h] of expectHeads.entries()) {
      const f = `/tmp/kept-head-${String(i)}.json`;
      await this.inServer(["sh", "-c", `cat > ${f}`], JSON.stringify(h));
      files.push("--expect-head", f);
    }
    const r = await this.inServer(["node", "dist/cli/audit.js", "verify", "--json", ...files, ...args]);
    const line = r.stdout.trim().split("\n").at(-1) ?? "";
    return { ...(JSON.parse(line) as Omit<AuditVerify, "exitCode">), exitCode: r.code };
  }
  auditVerify(o: { expectHeads?: AuditHead[] } = {}): Promise<AuditVerify> {
    return this.verifyCommand([], o.expectHeads ?? []);
  }
  async auditHead(): Promise<AuditHead | AuditVerify> {
    const r = await this.inServer(["node", "dist/cli/audit.js", "head", "--json"]);
    const parsed = JSON.parse(r.stdout.trim().split("\n").at(-1) ?? "") as AuditHead | Omit<AuditVerify, "exitCode">;
    return "result" in parsed ? { ...parsed, exitCode: r.code } : parsed;
  }
  async auditExport(o: { openDetails?: boolean } = {}): Promise<AuditExport> {
    const r = await this.inServer(["node", "dist/cli/audit.js", "export", ...(o.openDetails ? ["--open-details"] : [])]);
    const { records, verify } = readExport(r);
    return { records, text: r.stdout, verify, exitCode: r.code };
  }
  async auditVerifyViaSeam(o: { expectHeads?: AuditHead[] } = {}): Promise<AuditVerify> {
    const q = (o.expectHeads ?? []).map((h) => `expect=${encodeURIComponent(JSON.stringify(h))}`).join("&");
    const res = await this.seam(`/__test/audit/verify${q ? `?${q}` : ""}`, "GET", undefined, this.hookHeaders());
    if (res.status !== 200) throw new Error(`audit verify route failed: ${String(res.status)}`);
    return { ...((await res.json()) as Omit<AuditVerify, "exitCode">), exitCode: -1 };
  }
  async rerunSetup(): Promise<CommandResult> {
    const r = await this.inServer(["node", "dist/cli/setup.js", "--admin", "conformance-setup-admin"], "conformance-setup-password");
    return { exitCode: r.code, output: `${r.stdout}${r.stderr}` };
  }
  async runSetup(admin: string, password: string): Promise<CommandResult> {
    const r = await this.inServer(["node", "dist/cli/setup.js", "--admin", admin], password);
    return { exitCode: r.code, output: `${r.stdout}${r.stderr}` };
  }
  async finishSetup(): Promise<CommandResult> {
    const r = await this.inServer(["node", "dist/cli/audit.js", "finish-setup"]);
    return { exitCode: r.code, output: `${r.stdout}${r.stderr}` };
  }
  async setupRecord(): Promise<SetupRecord> {
    const dir = process.env["WITAN_CONFORMANCE_D8_SETUP_DIR"];
    if (!dir) throw new Error("WITAN_CONFORMANCE_D8_SETUP_DIR is not set (the conformance run script sets it)");
    const text = (f: string): string => readFileSync(join(dir, f), "utf8");
    const [orgId, tagHex] = text("marker.txt").trim().split(" ");
    if (!orgId || !tagHex) throw new Error("the start marker the run script kept is malformed");
    const stopped = text("stopped.txt");
    return {
      stopped: { exitCode: 1, output: stopped },
      marker: { orgId, tagHex },
      finish: { exitCode: Number(text("finish.code").trim()), output: text("finish.txt") },
      verify: { ...(JSON.parse(text("verify.json").trim().split("\n").filter((l) => l.startsWith("{")).at(-1) ?? "") as Omit<AuditVerify, "exitCode">), exitCode: 0 },
    };
  }
  async performAuditedAction(username: string): Promise<{ status: number; body: unknown }> {
    const res = await this.seam("/__test/audit/action", "POST", { username }, this.hookHeaders());
    const text = await res.text();
    let body: unknown = text;
    try {
      body = JSON.parse(text);
    } catch {
      /* keep the text */
    }
    return { status: res.status, body };
  }
  async sql(db: "item" | "keyring", text: string): Promise<string> {
    const r = await this.exec("docker", ["exec", this.container("WITAN_CONFORMANCE_DB_CONTAINER"), "psql", "-U", "witan", "-d", db === "item" ? "witan" : "witan_keyring", "-v", "ON_ERROR_STOP=1", "-At", "-c", text]);
    if (r.code !== 0) throw new Error(`sql failed: ${r.stderr.trim()}`);
    return r.stdout;
  }
  async sqlAsServing(text: string, db: "item" | "keyring" = "item"): Promise<{ ok: boolean; output: string }> {
    const password = process.env["WITAN_APP_DB_PASSWORD"] ?? "conformance-app-password";
    const r = await this.exec("docker", ["exec", "-e", `PGPASSWORD=${password}`, this.container("WITAN_CONFORMANCE_DB_CONTAINER"), "psql", "-h", "127.0.0.1", "-U", "witan_app", "-d", db === "item" ? "witan" : "witan_keyring", "-v", "ON_ERROR_STOP=1", "-At", "-c", text]);
    return { ok: r.code === 0, output: `${r.stdout}${r.stderr}` };
  }
  async stopServer(): Promise<void> {
    await this.control("stop");
  }
  startServer(): Promise<RestartResult> {
    return this.control("start");
  }
  killServer(): Promise<RestartResult> {
    return this.control("kill");
  }
  startEarlier(): Promise<RestartResult> {
    return this.control("start2b");
  }
  startWith(o: { fault?: string; keyFile?: "removed" }): Promise<RestartResult> {
    return this.control("start", o.fault ?? "-", ...(o.keyFile ? [o.keyFile] : []));
  }
  async startNoWait(): Promise<void> {
    await this.control("start-nowait");
  }
  async loadSplit(itemSnapshot: string, keyringSnapshot: string): Promise<void> {
    const r = await this.control("load-split", itemSnapshot, keyringSnapshot);
    if (r.exitCode !== undefined) throw new Error(`loading ${itemSnapshot} and ${keyringSnapshot} failed: ${r.output}`);
  }
  startLogged(): Promise<RestartResult> {
    return this.control("start-logged");
  }
  async runLogged(args: string[], o: { input?: string; recipient?: string } = {}): Promise<CommandResult> {
    const env = { ...process.env, WITAN_RESTART_TARGET: this.opts.deployment, WITAN_BACKUP_RECIPIENT: o.recipient ?? "" };
    const r = await this.exec("bash", [`${String(process.env["WITAN_CONFORMANCE_REPO_ROOT"])}/scripts/conformance-restart.sh`, "oneshot-logged", ...args], o.input, env);
    return { exitCode: r.code, output: `${r.stdout}${r.stderr}` };
  }
  async runRestore(backupTime: Date): Promise<CommandResult> {
    const r = await this.control("restore-run", backupTime.toISOString());
    return { exitCode: r.exitCode ?? -1, output: r.output };
  }
  async snapshot(name: string): Promise<void> {
    const r = await this.control("snapshot", name);
    if (!r.listening) throw new Error(`snapshot ${name} failed: ${r.output}`);
  }
  rollbackTo(name: string): Promise<RestartResult> {
    return this.control("rollback", name);
  }
  async resetTo(name: string): Promise<void> {
    const r = await this.control("reset", name);
    if (r.exitCode !== undefined) throw new Error(`reset to ${name} failed: ${r.output}`);
  }
  async restoreBackup(name: string, backupTime: Date): Promise<CommandResult> {
    const r = await this.control("restore", name, backupTime.toISOString());
    return { exitCode: r.exitCode ?? -1, output: r.output };
  }
  setAuditFault(target: "audit_append" | "action_write", mode: "error" | "timeout"): Promise<void> {
    return this.fault({ target, mode });
  }
  holdAudit(point: AuditPausePoint): Promise<void> {
    return this.json("/__test/audit-hook", "POST", { point, mode: "hold" }, 204);
  }
  exitAudit(point: AuditPausePoint): Promise<void> {
    return this.json("/__test/audit-hook", "POST", { point, mode: "exit" }, 204);
  }
  async releaseAudit(): Promise<number> {
    return (await this.json<{ released: number }>("/__test/audit-hook/release", "POST")).released;
  }
  async copyAuditLogFromSecondDeployment(): Promise<void> {
    const d2 = process.env["WITAN_CONFORMANCE_D2_DB_CONTAINER"];
    if (!d2) throw new Error("this needs WITAN_CONFORMANCE_D2_DB_CONTAINER (the conformance run script sets it)");
    const dump = await this.exec("docker", ["exec", d2, "pg_dump", "-U", "witan", "-d", "witan", "-t", "audit_records", "--data-only", "--column-inserts"]);
    if (dump.code !== 0) throw new Error(`dumping the second deployment's log failed: ${dump.stderr}`);
    const load = await this.exec("docker", ["exec", "-i", this.container("WITAN_CONFORMANCE_DB_CONTAINER"), "psql", "-U", "witan", "-d", "witan", "-v", "ON_ERROR_STOP=1"], dump.stdout);
    if (load.code !== 0) throw new Error(`loading the second deployment's log failed: ${load.stderr}`);
  }
  async storageSessions(): Promise<string[]> {
    const names: string[] = [];
    for (const db of ["item", "keyring"] as const) {
      const out = await this.sql(db, "select usename from pg_stat_activity where datname = current_database() and usename is not null and application_name <> 'psql'");
      names.push(...out.split("\n").map((l) => l.trim()).filter((l) => l !== ""));
    }
    return names;
  }
}
