// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { promisify } from "node:util";
import { AccountDriver } from "./accounts.js";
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
  sources: { declared: SourceRef[]; observed: SourceRef[]; chain: SourceRef[] };
  sealed: { format: number; algorithm: number; dekId: string; wrapKind: "person" | "shared"; epochOrKeyVersion: number; keyPresent: boolean } | null;
}

export type FaultTarget = "decision_point" | "directory" | "key_provider" | "embedder" | "read_log_write" | "projection";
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
  | { store: "keyring"; versionId: string; wrapAgeSeconds: number };

/**
 * The step names of a transition and of the sweep at which a test can inject a failure or hold the work (plan Task 1 and Task 16, TC-CRYPT-032).
 * `after_factor_verified` is the hold of Tasks 6 and 7 between a verification and its session or window.
 */
export type TransitionStep = "after_new_wrap" | "after_state_commit" | "before_old_wrap_removal" | "sweep_after_read" | "after_factor_verified";
export interface TransitionFault {
  step: TransitionStep;
  /** `error`: throw once at the step; `exit`: kill the process at the step; `hold`: wait at the step until `releaseHold(step)`. Each fires once. */
  mode: "error" | "exit" | "hold";
}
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
  challengeSeconds: number;
  /** Production values, read from the declared configuration (TC-AUTH-030 (k)). */
  productionLongestWaitSeconds: number;
}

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
  setClock(at: Date): Promise<void>;
  /** Single changes (the seam routes): each touches one thing and leaves the rest of the directory alone. */
  addUser(u: FixtureUser): Promise<void>;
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
  dumps(opts?: { physical?: boolean; extraKeyrings?: boolean }): Promise<StoreDumps>;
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
  /** The server clock as the seam last set it (real time until `setClock` is called; a restart resets it, see assumption 8). */
  serverNow(): Date;
  /** `GET /__test/limits`: N, M, L, the waits and the lifetimes the throttle was configured with for this run. */
  limits(): Promise<Limits>;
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
  operator(tool: "reenable" | "setup", args: string[]): Promise<{ code: number; stdout: string; stderr: string }>;
  /** Runs one SQL statement as the database owner in the database container (storage access, TC-CRYPT-033); the server is stopped by the case. */
  sql(statement: string): Promise<string>;
  /** `DELETE /__test/stewards/:scope/:username` (204): the steward role removed (TC-POIS-012 (a), TC-LEAK-083 (c)). */
  removeSteward(scopeId: string, username: string): Promise<void>;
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
  /** Milliseconds the seam clock is ahead of real time (0 until `setClock`). */
  private clockOffsetMs = 0;
  constructor(
    readonly baseUrl: URL,
    private readonly passwords: Map<string, string> = new Map(),
    private readonly opts: { hookToken?: string | undefined; publicOrigin?: URL | undefined; /** Act on deployment D7's containers (dropReadLogStore, restart, logs, dumps) instead of the main deployment's. */ deployment?: "d7" } = { hookToken: process.env["WITAN_TEST_HOOK_TOKEN"] },
  ) {
    this.accounts = new AccountDriver(
      baseUrl,
      () => this.serverNow(),
      (seconds) => this.setClock(new Date(this.serverNow().getTime() + seconds * 1000)),
      (u) => this.passwords.get(u) ?? "",
      (opts.publicOrigin ?? baseUrl).origin,
    );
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

  async addUser(u: FixtureUser): Promise<void> {
    await this.seamOk("/__test/users", "POST", u);
    this.passwords.set(u.username, u.password);
  }
  deleteUser(username: string): Promise<void> {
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
    const res = await fetch(new URL(path, this.baseUrl), {
      redirect: "manual",
      ...rest,
      headers: { ...credential, ...(headers as Record<string, string> | undefined), ...(jar ? { cookie: jar.header() } : {}) },
    });
    jar?.absorb(res);
    return res;
  }

  async seedDirectory(f: DirectoryFixture): Promise<void> {
    for (const u of f.users) this.passwords.set(u.username, u.password);
    const res = await this.send("/__test/seed-directory", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(f),
    });
    if (res.status !== 204) throw new Error(`seed-directory failed: ${res.status}`);
  }

  async setClock(at: Date): Promise<void> {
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
  async login(user: string): Promise<string> {
    const password = this.passwords.get(user);
    if (password === undefined) throw new Error(`unknown user ${user}; seedDirectory first`);
    const jar = new Jar();
    const page = await this.send("/signin", { jar });
    const login = await this.send("/signin", {
      method: "POST",
      headers: FORM,
      jar,
      body: new URLSearchParams({ ...hidden(await page.text()), username: user, password }),
    });
    if (login.status >= 400) throw new Error(`sign-in failed: ${login.status}`);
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
      if (second.status >= 400) throw new Error(`second step of sign-in failed: ${second.status}`);
    }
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
    const key = this.opts.deployment === "d7" ? name.replace("WITAN_CONFORMANCE_", "WITAN_CONFORMANCE_D7_") : name;
    const c = process.env[key];
    if (!c) throw new Error(`${key} is not set (the conformance run script sets it)`);
    return c;
  }
  async dumps(opts: { physical?: boolean; extraKeyrings?: boolean } = {}): Promise<StoreDumps> {
    const db = this.container("WITAN_CONFORMANCE_DB_CONTAINER");
    const exec = async (args: string[]): Promise<Buffer> => {
      const { stdout } = await run("docker", ["exec", db, ...args], { maxBuffer: 1024 * 1024 * 1024, encoding: "buffer" });
      return stdout;
    };
    const dump = (database: string, ...extra: string[]): Promise<Buffer> => exec(["pg_dump", "-U", "witan", "-d", database, "--inserts", ...extra]);
    const out: StoreDumps = {
      itemStore: await dump("witan", "--exclude-schema=search", "--exclude-schema=readlog"),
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
    try {
      const { stdout } = await run("bash", [`${root}/scripts/conformance-restart.sh`, ...args], { maxBuffer: 64 * 1024 * 1024, env: { ...process.env, ...(this.opts.deployment ? { WITAN_RESTART_TARGET: this.opts.deployment } : {}) } });
      return JSON.parse(stdout) as RestartResult;
    } catch (e) {
      const err = e as { stdout?: string };
      if (err.stdout) return JSON.parse(err.stdout) as RestartResult;
      throw e;
    }
  }
  async restartClean(): Promise<void> {
    const r = await this.restart({ keyFile: "correct", keyring: "correct" });
    if (!r.listening) throw new Error(`restartClean: the server did not come back: ${r.output.slice(0, 500)}`);
  }

  limits(): Promise<Limits> {
    return this.json<Limits>("/__test/limits", "GET");
  }
  sweepOnce(): Promise<void> {
    return this.json("/__test/sweep", "POST", undefined, 204);
  }
  faultTransition(f: TransitionFault): Promise<void> {
    return this.json("/__test/faults", "POST", { target: "transition_step", step: f.step, mode: f.mode }, 204);
  }
  async operator(tool: "reenable" | "setup", args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
    const c = process.env["WITAN_CONFORMANCE_APP_CONTAINER"];
    if (!c) throw new Error("operator needs WITAN_CONFORMANCE_APP_CONTAINER (the conformance run script sets it)");
    try {
      const { stdout, stderr } = await run("docker", ["exec", c, "node", `dist/cli/${tool}.js`, ...args]);
      return { code: 0, stdout, stderr };
    } catch (e) {
      const x = e as { code?: number; stdout?: string; stderr?: string };
      return { code: typeof x.code === "number" ? x.code : 1, stdout: x.stdout ?? "", stderr: x.stderr ?? "" };
    }
  }
  async sql(statement: string): Promise<string> {
    const c = process.env["WITAN_CONFORMANCE_DB_CONTAINER"];
    if (!c) throw new Error("sql needs WITAN_CONFORMANCE_DB_CONTAINER (the conformance run script sets it)");
    const { stdout } = await run("docker", ["exec", c, "psql", "-U", "witan", "-d", "witan", "-At", "-c", statement]);
    return stdout;
  }
  addSteward(scopeId: string, username: string): Promise<void> {
    return this.json("/__test/stewards", "POST", { scope_id: scopeId, username }, 204);
  }
  removeSteward(scopeId: string, username: string): Promise<void> {
    return this.json(`/__test/stewards/${encodeURIComponent(scopeId)}/${encodeURIComponent(username)}`, "DELETE", undefined, 204);
  }
  releaseHold(step: TransitionStep): Promise<void> {
    return this.json("/__test/faults/release", "POST", { step }, 204);
  }
}
