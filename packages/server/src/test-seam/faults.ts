// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Fault injection for the conformance suite (REQ-SEC-068, plan Task 9): the decision point, the directory, the key provider, the embedder, the read log
// write, the read audit write, the copy that an erase keeps and the projection can each be made to fail or answer wrongly, so a case can show that the server then answers `unavailable` and returns nothing
// (REQ-AUTHZ-043, TC-LEAK-039, 060 to 062, 078). The wrappers are handed to `createServer` by the test entry point only; the release entry point passes none.
import type { FastifyInstance } from "fastify";
import type { Pool, PoolClient } from "pg";
import { PDP_TIMEOUT_MS } from "../authz/pep.js";
import type { Pdp } from "../authz/pdp.js";
import { KeyServiceUnavailable } from "../crypto/key-service.js";
import type { KeyProvider } from "../crypto/provider.js";
import type { Directory, DirectoryFacts, PersonHandle } from "../directory/types.js";
import type { Embedder } from "../search/embedder.js";

export const FAULT_TARGETS = ["decision_point", "directory", "key_provider", "embedder", "read_log_write", "read_audit_write", "erased_sources_write", "projection", "audit_append", "action_write", "sign_in_entry_handle_unchecked"] as const;
export type FaultTarget = (typeof FAULT_TARGETS)[number];
export const FAULT_MODES = ["error", "timeout", "http_500", "respond"] as const;
export type FaultMode = (typeof FAULT_MODES)[number];

export interface Fault {
  target: FaultTarget;
  mode: FaultMode;
  /** `respond`: the body the target answers with instead. */
  response?: unknown;
  /** Succeed for the calls before this one and fail from it on (1 is the first call). Decision point and directory only. */
  failFromCall?: number;
  /** `item_evaluations`: only Access Evaluations that name an item, so the context check before the lookup still succeeds. */
  appliesTo?: "item_evaluations";
}

/**
 * The named points at which a test may stop or fail a step of the server (transitions, the sweep, a verified factor, from slice 2d the credential entry
 * steps, and from slice 3 the admin actions, the signing key change, the setup page and the alert write). Each fires once.
 */
export const STEP_NAMES = [
  "after_new_wrap",
  "after_state_commit",
  "before_old_wrap_removal",
  "sweep_after_read",
  "read_before_wrap_lookup",
  "after_factor_verified",
  "after_commit_before_floor",
  // Slice 2d: a credential's lookup entry was inserted and the record change has not committed; a change committed and the entry of a removed credential
  // is not yet deleted; an assertion read the account's status on its transaction (Task 6).
  "after_cred_entry_insert",
  "after_commit_before_entry_removal",
  "after_status_read",
  // Slice 3: the admin actions, the signing key change, the setup page and the alert write.
  "admin_after_form_consumed",
  "admin_before_commit",
  "signing_key_after_audit",
  "setup_after_code_verified",
  "setup_in_locked_change",
  "alert_before_write",
] as const;
export type StepName = (typeof STEP_NAMES)[number];
export const STEP_MODES = ["error", "exit", "hold"] as const;
export type StepMode = (typeof STEP_MODES)[number];

/**
 * Step faults (Task 16): `error` throws once at the step, `exit` ends the process there, `hold` waits there until `release`. The release build has no
 * such hook: only the test entry point hands `hook` to the transition, the sweep and the factor check.
 */
export class StepFaults {
  private readonly armed = new Map<StepName, StepMode>();
  private readonly held = new Map<StepName, () => void>();
  /** `exit` ends the process; a test passes its own. */
  constructor(private readonly exit: () => void = () => process.exit(137)) {}

  arm(step: StepName, mode: StepMode): void {
    this.armed.set(step, mode);
  }

  /** Called by the server at each named point. Fires the armed fault for this step once, then it is gone. */
  async hook(step: StepName): Promise<void> {
    const mode = this.armed.get(step);
    if (mode === undefined) return;
    this.armed.delete(step);
    if (mode === "error") throw new Error(`injected fault: ${step}`);
    if (mode === "exit") {
      this.exit();
      return;
    }
    await new Promise<void>((resolve) => this.held.set(step, resolve));
  }

  /** Lets a call that waits at `step` go on. False when nothing waits there. */
  release(step: StepName): boolean {
    const resume = this.held.get(step);
    if (!resume) return false;
    this.held.delete(step);
    resume();
    return true;
  }

  clear(): void {
    this.armed.clear();
    for (const step of [...this.held.keys()]) this.release(step);
  }
}

/** The faults now in force and the Resource Search page size setting. One instance per test server. */
export class Faults {
  readonly steps: StepFaults;
  constructor(steps: StepFaults = new StepFaults()) {
    this.steps = steps;
  }
  private readonly active = new Map<FaultTarget, Fault>();
  /** The page size Resource Search answers with, so a case can make page 1 succeed and page 2 fail. Null: the decision point's own size. */
  pageSize: number | null = null;
  /** Directory calls since the directory fault was set. */
  directoryCalls = 0;

  get(target: FaultTarget): Fault | undefined {
    return this.active.get(target);
  }
  set(f: Fault): void {
    this.active.set(f.target, f);
    if (f.target === "directory") this.directoryCalls = 0;
  }
  clear(): void {
    this.steps.clear();
    this.active.clear();
    this.pageSize = null;
    this.directoryCalls = 0;
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const only = (o: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(o).every((k) => keys.includes(k));

/** What a faulty target does: answer with the given body, or fail (after a delay longer than the caller's bound for `timeout`). */
export async function misbehave(f: Fault, delayMs: number): Promise<unknown> {
  if (f.mode === "respond") return f.response;
  if (f.mode === "timeout") await new Promise<void>((resolve) => setTimeout(resolve, delayMs));
  throw new Error(`injected fault: ${f.target} ${f.mode}`);
}

export function wrapPdp(faults: Faults): (pdp: Pdp) => Pdp {
  const late = PDP_TIMEOUT_MS + 500;
  return (pdp) => {
    // Resource Search calls of this request, per subject: `failFromCall: 2` lands on the second page of each subject's search.
    const searchCalls = new Map<string, number>();
    return {
      async evaluations(req, records) {
        const f = faults.get("decision_point");
        const namesItem = Array.isArray(req.evaluations) && req.evaluations.some((e) => e.resource?.id !== "new");
        if (f && f.failFromCall === undefined && (f.appliesTo !== "item_evaluations" || namesItem)) return misbehave(f, late);
        return pdp.evaluations(req, records);
      },
      async searchResources(req) {
        const n = (searchCalls.get(req.subject?.type ?? "") ?? 0) + 1;
        searchCalls.set(req.subject?.type ?? "", n);
        const f = faults.get("decision_point");
        // `respond` answers a search with the same body too: an Access Evaluations body is a wrong-shaped answer to a Resource Search, which the PEP must treat as a failure.
        if (f && f.appliesTo === undefined && (f.failFromCall === undefined || n >= f.failFromCall)) return misbehave(f, late);
        const size = faults.pageSize;
        return pdp.searchResources(size === null ? req : { ...req, page: { ...req.page, limit: size } });
      },
      async health() {
        const f = faults.get("decision_point");
        if (f && f.failFromCall === undefined && f.appliesTo === undefined && f.mode !== "respond") await misbehave(f, late);
        return pdp.health();
      },
    };
  };
}

/** The directory the tools' request context reads (sign-in keeps the real one). */
export function wrapDirectory(faults: Faults): (d: Directory) => Directory {
  return (d) => ({
    authenticate: (username, password) => d.authenticate(username, password),
    lookupAccount: (username) => d.lookupAccount(username),
    verifyPassword: (hash, password) => d.verifyPassword(hash, password),
    ...(d.verifyAccount ? { verifyAccount: (handle: PersonHandle | null, typedName: string, password: string) => d.verifyAccount?.(handle, typedName, password) as ReturnType<NonNullable<Directory["verifyAccount"]>> } : {}),
    async facts(handle: PersonHandle, within?: Pick<PoolClient, "query">): Promise<DirectoryFacts> {
      const f = faults.get("directory");
      if (f) {
        faults.directoryCalls += 1;
        if (faults.directoryCalls >= (f.failFromCall ?? 1)) return (await misbehave(f, PDP_TIMEOUT_MS + 500)) as DirectoryFacts;
      }
      return d.facts(handle, within);
    },
  });
}

export function wrapEmbedder(faults: Faults): (e: Embedder) => Embedder {
  return (e) => ({
    get modelId() {
      return e.modelId;
    },
    healthy: async () => (faults.get("embedder") ? false : (await e.healthy?.()) ?? true),
    async embed(texts) {
      const f = faults.get("embedder");
      if (f) await misbehave(f, PDP_TIMEOUT_MS + 500);
      return e.embed(texts);
    },
  });
}

/** The provider the key service refreshes through: while the fault is on, every call to it fails, as if the provider could not be reached. */
export function wrapProvider(faults: Faults): (p: KeyProvider) => KeyProvider {
  const down = (): void => {
    if (faults.get("key_provider")) throw new Error("injected fault: key_provider unreachable");
  };
  return (p) => ({
    type: p.type,
    currentKekId() {
      down();
      return p.currentKekId();
    },
    wrap(plain, ctx) {
      down();
      return p.wrap(plain, ctx);
    },
    unwrap(kekId, kekVersion, blob, ctx) {
      down();
      return p.unwrap(kekId, kekVersion, blob, ctx);
    },
    describe: () => p.describe(),
  });
}

/** The server-wide health the request context checks: a projection fault makes the projection read as not ready. */
export function wrapHealth(faults: Faults): <H extends { projection?: () => boolean | Promise<boolean> }>(h: H) => H {
  return (h) => ({ ...h, projection: async () => (faults.get("projection") ? false : (await h.projection?.()) ?? true) });
}

// The read log write, the read audit write, the copy that an erase keeps and the projection write are faults of the stores themselves: a trigger that refuses every insert, in the test database only, removed
// when the faults are cleared. No release code names them.
const TRIGGER = "witan_seam_fault";
const STORES = { read_log_write: "readlog.entries", read_audit_write: "read_audit", erased_sources_write: "erased_sources", projection: "search.entries" } as const;

async function setStoreFault(pool: Pool, target: keyof typeof STORES, on: boolean): Promise<void> {
  const table = STORES[target];
  await pool.query(`drop trigger if exists ${TRIGGER} on ${table}`);
  if (!on) return;
  await pool.query(`create or replace function public.${TRIGGER}() returns trigger language plpgsql as $$ begin raise exception 'injected fault'; end $$`);
  await pool.query(`create trigger ${TRIGGER} before insert on ${table} for each row execute function public.${TRIGGER}()`);
}

export function registerFaults(app: FastifyInstance, d: { pool: Pool; faults: Faults }): void {
  const { pool, faults } = d;
  const bad = { error: "bad_request" };

  app.post("/__test/faults", async (req, reply) => {
    const b = req.body;
    if (!isObject(b)) return reply.code(400).send(bad);
    // The Resource Search page size is a setting, sent through the same route.
    if (b["setting"] === "resource_search_page_size") {
      const v = b["value"];
      if (v === null) faults.pageSize = null;
      else if (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 100) faults.pageSize = v;
      else return reply.code(400).send(bad);
      return reply.code(204).send();
    }
    if (b["target"] === "transition_step") {
      const { step, mode } = b;
      if (!only(b, ["target", "step", "mode"]) || typeof step !== "string" || !(STEP_NAMES as readonly string[]).includes(step) || typeof mode !== "string" || !(STEP_MODES as readonly string[]).includes(mode)) {
        return reply.code(400).send(bad);
      }
      faults.steps.arm(step as StepName, mode as StepMode);
      return reply.code(204).send();
    }
    const { target, mode, failFromCall, appliesTo } = b;
    if (
      typeof target !== "string" || !(FAULT_TARGETS as readonly string[]).includes(target) ||
      typeof mode !== "string" || !(FAULT_MODES as readonly string[]).includes(mode) ||
      (failFromCall !== undefined && !(typeof failFromCall === "number" && Number.isInteger(failFromCall) && failFromCall >= 1)) ||
      (appliesTo !== undefined && appliesTo !== "item_evaluations") ||
      (mode === "respond" && b["response"] === undefined)
    ) {
      return reply.code(400).send(bad);
    }
    const t = target as FaultTarget;
    // The audit targets fail the append (`error`, `timeout`) or throw after it and before the commit (`action_write`, `error`): nothing to answer with.
    if ((t === "audit_append" && mode !== "error" && mode !== "timeout") || (t === "action_write" && mode !== "error")) return reply.code(400).send(bad);
    // Slice 2d (decision #287): the guard's missing check, on or off; `error` is its one mode.
    if (t === "sign_in_entry_handle_unchecked" && mode !== "error") return reply.code(400).send(bad);
    // Call counts and item-only faults make sense where calls are counted or named; elsewhere they would silently do nothing.
    if ((failFromCall !== undefined && t !== "decision_point" && t !== "directory") || (appliesTo !== undefined && t !== "decision_point")) return reply.code(400).send(bad);
    faults.set({ target: t, mode: mode as FaultMode, ...(b["response"] !== undefined ? { response: b["response"] } : {}), ...(failFromCall !== undefined ? { failFromCall: failFromCall as number } : {}), ...(appliesTo !== undefined ? { appliesTo } : {}) });
    if (t === "read_log_write" || t === "read_audit_write" || t === "erased_sources_write" || t === "projection") await setStoreFault(pool, t, true);
    return reply.code(204).send();
  });

  // Lets the call that is held at a step go on. 409 when nothing is held there, so a case that expects a hold sees that it was not reached.
  app.post("/__test/faults/release", async (req, reply) => {
    const b = req.body;
    const step = isObject(b) && only(b, ["step"]) ? b["step"] : undefined;
    if (typeof step !== "string" || !(STEP_NAMES as readonly string[]).includes(step)) return reply.code(400).send(bad);
    return faults.steps.release(step as StepName) ? reply.code(204).send() : reply.code(409).send({ error: "nothing_held" });
  });

  app.delete("/__test/faults", async (_req, reply) => {
    faults.clear();
    for (const t of Object.keys(STORES) as (keyof typeof STORES)[]) await setStoreFault(pool, t, false);
    return reply.code(204).send();
  });
}

/**
 * The start-up fault points of the one-time directory upgrade (BP-33 Tasks 11 and 12), read from `WITAN_TEST_FAULT` once at start-up, in the test build only.
 * No listener exists while the upgrade runs, so a seam route cannot set these. The mode is always exit: the process stops with status 70, as a crash would,
 * and the next start resumes. Values: `upgrade_after_accounts:<k>` (after k accounts are sealed and committed, k at least 1) and `upgrade_after_cutover`.
 */
export interface UpgradeFaults {
  afterAccount?: (sealedInThisRun: number) => void;
  afterCutover?: () => void;
  credentialBackfill?: () => void;
}
export function upgradeFaultsFromEnv(env: NodeJS.ProcessEnv): UpgradeFaults {
  const v = env["WITAN_TEST_FAULT"];
  if (!v) return {};
  const crash = (): never => process.exit(70);
  const m = /^upgrade_after_accounts:(\d+)$/.exec(v);
  if (m && Number(m[1]) >= 1) {
    const k = Number(m[1]);
    return { afterAccount: (n) => void (n === k && crash()) };
  }
  if (v === "upgrade_after_cutover") return { afterCutover: () => crash() };
  // Slice 2d: the start-time credential entry step finds the key service down, so the start refuses before anything listens.
  if (v === "credential_backfill_unavailable") {
    return {
      credentialBackfill: () => {
        throw new KeyServiceUnavailable();
      },
    };
  }
  throw new Error("WITAN_TEST_FAULT names no start-up fault point");
}
