// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness of the admin page tests: a Fastify app with the cookie and form-body plugins, the admin routes of one page module, and in-memory fakes of
// `AdminServices` (plan Tasks 1 and 15 to 21). A cookie value picks the request class: `admin`, `member`, `binding`, `recovery`, or none (signed out).
import cookie from "@fastify/cookie";
import formbody from "@fastify/formbody";
import Fastify, { type FastifyInstance } from "fastify";
import { vi } from "vitest";
import { notBuiltServices, type AdminActor, type AdminServices } from "../../../src/admin/api.js";
import { SESSION_COOKIE } from "../../../src/auth/sessions.js";
import type { Config } from "../../../src/config.js";
import { registerAssets } from "../../../src/web/assets.js";
import type { AdminDeps } from "../../../src/web/admin/index.js";
import { CSRF_COOKIE } from "../../../src/web/signin.js";

export const ACTOR = { handle: "7K3M9QXA2BHD4TRW6YJC", pageSessionId: "page-session-1" } as unknown as AdminActor;
export const CSRF = "csrf-value-for-tests-0123456789abcdef0123456789";
export const FRESH = { name: "sam", status: { state: "fresh", until: "2026-12-07T14:32:00.000Z" } } as const;

export type Over = { [K in keyof AdminServices]?: AdminServices[K] extends (...a: never[]) => unknown ? AdminServices[K] : Partial<AdminServices[K]> };

/** Every method rejects `NotBuiltYet` except the shell's own calls and what a test passes in. */
export function fakeServices(over: Over = {}): AdminServices {
  const base = notBuiltServices() as unknown as Record<string, unknown>;
  const defaults = {
    access: vi.fn(async (c: string) => {
      switch (c) {
        case "admin": return { kind: "admin", actor: ACTOR };
        case "member": return { kind: "not_admin" };
        case "binding": return { kind: "binding" };
        case "recovery": return { kind: "recovery" };
        default: return { kind: "signed_out" };
      }
    }),
    banners: vi.fn(async () => ({ testBuild: false })),
    changeStatus: vi.fn(async () => FRESH),
    draft: vi.fn(async () => null),
    moved: vi.fn(async () => false),
  };
  const out: Record<string, unknown> = { ...base, ...defaults };
  for (const [k, v] of Object.entries(over)) out[k] = typeof v === "function" ? v : { ...((out[k] as object | undefined) ?? {}), ...(v as object) };
  return out as unknown as AdminServices;
}

export interface Harness {
  app: FastifyInstance;
  services: AdminServices;
  deps: AdminDeps;
  get(path: string, who?: string): Promise<{ status: number; headers: Record<string, unknown>; body: string }>;
  /** A form POST with the anti-CSRF value of a browser that holds the cookie. */
  post(path: string, fields: Record<string, string | string[]>, who?: string, opts?: { csrf?: boolean; contentType?: string; raw?: string; headers?: Record<string, string> }): Promise<{ status: number; headers: Record<string, unknown>; body: string }>;
  close(): Promise<void>;
}

const cookieHeader = (who: string | undefined): string => [who ? `${SESSION_COOKIE}=${who}` : "", `${CSRF_COOKIE}=${CSRF}`].filter(Boolean).join("; ");

export async function makeApp(register: (app: FastifyInstance, deps: AdminDeps) => void, over: Over = {}, extra: Partial<AdminDeps> = {}): Promise<Harness> {
  const app = Fastify();
  await app.register(cookie);
  await app.register(formbody);
  registerAssets(app);
  const services = fakeServices(over);
  const deps = { cfg: { publicBaseUrl: new URL("https://brain.example.com/") } as unknown as Config, sessions: {} as never, clock: { now: () => new Date("2026-12-07T14:00:00Z") } as never, services, testBuild: true, fakeResolver: true, ...extra } as AdminDeps;
  register(app, deps);
  await app.ready();
  const run = async (r: Promise<{ statusCode: number; headers: Record<string, unknown>; body: string }>) => {
    const x = await r;
    return { status: x.statusCode, headers: x.headers, body: x.body };
  };
  return {
    app,
    services,
    deps,
    get: (path, who) => run(app.inject({ method: "GET", url: path, headers: { cookie: cookieHeader(who) } })),
    post: (path, fields, who, opts = {}) => {
      const body = new URLSearchParams();
      if (opts.csrf !== false) body.append("csrf", CSRF);
      for (const [k, v] of Object.entries(fields)) for (const one of [v].flat()) body.append(k, one);
      return run(app.inject({ method: "POST", url: path, headers: { cookie: cookieHeader(who), "content-type": opts.contentType ?? "application/x-www-form-urlencoded", ...opts.headers }, payload: opts.raw ?? body.toString() }));
    },
    close: () => app.close(),
  };
}

/** The text of a page with the markup removed, for assertions on what a person reads. */
export const textOf = (body: string): string => body.replace(/<\/?bdi[^>]*>/g, "").replace(/<[^>]*>/g, " ").replace(/&#39;/g, "'").replace(/&#34;/g, '"').replace(/&#60;/g, "<").replace(/&#62;/g, ">").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
