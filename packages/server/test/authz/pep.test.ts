// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import type { AccessEvaluationsRequest, Pdp, ResourceSearchRequest } from "../../src/authz/pdp.js";
import {
  AccessUnavailable,
  MAX_SEARCH_PAGES,
  checkCitations,
  checkPrivateWrite,
  checkTargetScope,
  checkVersion,
  readableScopes,
  strictDecisions,
  type PepContext,
  type ScopeInfo,
} from "../../src/authz/pep.js";
import type { Permit, VersionRef } from "../../src/authz/permit.js";

const ORG = "org_1";
const ME = "ph_me";
const OTHER_PRIVATE = "sc_otherprivate";
const MY_PRIVATE = "sc_myprivate";

const version = (over: Partial<VersionRef> = {}): VersionRef => ({ id: "iv_1", scopeId: "sc_fin", status: "published", writerHandle: "ph_w", targetScopeId: null, ...over });

function ctx(pdp: Partial<Pdp>, extra: Partial<PepContext> = {}): PepContext {
  const scopes = new Map<string, ScopeInfo>([
    ["sc_org", { orgId: ORG, kind: "org" }],
    ["sc_fin", { orgId: ORG, kind: "group" }],
    ["sc_foreign", { orgId: "org_other", kind: "group" }],
    [MY_PRIVATE, { orgId: ORG, kind: "private" }],
    [OTHER_PRIVATE, { orgId: ORG, kind: "private" }],
  ]);
  return {
    pdp: { evaluations: async () => ({ evaluations: [{ decision: true }, { decision: true }] }), searchResources: async () => ({ results: [], page: {} }), health: async () => true, ...pdp },
    org: ORG,
    person: ME,
    agent: "agent-1",
    session: "sess",
    privateScopeId: MY_PRIVATE,
    snapshotAt: new Date("2026-12-03T10:00:00Z"),
    scopeInfo: async (ids) => new Map(ids.flatMap((id) => (scopes.has(id) ? [[id, scopes.get(id) as ScopeInfo] as const] : []))),
    versionRefs: async () => [],
    timeoutMs: 50,
    ...extra,
  };
}

const T = { decision: true };
const F = { decision: false };

describe("enforcement validator (REQ-AUTHZ-019, TC-LEAK-060)", () => {
  const malformed: Array<[string, unknown]> = [
    ["a truthy string", { evaluations: [{ decision: "true" }, T] }],
    ["the number 1", { evaluations: [T, { decision: 1 }] }],
    ["null", { evaluations: [T, { decision: null }] }],
    ["a missing decision", { evaluations: [T, {}] }],
    ["an array as decision", { evaluations: [T, { decision: [true] }] }],
    ["one evaluation", { evaluations: [T] }],
    ["three evaluations", { evaluations: [T, T, T] }],
    ["no evaluations", { evaluations: [] }],
    ["no evaluations key", {}],
    ["a single decision object", { decision: true }],
    ["evaluations not an array", { evaluations: { 0: T, 1: T } }],
    ["an evaluation that is not an object", { evaluations: [T, "yes"] }],
    ["an unknown key in an evaluation", { evaluations: [T, { decision: true, bypass: true }] }],
    ["an error in the evaluation context", { evaluations: [T, { decision: true, context: { error: { status: 500 } } }] }],
    ["a context it does not understand", { evaluations: [T, { decision: true, context: { widened: "yes" } }] }],
    ["a context that is not an object", { evaluations: [T, { decision: true, context: "ok" }] }],
    ["a string", "ok"],
    ["null response", null],
    ["undefined response", undefined],
  ];
  it.each(malformed)("%s gives no decisions", (_name, resp) => {
    expect(strictDecisions(resp, 2)).toBeNull();
  });

  it("accepts exactly two boolean decisions, and an explanation-only context", () => {
    expect(strictDecisions({ evaluations: [T, F] }, 2)).toEqual([true, false]);
    expect(strictDecisions({ evaluations: [{ decision: true, context: { id: "x", reason_user: { en: "no" } } }, T] }, 2)).toEqual([true, true]);
  });

  describe("a permit needs two true decisions and nothing else", () => {
    const denyCases: Array<[string, unknown]> = [...malformed, ["one deny", { evaluations: [T, F] }], ["both deny", { evaluations: [F, F] }]];
    it.each(denyCases)("%s", async (_name, resp) => {
      expect(await checkVersion(ctx({ evaluations: async () => resp }), version())).toBeNull();
    });

    it("a transport error, a thrown error and a timeout are deny", async () => {
      expect(await checkVersion(ctx({ evaluations: async () => Promise.reject(new Error("503")) }), version())).toBeNull();
      expect(
        await checkVersion(
          ctx({
            evaluations: () => {
              throw new Error("sync throw");
            },
          }),
          version(),
        ),
      ).toBeNull();
      expect(await checkVersion(ctx({ evaluations: () => new Promise(() => undefined) }), version())).toBeNull();
    });

    it("exactly two true decisions give a permit that names the version, the person and the agent", async () => {
      const p = await checkVersion(ctx({}), version());
      expect(p).toMatchObject({ id: "iv_1", scopeId: "sc_fin", personHandle: ME, agentClientId: "agent-1" });
      expect(Object.isFrozen(p)).toBe(true);
    });
  });

  describe("the request it sends (REQ-AUTHZ-018)", () => {
    it("is one Access Evaluations request with a user and an agent evaluation, deny_on_first_deny, and the four context keys", async () => {
      const seen: AccessEvaluationsRequest[] = [];
      await checkVersion(
        ctx({
          evaluations: async (r) => {
            seen.push(r);
            return { evaluations: [T, T] };
          },
        }),
        version({ status: "pending", scopeId: MY_PRIVATE, targetScopeId: "sc_fin" }),
      );
      expect(seen).toHaveLength(1);
      const r = seen[0] as AccessEvaluationsRequest;
      expect(r.options).toEqual({ evaluations_semantic: "deny_on_first_deny" });
      expect(r.evaluations.map((e) => e.subject)).toEqual([
        { type: "user", id: ME },
        { type: "agent", id: "agent-1" },
      ]);
      for (const e of r.evaluations) {
        expect(e.action).toEqual({ name: "read" });
        expect(e.resource).toEqual({ type: "item", id: "iv_1", properties: { scope: MY_PRIVATE, status: "pending", writer: "ph_w", target_scope: "sc_fin" } });
        expect(Object.keys(e.context).sort()).toEqual(["freshness", "org", "private_scope", "session"]);
        expect(e.context.private_scope).toBe(MY_PRIVATE);
        expect(e.context.org).toBe(ORG);
      }
    });

    it("derives private_scope from the request's own person for each request, never from an earlier one", async () => {
      const seen: string[] = [];
      const pdp: Partial<Pdp> = {
        evaluations: async (r) => {
          seen.push(r.evaluations[0]?.context.private_scope ?? "");
          return { evaluations: [T, T] };
        },
      };
      await checkVersion(ctx(pdp), version());
      await checkVersion(ctx(pdp, { privateScopeId: "sc_someoneelse", person: "ph_other" }), version());
      expect(seen).toEqual([MY_PRIVATE, "sc_someoneelse"]);
    });
  });

  describe("write targets and citations", () => {
    it("checkPrivateWrite and checkTargetScope ask for write_private and propose, and fail closed", async () => {
      const actions: string[] = [];
      const pdp: Partial<Pdp> = {
        evaluations: async (r) => {
          actions.push(`${r.evaluations[0]?.action.name}:${r.evaluations[0]?.resource.properties.scope}`);
          return { evaluations: [T, T] };
        },
      };
      expect(await checkPrivateWrite(ctx(pdp))).toBe(true);
      expect(await checkTargetScope(ctx(pdp), "sc_fin")).toBe(true);
      expect(actions).toEqual([`write_private:${MY_PRIVATE}`, "propose:sc_fin"]);
      expect(await checkPrivateWrite(ctx({ evaluations: async () => ({ evaluations: [T, F] }) }))).toBe(false);
      expect(await checkTargetScope(ctx({ evaluations: async () => "nope" }), "sc_fin")).toBe(false);
    });

    it("citations pass only when every cited version is visible and permitted", async () => {
      const refs = [version({ id: "iv_a" }), version({ id: "iv_b" })];
      const visible = ctx({}, { versionRefs: async (ids) => refs.filter((r) => ids.includes(r.id)) });
      expect(await checkCitations(visible, [])).toBe(true);
      expect(await checkCitations(visible, ["iv_a", "iv_b", "iv_a"])).toBe(true);
      expect(await checkCitations(visible, ["iv_a", "iv_missing"])).toBe(false); // absent or hidden
      const denyB = ctx(
        { evaluations: async (r) => ({ evaluations: r.evaluations[0]?.resource.id === "iv_b" ? [F] : [T, T] }) },
        { versionRefs: async (ids) => refs.filter((r) => ids.includes(r.id)) },
      );
      expect(await checkCitations(denyB, ["iv_a", "iv_b"])).toBe(false); // another writer's pending version, or any other deny
    });
  });
});

describe("scope prefilter (REQ-AUTHZ-020)", () => {
  const page = (ids: string[], next?: string) => ({ results: ids.map((id) => ({ type: "scope", id })), page: next ? { next_token: next } : {} });
  const bySubject = (user: string[], agent: string[]): Partial<Pdp> => ({
    searchResources: async (r: ResourceSearchRequest) => page(r.subject.type === "user" ? user : agent),
  });

  it("takes the intersection of the user's and the agent's search", async () => {
    const r = await readableScopes(ctx(bySubject(["sc_org", "sc_fin", MY_PRIVATE], ["sc_fin", "sc_org"])));
    expect(r).toMatchObject({ scopeIds: ["sc_fin", "sc_org"], privateReadable: false });
  });

  it("the agent may read the caller's private scope only when both searches name it", async () => {
    expect((await readableScopes(ctx(bySubject(["sc_org", MY_PRIVATE], ["sc_org", MY_PRIVATE])))).privateReadable).toBe(true);
    expect((await readableScopes(ctx(bySubject(["sc_org", MY_PRIVATE], ["sc_org"])))).privateReadable).toBe(false);
    expect((await readableScopes(ctx(bySubject(["sc_org"], ["sc_org", MY_PRIVATE])))).privateReadable).toBe(false);
  });

  it("drops a foreign-org ID, an unknown ID, and another person's private scope", async () => {
    const both = ["sc_org", "sc_foreign", OTHER_PRIVATE, "sc_unknown", MY_PRIVATE];
    const r = await readableScopes(ctx(bySubject(both, both)));
    expect(r.scopeIds).toEqual(["sc_org"]);
    expect(r.privateReadable).toBe(true);
    const noOwn = await readableScopes(ctx(bySubject(["sc_org", OTHER_PRIVATE], ["sc_org", OTHER_PRIVATE])));
    expect(noOwn).toMatchObject({ scopeIds: ["sc_org"], privateReadable: false });
  });

  it("follows every page to its end", async () => {
    const pdp: Partial<Pdp> = {
      searchResources: async (r) => {
        const t = r.page?.token;
        if (t === undefined) return page(["sc_org"], "2");
        if (t === "2") return page(["sc_fin"], "3");
        return page(["sc_foreign"]);
      },
    };
    expect(await readableScopes(ctx(pdp))).toMatchObject({ scopeIds: ["sc_fin", "sc_org"], privateReadable: false });
  });

  it("a page that fails gives unavailable, not a smaller result", async () => {
    const failing: Partial<Pdp> = {
      searchResources: async (r) => {
        if (r.page?.token === undefined) return page(["sc_org"], "2");
        throw new Error("page 2 failed");
      },
    };
    await expect(readableScopes(ctx(failing))).rejects.toBeInstanceOf(AccessUnavailable);
  });

  it("more pages than the bound gives unavailable", async () => {
    let calls = 0;
    const endless: Partial<Pdp> = {
      searchResources: async () => {
        calls++;
        return page(["sc_org"], String(calls));
      },
    };
    await expect(readableScopes(ctx(endless))).rejects.toBeInstanceOf(AccessUnavailable);
    expect(calls).toBeLessThanOrEqual(MAX_SEARCH_PAGES * 2);
  });

  it.each([
    ["no results array", { page: {} }],
    ["no page object", { results: [] }],
    ["a result that is not a scope", { results: [{ type: "item", id: "iv_1" }], page: {} }],
    ["a result with no id", { results: [{ type: "scope" }], page: {} }],
    ["a next token that is not a string", { results: [], page: { next_token: 2 } }],
    ["not an object", "x"],
  ])("a malformed search answer (%s) gives unavailable", async (_name, resp) => {
    await expect(readableScopes(ctx({ searchResources: async () => resp }))).rejects.toBeInstanceOf(AccessUnavailable);
  });

  it("a hung search gives unavailable", async () => {
    await expect(readableScopes(ctx({ searchResources: () => new Promise(() => undefined) }))).rejects.toBeInstanceOf(AccessUnavailable);
  });

  it("passes no count or total on, whatever the decision point sends", async () => {
    const r = await readableScopes(ctx({ searchResources: async () => ({ results: [{ type: "scope", id: "sc_org" }], page: { total: 99, count: 1 } }) }));
    expect(Object.keys(r).sort()).toEqual(["memberScopeIds", "privateReadable", "scopeIds"]);
  });
});

describe("the permit type", () => {
  it("cannot be written by hand: a literal object is not a Permit", () => {
    // @ts-expect-error a Permit carries a brand that only authz/pep.ts can supply
    const forged: Permit = { id: "iv_1", scopeId: "sc_fin", status: "published", writerHandle: "ph_w", targetScopeId: null, personHandle: ME, agentClientId: "a" };
    expect(forged.id).toBe("iv_1");
  });
});
