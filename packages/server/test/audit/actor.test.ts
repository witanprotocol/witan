// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { RequestCtx } from "../../src/authz/context.js";
import {
  LocalOperatorUnavailable,
  createActors,
  localOperatorActorShape,
  localOperatorActorValue,
  mcpActor,
  pageActor,
  systemActor,
  type Oi34Mode,
} from "../../src/audit/actor.js";

const ctx = { person: "usr_alice", agent: "client-1" } as unknown as RequestCtx;
const fullSession = { id: "s1", handle: "usr_alice", createdAt: new Date(0), secondFactorAt: null } as never;
const recoverySession = { kind: "recovery", handle: "usr_alice" } as never;

describe("actors come from verified context only", () => {
  it("mcpActor takes the person and the client ID of the verified request", () => {
    expect(mcpActor(ctx)).toMatchObject({ kind: "person", actor: "usr_alice", agent: "client-1", session: "mcp" });
  });

  it("pageActor takes a full page session or a recovery session and leaves the agent empty", () => {
    expect(pageActor(fullSession)).toMatchObject({ kind: "person", actor: "usr_alice", agent: "", session: "page" });
    expect(pageActor(recoverySession)).toMatchObject({ kind: "person", actor: "usr_alice", agent: "", session: "recovery" });
  });

  it("systemActor has no actor, no agent and no session", () => {
    expect(systemActor()).toMatchObject({ kind: "system", actor: "", agent: "", session: "none" });
  });

  it("refuses a context with no person", () => {
    expect(() => mcpActor({ person: "", agent: "c" } as unknown as RequestCtx)).toThrow();
    expect(() => pageActor({ kind: "recovery", handle: "" } as never)).toThrow();
  });
});

describe("OI-34: the actor of a local operator is one function and one constant", () => {
  const userInfo = () => ({ username: "deploy" });

  it("A gives the operating system user name, B gives empty, C gives host", () => {
    expect(localOperatorActorValue("A", userInfo)).toBe("deploy");
    expect(localOperatorActorValue("B", userInfo)).toBe("");
    expect(localOperatorActorValue("C", userInfo)).toBe("host");
  });

  it("B and C never call os.userInfo", () => {
    const boom = () => {
      throw new Error("must not be called");
    };
    expect(localOperatorActorValue("B", boom)).toBe("");
    expect(localOperatorActorValue("C", boom)).toBe("host");
  });

  it("a uid with no passwd entry refuses and invents no value", () => {
    const boom = () => {
      throw new Error("ENOENT");
    };
    expect(() => localOperatorActorValue("A", boom)).toThrow(LocalOperatorUnavailable);
    expect(() => localOperatorActorValue("A", () => ({ username: "" }))).toThrow(LocalOperatorUnavailable);
  });

  it("the shape rule follows the mode", () => {
    expect(localOperatorActorShape("A")).toBe("nonempty");
    expect(localOperatorActorShape("B")).toBe("empty");
    expect(localOperatorActorShape("C")).toBe("nonempty");
  });

  for (const mode of ["A", "B", "C"] as Oi34Mode[]) {
    it(`createActors under ${mode} builds the local operator actor with the shape of that mode`, () => {
      const a = createActors({ oi34: mode, userInfo }).localOperatorActor();
      expect(a).toMatchObject({ kind: "local_operator", agent: "", session: "none", localShape: localOperatorActorShape(mode) });
      expect(a.actor).toBe(localOperatorActorValue(mode, userInfo));
    });
  }

  it("never reads USER, LOGNAME or SUDO_USER", () => {
    const saved = { ...process.env };
    process.env.USER = "env-user";
    process.env.LOGNAME = "env-logname";
    process.env.SUDO_USER = "env-sudo";
    try {
      expect(localOperatorActorValue("A", userInfo)).toBe("deploy");
    } finally {
      process.env = saved;
    }
  });
});

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}

describe("import scan", () => {
  const src = new URL("../../src", import.meta.url).pathname;
  const files = walk(src);

  it("os.userInfo is read only in actor.ts", () => {
    const offenders = files.filter((f) => !f.endsWith("audit/actor.ts") && /userInfo\s*\(/.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });

  it("an AuditActor is built only in actor.ts", () => {
    const offenders = files.filter((f) => !f.endsWith("audit/actor.ts") && /as\s+AuditActor\b|<AuditActor>/.test(readFileSync(f, "utf8")));
    expect(offenders).toEqual([]);
  });
});
