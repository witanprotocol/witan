// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Test-only: GET /__test/agent-texts declares the text each kind of page shows for a fact about an agent (spec/security/conformance-cases.md section 1,
// "Declared agent texts"), so TC-AUTH-016 and TC-AUTH-059 find the warning, the level, the status, the mark of a chosen name and the registration note
// without guessing the words. Content-free: the server's own copy, no client value. Every text is the page's own constant, so a copy change cannot
// leave a declaration behind; test/test-seam-agent-texts.test.ts checks that no text of a kind of page is part of another or of a harness host.
import type { FastifyInstance } from "fastify";
import { CONSENT_TEXT } from "../oauth/authorize.js";
import { AGENT_STATUS, LEVELS, QUEUE_WARNINGS, warningFor } from "../web/approval.js";
import { AGENT_WARNING_TEXTS, AGENTS } from "../web/admin/copy.js";
import { CHOSEN_MARK } from "../web/html.js";

export interface PageAgentTexts {
  /** Every wording of the warning for an A3 client and for an A4 client; none for a page that has no level. */
  warning: { A3: string[]; A4: string[] };
  /** The text of each assurance level, as the page's `innerText` holds it. */
  level: { A1: string[]; A2: string[]; A3: string[]; A4: string[] };
  /** The text of each registry status. */
  status: { new: string[]; approved: string[]; blocked: string[] };
  /** Each wording of the mark of a chosen name (REQ-PRIN-013 item 3), the phrase of item 6 included. */
  mark: string[];
  /** The note that the deployment registered the client (item 1). */
  registered: string[];
}
export type AgentTexts = Record<"consent" | "approval" | "admin", PageAgentTexts>;

const CALLS_ITSELF = "calls itself";
/** The version page's running text of the warning (`warning: ...`, and the wording with the level that is now worse), then the queue entry's block. */
const approvalWarning = (l: "A3" | "A4"): string[] => [warningFor(l, l), warningFor(l, "A1"), QUEUE_WARNINGS[l]].filter((w): w is string => typeof w === "string");

export function agentTexts(): AgentTexts {
  const level = (l: string): string => LEVELS[l] ?? l;
  return {
    consent: {
      warning: { A3: [CONSENT_TEXT.a3Warning], A4: [CONSENT_TEXT.a4Warning] },
      level: { A1: [], A2: [], A3: [], A4: [] },
      status: { new: [], approved: [], blocked: [] },
      mark: [CHOSEN_MARK],
      registered: [CONSENT_TEXT.registered],
    },
    approval: {
      warning: { A3: approvalWarning("A3"), A4: approvalWarning("A4") },
      level: { A1: [level("A1")], A2: [level("A2")], A3: [level("A3")], A4: [level("A4")] },
      status: { new: [AGENT_STATUS["new"] ?? ""], approved: [AGENT_STATUS["approved"] ?? ""], blocked: [AGENT_STATUS["blocked"] ?? ""] },
      mark: [CHOSEN_MARK, CALLS_ITSELF],
      registered: [CONSENT_TEXT.registered],
    },
    admin: {
      warning: { A3: [...AGENT_WARNING_TEXTS.A3], A4: [...AGENT_WARNING_TEXTS.A4] },
      level: { A1: [AGENTS.level.A1], A2: [AGENTS.level.A2], A3: [AGENTS.level.A3], A4: [AGENTS.level.A4] },
      status: { new: [AGENTS.statusNew], approved: [AGENTS.statusApproved], blocked: [AGENTS.statusBlocked] },
      mark: [CHOSEN_MARK, CALLS_ITSELF],
      registered: [AGENTS.nameGivenNote, AGENTS.preregistered],
    },
  };
}

export function registerAgentTexts(app: FastifyInstance): void {
  app.get("/__test/agent-texts", async () => agentTexts());
}
