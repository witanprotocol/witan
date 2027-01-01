// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The table of human pages (Task 5, Kai PI7). Every route that returns HTML is registered through `humanRoute`, so one test can walk them all for the
// headers of REQ-SEC-078 and REQ-SEC-028, and the table says which session getter each uses: `page` (a full page session) or `recovery` (the limited
// recovery session of Task 12). A page that should refuse a recovery session says `page`. A POST that says `formOnly` takes only what a browser form sends,
// `application/x-www-form-urlencoded`: any other body (JSON, whose parser keeps the last of two members of one name) is refused before it is parsed, so
// before anything is read, hashed or counted (BP-44 G1, Rex round 2).
import type { FastifyInstance, FastifyReply, FastifyRequest, RouteHandlerMethod } from "fastify";
import { notAFormPage } from "./layout.js";

export type SessionKind = "none" | "page" | "recovery";
export interface HumanPage {
  method: "GET" | "POST";
  path: string;
  session: SessionKind;
  formOnly?: true;
  /** A Brain page: every answer of the route, a redirect and a refusal too, says `private, no-store` (REQ-BRAIN-002, REQ-AUTHZ-039). */
  privateCache?: true;
}

export const HUMAN_PAGES = new Map<string, HumanPage>();

export function humanRoute(app: FastifyInstance, spec: HumanPage, handler: RouteHandlerMethod): void {
  HUMAN_PAGES.set(`${spec.method} ${spec.path}`, spec);
  const onRequest = spec.formOnly ? { onRequest: async (req: FastifyRequest, reply: FastifyReply) => (isForm(req) ? undefined : notAFormPage(reply)) } : {};
  const onSend = spec.privateCache ? { onSend: async (_req: FastifyRequest, reply: FastifyReply) => void reply.header("cache-control", "private, no-store") } : {};
  // No HEAD route beside a GET: it would run the whole page, and record what the page shows, for a request that shows nothing.
  app.route({ method: spec.method, url: spec.path, exposeHeadRoute: false, handler, ...onRequest, ...onSend });
}

const isForm = (req: FastifyRequest): boolean => (req.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase() === "application/x-www-form-urlencoded";
