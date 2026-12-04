// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The table of human pages (Task 5, Kai PI7). Every route that returns HTML is registered through `humanRoute`, so one test can walk them all for the
// headers of REQ-SEC-078 and REQ-SEC-028, and the table says which session getter each uses: `page` (a full page session) or `recovery` (the limited
// recovery session of Task 12). A page that should refuse a recovery session says `page`.
import type { FastifyInstance, RouteHandlerMethod } from "fastify";

export type SessionKind = "none" | "page" | "recovery";
export interface HumanPage {
  method: "GET" | "POST";
  path: string;
  session: SessionKind;
}

export const HUMAN_PAGES = new Map<string, HumanPage>();

export function humanRoute(app: FastifyInstance, spec: HumanPage, handler: RouteHandlerMethod): void {
  HUMAN_PAGES.set(`${spec.method} ${spec.path}`, spec);
  app.route({ method: spec.method, url: spec.path, handler });
}
