// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Whether a person opened a page themselves (spec/brain-page.md REQ-BRAIN-009, REQ-WRT-029 item 7). What a page shows is recorded and can bear on later notes, so
// neither another site nor the browser on its own may open one.
import type { FastifyRequest } from "fastify";

/** A page the browser asked for on its own (`Sec-Purpose`, and `Purpose` of older browsers). */
export const isPreload = (req: FastifyRequest): boolean =>
  [req.headers["sec-purpose"], req.headers["purpose"]].flat().some((v) => v !== undefined && /(?:^|[\s,;])prefetch(?:$|[\s,;])/i.test(v));

/** A request of a script, a frame or the like, whose answer nobody sees as a page. A browser that does not say is taken to open a page. */
export const isBackground = (req: FastifyRequest): boolean => (req.headers["sec-fetch-dest"] ?? "document") !== "document";

/** Whether the person opened this address from a page of this server or from the browser itself. */
export const isOwnNavigation = (req: FastifyRequest): boolean => req.headers["sec-fetch-site"] === "same-origin" || req.headers["sec-fetch-site"] === "none";

/** Where a request for a list goes that did not come from a page of this server or from the browser itself: Home, which shows no title. */
export const HOME = "/brain";

/** Whether this path (with its query) is the address of a list: the approval queue, or a Brain page that is neither Home nor one note. */
export function isListAddress(path: string): boolean {
  let p: string;
  try {
    p = decodeURIComponent(path.split("?")[0] ?? "");
  } catch {
    return true;
  }
  return p === "/approvals" || (p.startsWith("/brain/") && !/^\/brain\/notes\/[^/]+$/.test(p));
}
