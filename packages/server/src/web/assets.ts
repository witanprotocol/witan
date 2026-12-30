// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Self-hosted files for the human pages (`script-src 'self'`, no inline style or script). A fixed allow-list of files built into the image: the name in
// the request is looked up in it and never joined to a path.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { FastifyInstance } from "fastify";

const FILES: Record<string, { type: string; file: string }> = {
  "witan.css": { type: "text/css; charset=utf-8", file: "witan.css" },
  // The tab icon: the mark on its green tile (site/favicon.svg).
  "icon.svg": { type: "image/svg+xml; charset=utf-8", file: "icon.svg" },
  "webauthn.js": { type: "text/javascript; charset=utf-8", file: "webauthn.js" },
  "passkey-register.js": { type: "text/javascript; charset=utf-8", file: "passkey-register.js" },
  // The Brain pages.
  "brain.css": { type: "text/css; charset=utf-8", file: "brain.css" },
  // The admin page (slice 3): its stylesheet and the kept-heads reader of the log check (REQ-ADM-061).
  "admin.css": { type: "text/css; charset=utf-8", file: "admin.css" },
  "admin-heads.js": { type: "text/javascript; charset=utf-8", file: "admin-heads.js" },
};

const read = (f: { file: string }): Buffer => readFileSync(new URL(`./assets/${f.file}`, import.meta.url));

/** Read once: the address a page names and the bytes the route serves come from the same build. */
const loaded = new Map<string, Buffer>(Object.entries(FILES).map(([name, f]) => [name, read(f)]));

const digest = (body: Buffer): string => createHash("sha256").update(body).digest("hex").slice(0, 12);

/**
 * The address a page names a sheet or a script by: the name and a digest of its content. A browser keeps an asset for an hour, so without it a page served just after
 * an upgrade would wear the old sheet. The route looks up the name alone; the query only decides whether the answer may be kept.
 */
export function assetUrl(name: string): string {
  const body = loaded.get(name);
  if (!body) throw new Error(`unknown asset: ${name}`);
  return `/assets/${name}?v=${digest(body)}`;
}

export function registerAssets(app: FastifyInstance): void {
  // The pages name their icon; a browser that still asks here gets an answer with no content, so it is not logged as an error.
  app.get("/favicon.ico", async (_req, reply) => reply.code(204).header("cache-control", "public, max-age=86400").send());
  app.get("/assets/:name", async (req, reply) => {
    const name = (req.params as { name: string }).name;
    // A page of another build names a digest this one does not hold: it gets these bytes, but no browser may keep them under that name.
    const v = (req.query as { v?: unknown }).v;
    const entry = Object.hasOwn(FILES, name) ? FILES[name] : undefined;
    const body = loaded.get(name);
    if (!entry || !body) return reply.code(404).header("content-type", "text/plain; charset=utf-8").header("x-content-type-options", "nosniff").send("not found");
    return reply
      .code(200)
      .header("content-type", entry.type)
      .header("cache-control", v === undefined || v === digest(body) ? "public, max-age=3600" : "no-store")
      .header("x-content-type-options", "nosniff")
      .send(body);
  });
}
