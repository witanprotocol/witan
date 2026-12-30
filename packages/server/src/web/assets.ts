// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Self-hosted files for the human pages (`script-src 'self'`, no inline style or script). A fixed allow-list of files built into the image: the name in
// the request is looked up in it and never joined to a path.
import { readFileSync } from "node:fs";
import type { FastifyInstance } from "fastify";

const FILES: Record<string, { type: string; file: string }> = {
  "witan.css": { type: "text/css; charset=utf-8", file: "witan.css" },
  // The tab icon: the mark on its green tile (site/favicon.svg).
  "icon.svg": { type: "image/svg+xml; charset=utf-8", file: "icon.svg" },
  "webauthn.js": { type: "text/javascript; charset=utf-8", file: "webauthn.js" },
  "passkey-register.js": { type: "text/javascript; charset=utf-8", file: "passkey-register.js" },
  // The admin page (slice 3): its stylesheet and the kept-heads reader of the log check (REQ-ADM-061).
  "admin.css": { type: "text/css; charset=utf-8", file: "admin.css" },
  "admin-heads.js": { type: "text/javascript; charset=utf-8", file: "admin-heads.js" },
};

export function registerAssets(app: FastifyInstance): void {
  const loaded = new Map<string, Buffer>();
  for (const [name, f] of Object.entries(FILES)) loaded.set(name, readFileSync(new URL(`./assets/${f.file}`, import.meta.url)));
  // The pages name their icon; a browser that still asks here gets an answer with no content, so it is not logged as an error.
  app.get("/favicon.ico", async (_req, reply) => reply.code(204).header("cache-control", "public, max-age=86400").send());
  app.get("/assets/:name", async (req, reply) => {
    const name = (req.params as { name: string }).name;
    const entry = Object.hasOwn(FILES, name) ? FILES[name] : undefined;
    const body = loaded.get(name);
    if (!entry || !body) return reply.code(404).header("content-type", "text/plain; charset=utf-8").header("x-content-type-options", "nosniff").send("not found");
    return reply
      .code(200)
      .header("content-type", entry.type)
      .header("cache-control", "public, max-age=3600")
      .header("x-content-type-options", "nosniff")
      .send(body);
  });
}
