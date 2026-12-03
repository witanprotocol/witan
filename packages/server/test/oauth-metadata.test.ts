// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { describe, expect, it } from "vitest";
import { OffsetClock } from "../src/clock.js";
import { createSessions } from "../src/auth/sessions.js";
import { loadConfig } from "../src/config.js";
import { createPool } from "../src/db/pool.js";
import { BuiltinDirectory } from "../src/directory/builtin.js";
import { buildApp } from "../src/http/app.js";

// Metadata is static: the pool is created lazily and never queried, so no database is needed.
const cfg = loadConfig({ WITAN_PUBLIC_BASE_URL: "https://brain.example.com", DATABASE_URL: "postgres://x:x@127.0.0.1:1/x", WITAN_KEYRING_DATABASE_URL: "postgres://x:x@127.0.0.1:1/k" });
const pool = createPool(cfg);
const app = buildApp({ cfg, pool, directory: new BuiltinDirectory(pool), sessions: createSessions(pool, new OffsetClock()) });

describe("authorization server metadata", () => {
  it("advertises S256 only, CIMD, iss in responses and no registration endpoint (TC-AUTH-015, 017)", async () => {
    const res = await app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" });
    expect(res.statusCode).toBe(200);
    const m = res.json<Record<string, unknown>>();
    expect(m["issuer"]).toBe("https://brain.example.com");
    expect(m["authorization_endpoint"]).toBe("https://brain.example.com/authorize");
    expect(m["token_endpoint"]).toBe("https://brain.example.com/token");
    expect(m["code_challenge_methods_supported"]).toEqual(["S256"]);
    expect(m["client_id_metadata_document_supported"]).toBe(true);
    expect(m["authorization_response_iss_parameter_supported"]).toBe(true);
    expect(m["token_endpoint_auth_methods_supported"]).toEqual(["none"]);
    expect(m["grant_types_supported"]).toEqual(["authorization_code", "refresh_token"]);
    expect(m).not.toHaveProperty("registration_endpoint");
  });

  it("offers exactly the one scope `witan`, never offline_access (TC-AUTH-025)", async () => {
    const m = (await app.inject({ method: "GET", url: "/.well-known/oauth-authorization-server" })).json<
      Record<string, unknown>
    >();
    expect(m["scopes_supported"]).toEqual(["witan"]);
  });

  it("has no registration route", async () => {
    expect((await app.inject({ method: "POST", url: "/register", payload: {} })).statusCode).toBe(404);
  });
});

describe("protected resource metadata", () => {
  it.each(["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"])(
    "%s lists exactly [witan] and this server as authorization server (TC-AUTH-025)",
    async (url) => {
      const res = await app.inject({ method: "GET", url });
      expect(res.statusCode).toBe(200);
      const m = res.json<Record<string, unknown>>();
      expect(m["resource"]).toBe("https://brain.example.com/mcp");
      expect(m["authorization_servers"]).toEqual(["https://brain.example.com"]);
      expect(m["scopes_supported"]).toEqual(["witan"]);
    },
  );
});
