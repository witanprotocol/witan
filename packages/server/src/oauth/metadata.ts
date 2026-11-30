// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { FastifyInstance } from "fastify";
import type { Config } from "../config.js";
import { issuerOf, OAUTH_SCOPE, resourceOf, type TokenService } from "./tokens.js";

export function registerMetadata(app: FastifyInstance, cfg: Config, tokens: TokenService): void {
  const issuer = issuerOf(cfg);

  app.get("/.well-known/oauth-authorization-server", async () => ({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    revocation_endpoint: `${issuer}/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    // private_key_jwt is not advertised until it is implemented (ruling #62, TC-AUTH-017 is a known skip).
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: [OAUTH_SCOPE],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true,
    // No registration_endpoint: dynamic client registration is off (REQ-SEC-004).
  }));

  // Public keys only (REQ-SEC-007). A DB outage propagates to the app handler (503).
  app.get("/.well-known/jwks.json", async (_req, reply) => reply.header("cache-control", "public, max-age=300").send(await tokens.publicJwks()));

  const resource = () => ({
    resource: resourceOf(cfg),
    authorization_servers: [issuer],
    scopes_supported: [OAUTH_SCOPE],
    bearer_methods_supported: ["header"],
  });
  app.get("/.well-known/oauth-protected-resource", async () => resource());
  app.get("/.well-known/oauth-protected-resource/mcp", async () => resource());
}
