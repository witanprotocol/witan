// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Driver for scripts/check-no-egress.sh, run inside a container in the server's own network namespace (the seam build of the server is not reachable from outside it).
// Usage: node egress-drive.mjs <seed|write|search|rebuild> <base URL> <hook token> <canary>
//   seed   seeds one user through the test seam (a person who can sign in).
//   write  signs that person in through the real OAuth flow and calls brain_remember with a note containing the canary.
//   search signs in and calls brain_search with a query containing the canary, and requires the note to come back.
// The canary is a per-run random string; the check then looks for it in every capture, so a leak of note text or query text is seen.
/* global fetch, URL, URLSearchParams, setTimeout */
import { createHash, randomBytes } from "node:crypto";

const [mode, base, hookToken, canary] = process.argv.slice(2);
if (!mode || !base || !hookToken || !canary) {
  console.error("usage: node egress-drive.mjs <seed|write|search> <base URL> <hook token> <canary>");
  process.exit(2);
}
const ORIGIN = "http://localhost:3000"; // WITAN_PUBLIC_BASE_URL of the check's server: issuer, resource and redirect checks use it
const USER = { username: "egress-user", password: "egress-check-password-1" };
const CLIENT = { clientId: "conformance-client", redirectUri: "http://localhost:8080/cb" };
const FORM = { "content-type": "application/x-www-form-urlencoded" };

const jar = new Map();
const absorb = (res) => {
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const i = (pair ?? "").indexOf("=");
    if (i > 0) jar.set(pair.slice(0, i), pair.slice(i + 1));
  }
};
const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
const send = async (path, init = {}) => {
  const res = await fetch(new URL(path, base), { redirect: "manual", ...init, headers: { ...(init.headers ?? {}), cookie: cookie() } });
  absorb(res);
  return res;
};
const hidden = (html) => {
  const out = {};
  for (const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) out[m[1]] = m[2].replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
  return out;
};
const need = (ok, what) => {
  if (!ok) {
    console.error(`egress-drive: ${what}`);
    process.exit(1);
  }
};

if (mode === "seed") {
  const res = await fetch(new URL("/__test/seed-directory", base), {
    method: "POST",
    headers: { "content-type": "application/json", "x-witan-test-hook": hookToken },
    body: JSON.stringify({ groups: [], users: [{ ...USER, groups: [] }] }),
  });
  need(res.status === 204, `seed-directory answered ${res.status}`);
  process.exit(0);
}

// Sign in as a person would: the server's own page, then authorize, consent, and the code exchange.
const page = await send("/signin");
const login = await send("/signin", { method: "POST", headers: FORM, body: new URLSearchParams({ ...hidden(await page.text()), ...USER }) });
need(login.status < 400, `sign-in answered ${login.status}`);
const verifier = randomBytes(32).toString("base64url");
const q = new URLSearchParams({
  response_type: "code",
  client_id: CLIENT.clientId,
  redirect_uri: CLIENT.redirectUri,
  code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  code_challenge_method: "S256",
  state: "st",
  resource: new URL("/mcp", ORIGIN).href,
});
const consent = await send(`/authorize?${q}`);
need(consent.status === 200, `authorize answered ${consent.status}`);
const decided = await send("/authorize", { method: "POST", headers: FORM, body: new URLSearchParams({ ...hidden(await consent.text()), decision: "approve" }) });
const code = new URL(decided.headers.get("location") ?? "http://x").searchParams.get("code");
need(code, `no authorization code (${decided.status})`);
const tok = await send("/token", {
  method: "POST",
  headers: FORM,
  body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: CLIENT.redirectUri, client_id: CLIENT.clientId, code_verifier: verifier }),
});
need(tok.status === 200, `token answered ${tok.status}`);
const bearer = (await tok.json()).access_token;

const META = { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "egress-check", version: "0" }, "io.modelcontextprotocol/clientCapabilities": {} };
const call = async (name, args, soft = false) => {
  const res = await fetch(new URL("/mcp", base), {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "tools/call",
      "mcp-name": name,
      authorization: `Bearer ${bearer}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args, _meta: META } }),
  });
  if (soft && res.status !== 200) return null;
  need(res.status === 200, `${name} answered ${res.status}`);
  const body = await res.json();
  if (soft && (body.error || !body.result || body.result.isError === true)) return null;
  need(!body.error && body.result && body.result.isError !== true, `${name} failed: ${JSON.stringify(body).slice(0, 300)}`);
  return body.result;
};

if (mode === "write") {
  await call("brain_remember", { title: `Egress check ${canary}`, content: `A note that carries the canary ${canary} so a leak of note text would be seen.` });
} else if (mode === "search") {
  const result = await call("brain_search", { query: `the canary ${canary}` });
  need(JSON.stringify(result).includes(canary), "the search did not return the note written earlier");
} else if (mode === "rebuild") {
  // After the projection was emptied (the database was killed and started again), search answers unavailable until the server's own rebuild has
  // finished; keep asking, for at most two minutes, until the note comes back.
  let found = false;
  for (let i = 0; i < 60 && !found; i++) {
    const result = await call("brain_search", { query: `the canary ${canary}` }, true);
    found = result !== null && JSON.stringify(result).includes(canary);
    if (!found) await new Promise((r) => setTimeout(r, 2000));
  }
  need(found, "the search never came back after the rebuild");
} else {
  need(false, `unknown mode ${mode}`);
}
