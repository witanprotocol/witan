// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The passkey step of the sign-in and step-up pages (REQ-SEC-074, REQ-SEC-078 item 3). A first-party file: no inline script, no dependency, and nothing here
// turns server text into markup (it only sets textContent and location). The server decides everything; this file moves bytes between it and the browser.
/* global document, window, navigator, atob, btoa, fetch */
(() => {
  const button = document.querySelector("[data-passkey]");
  const status = document.getElementById("passkey-status");
  if (!button || !status) return;
  if (!window.PublicKeyCredential || !navigator.credentials) return; // the button stays hidden: the code field is the way in

  const purpose = button.getAttribute("data-passkey");
  const field = (name) => document.querySelector('input[name="' + name + '"]');
  const csrf = () => (field("csrf") ? field("csrf").value : "");
  const say = (text) => {
    status.textContent = text;
  };

  const toBytes = (b64url) => {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };
  const toB64url = (buf) => {
    let bin = "";
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };

  const post = (path, body) =>
    fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json", "x-csrf-token": csrf() },
      body: JSON.stringify(body),
    });

  async function run() {
    say("");
    button.disabled = true;
    try {
      const optRes = await post("/webauthn/options", { purpose });
      if (optRes.status === 429) return say("Please wait a moment and try again.");
      if (!optRes.ok) return say("Sign-in failed.");
      const options = await optRes.json();
      const publicKey = {
        challenge: toBytes(options.challenge),
        rpId: options.rpId,
        timeout: options.timeout,
        userVerification: options.userVerification,
        allowCredentials: (options.allowCredentials || []).map((c) => ({ type: "public-key", id: toBytes(c.id), transports: c.transports })),
      };
      const cred = await navigator.credentials.get({ publicKey });
      if (!cred) return say("Sign-in failed.");
      const r = cred.response;
      const response = {
        id: cred.id,
        rawId: toB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: toB64url(r.clientDataJSON),
          authenticatorData: toB64url(r.authenticatorData),
          signature: toB64url(r.signature),
          userHandle: r.userHandle ? toB64url(r.userHandle) : undefined,
        },
      };
      const returnTo = field("return_to") ? field("return_to").value : undefined;
      const draft = field("draft") ? field("draft").value : undefined;
      const res = await post("/webauthn/verify", { purpose, response, return_to: returnTo, draft });
      if (res.status === 429) return say("Please wait a moment and try again.");
      const done = await res.json().catch(() => ({}));
      // A refusal at sign-in names the page of a wrong password; the server ended the attempt.
      if (!res.ok) return done.next ? window.location.assign(done.next) : say("Sign-in failed.");
      window.location.assign(done.next);
    } catch {
      say("Sign-in failed.");
    } finally {
      button.disabled = false;
    }
  }

  button.hidden = false;
  button.addEventListener("click", run);
})();
