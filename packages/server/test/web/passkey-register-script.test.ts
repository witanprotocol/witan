// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// BP-38 U10n: the passkey registration script says "This passkey is already added." when the authenticator already holds a passkey of the account
// (an InvalidStateError from the browser), and keeps the general message for every other failure. No existing test runs this script.
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";

const src = readFileSync(new URL("../../src/web/assets/passkey-register.js", import.meta.url), "utf8");

async function click(create: () => Promise<unknown>): Promise<string> {
  const status = { textContent: "", className: "", setAttribute: vi.fn() };
  const button = { hidden: true, disabled: false, listeners: {} as Record<string, () => Promise<void>>, addEventListener(e: string, f: () => Promise<void>) { this.listeners[e] = f; } };
  const document = { querySelector: (q: string) => (q === "[data-register]" ? button : null), getElementById: (id: string) => (id === "register-status" ? status : null) };
  const fetchStub = vi.fn(async () => ({ status: 200, ok: true, json: async () => ({ challenge: "AA", rp: {}, user: { id: "AA", name: "n", displayName: "n" }, pubKeyCredParams: [], excludeCredentials: [] }) }));
  new Function("document", "window", "navigator", "fetch", "atob", "btoa", src)(document, { PublicKeyCredential: class {} }, { credentials: { create } }, fetchStub, atob, btoa);
  await button.listeners["click"]!();
  return status.textContent;
}

describe("passkey registration script", () => {
  it("an InvalidStateError is 'This passkey is already added.'; any other failure keeps the general message", async () => {
    expect(await click(async () => Promise.reject(Object.assign(new Error("x"), { name: "InvalidStateError" })))).toBe("This passkey is already added.");
    expect(await click(async () => Promise.reject(Object.assign(new Error("x"), { name: "NotAllowedError" })))).toBe("The passkey could not be added.");
  });
});
