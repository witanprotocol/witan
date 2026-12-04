// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startToolEnv, type Http, type ToolEnv } from "../helpers/tools.js";

// TC-CRYPT-008, REQ-CRYPT-034: when the key cannot be unwrapped again, the cached key serves for 15 minutes after the last success and then every
// tool answers `unavailable` (an error result with its code, over HTTP too), the same for an existing and a random ID.
describe("tools after the key refresh bound (REQ-CRYPT-034)", () => {
  let e: ToolEnv;
  let h: Http;
  beforeAll(async () => {
    e = await startToolEnv();
    h = await e.http();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    e.k.kf.restore();
    e.k.clock.advanceMinutes(16); // past the refresh time, so this tick unlocks again and starts a fresh 15 minutes
    await e.k.keys.tick();
  });

  it("serves from the cached key inside the bound, then answers unavailable with a code, equally for an existing and a random id", async () => {
    const id = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "Outage policy", content: "Use the paper forms" });
    const bearer = h.bearer(e.w.bob);
    const get = (item_id: string) => h.call("brain_get", { item_id }, bearer);

    e.k.kf.remove(); // the provider cannot be reached
    e.k.clock.advanceMinutes(14);
    await e.k.keys.tick();
    expect((await get(id)).result.isError, "inside the bound the cached key still serves").toBeUndefined();

    e.k.clock.advanceMinutes(2);
    await e.k.keys.tick();
    const real = await get(id);
    const random = await get("iv_00000000000000000000000000");
    for (const r of [real, random]) {
      expect(r.status).toBe(200);
      expect(r.result.isError).toBe(true);
      expect(r.result.structuredContent.error.code).toBe("unavailable");
    }
    expect(real.result.content[0].text).toBe(random.result.content[0].text);
    expect(real.raw).not.toContain("Outage policy");
    // The operator's log names the class of the failure, so a lapse of the key service can be told from a database that did not answer.
    expect(e.logs).toContain("context unavailable: key_service");
    expect(e.logs.join("\n")).not.toContain("Outage policy");
    const searched = await h.call("brain_search", { query: "paper forms" }, bearer);
    expect(searched.result.structuredContent.error.code).toBe("unavailable");

    e.k.kf.restore(); // the provider returns; the next retry (a minute after the failed one) unlocks again
    e.k.clock.advanceMinutes(2);
    await e.k.keys.tick();
    expect((await get(id)).result.isError, "after the provider returns and the next refresh").toBeUndefined();
  });
});
