// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The sign-in guard across the one-time upgrade (REQ-SEC-062 item 3, TC-CRYPT-035 a): an account whose password sign-in the earlier release disabled at the cap
// stays disabled afterwards, with its failure count; a row of an unknown name is not carried over (its key was a MAC of the plaintext name).
import { hash } from "@node-rs/argon2";
import { afterEach, describe, expect, it } from "vitest";
import { createServer } from "../../src/bootstrap.js";
import { startLegacy2b, type Legacy2b } from "../helpers/legacy-2b.js";

describe("the sign-in guard across the upgrade", () => {
  let l: Legacy2b | undefined;
  afterEach(async () => {
    await l?.stop();
    l = undefined;
  });

  const signIn = async (app: Awaited<ReturnType<typeof createServer>>["app"], name: string, password: string): Promise<number> => {
    const page = await app.inject({ method: "GET", url: "/signin" });
    const jar = ([page.headers["set-cookie"]].flat().filter(Boolean) as string[]).map((c) => c.split(";")[0]).join("; ");
    const csrf = /name="csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? "";
    const res = await app.inject({
      method: "POST",
      url: "/signin",
      headers: { cookie: jar, "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({ csrf, username: name, password, return_to: "/" }).toString(),
    });
    return res.statusCode;
  };

  it("an account disabled at the cap stays disabled, its count stays, an unknown name's row goes, and another account signs in (TC-CRYPT-035 a)", async () => {
    const pw = "a long passphrase for the fixture";
    l = await startLegacy2b({ accounts: [{ name: "ana", hash: await hash(pw), admin: true }, { name: "hana", hash: await hash(pw) }] });
    const hana = l.handles.get("hana") as string;
    await l.owner.query("insert into account_guard (subject, kind, pw_failures, pw_disabled, pw_longest_wait) values ($1, 'person', 99, true, true)", [hana]);
    await l.owner.query("insert into account_guard (subject, kind, pw_failures) values ('someunknownmac', 'unknown', 4)");
    const srv = await createServer(l.env, l.clock, { log: () => undefined });
    try {
      const rows = (await l.owner.query("select subject, kind, pw_failures, pw_disabled, pw_longest_wait from account_guard order by subject")).rows;
      expect(rows.find((r) => r.subject === hana)).toMatchObject({ kind: "person", pw_failures: 99, pw_disabled: true, pw_longest_wait: true });
      expect(rows.filter((r) => r.kind === "unknown")).toEqual([]);
      expect(await signIn(srv.app, "hana", pw), "the correct password of the disabled account is refused").toBe(401);
      expect(await signIn(srv.app, "ana", pw), "control: an account that was not disabled signs in").toBe(303);
    } finally {
      await srv.app.close();
    }
  });
});
