// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A Playwright browser context signed in as a person the harness already signed in: the cookies of the harness's page session carried over with the attributes the
// server sent (shared by the cases that need a real browser: TC-POIS-046 and the passkey buttons).
import type { Browser as PwBrowser, BrowserContext } from "playwright";
import type { Browser } from "../pages.js";

export async function signedInContext(pw: PwBrowser, pub: URL, b: Browser): Promise<BrowserContext> {
  const ctx = await pw.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: true });
    const latest = new Map<string, string>();
    for (const line of b.jar.seen) latest.set(line.split("=")[0] as string, line);
    const cookies = (
      [...latest.values()].filter((line) => !/^[^=]*=;|max-age=0|expires=thu, 01 jan 1970/i.test(line)).map((line) => {
        const [pair, ...attrs] = line.split(";").map((x) => x.trim());
        const eq = (pair as string).indexOf("=");
        const lower = attrs.map((x) => x.toLowerCase());
        const sameSite = /^samesite=(strict|lax|none)$/.exec(lower.find((x) => x.startsWith("samesite=")) ?? "")?.[1];
        return {
          name: (pair as string).slice(0, eq),
          value: (pair as string).slice(eq + 1),
          // `domain` and `path`, not `url`: Chromium refuses a Secure cookie given with an http URL, and accepts it for the host name `localhost`.
          domain: pub.hostname,
          path: "/",
          httpOnly: lower.includes("httponly"),
          // A __Host- cookie is refused unless Secure: Chromium accepts a Secure cookie for http://localhost, so the flag is kept as the server sent it.
          secure: lower.includes("secure"),
          ...(sameSite ? { sameSite: (sameSite[0]?.toUpperCase() + sameSite.slice(1)) as "Strict" | "Lax" | "None" } : {}),
        };
      })
    );
    // One at a time, so a refusal names the cookie.
    for (const c of cookies) await ctx.addCookies([c]).catch((e: unknown) => { throw new Error(`cookie ${c.name} (secure ${c.secure}, httpOnly ${c.httpOnly}, sameSite ${c.sameSite ?? "none"}) refused: ${String(e).slice(0, 200)}`); });
    return ctx;
}
