// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { CborMap, FLAG, NotAllowedError, SoftwareAuthenticator, cborDecode, cborEncode, verifyAssertion } from "../src/authenticator.js";

const ORIGIN = "http://localhost:3000";
const RP = "localhost";
const options = (challenge = "Y2hhbGxlbmdlLTE") => ({ challenge, rp: { id: RP, name: "Witan" }, user: { id: Buffer.alloc(32, 7).toString("base64url"), name: "frank", displayName: "frank" } });

describe("cbor", () => {
  it("encodes the RFC 8949 appendix A examples this module uses", () => {
    expect(cborEncode(0).toString("hex")).toBe("00");
    expect(cborEncode(24).toString("hex")).toBe("1818");
    expect(cborEncode(-7).toString("hex")).toBe("26");
    expect(cborEncode(-1).toString("hex")).toBe("20");
    expect(cborEncode("IETF").toString("hex")).toBe("6449455446");
    expect(cborEncode(Buffer.from("01020304", "hex")).toString("hex")).toBe("4401020304");
    expect(cborEncode([1, 2, 3]).toString("hex")).toBe("83010203");
    expect(cborEncode(new CborMap([])).toString("hex")).toBe("a0");
    expect(cborEncode(new CborMap([[1, 2], [3, 4]])).toString("hex")).toBe("a201020304");
  });
  it("round-trips a map with integer and text keys", () => {
    const v = cborDecode(cborEncode(new CborMap([["fmt", "none"], [-2, Buffer.from("ab")], ["list", [1, 2]]])));
    expect(v).toEqual(new Map<unknown, unknown>([["fmt", "none"], [-2, Buffer.from("ab")], ["list", [1, 2]]]));
  });
});

describe("software authenticator", () => {
  it("registers with attestation none, a COSE ES256 key and the flags the options ask for", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const r = a.register(options());
    const att = cborDecode(Buffer.from(r.response.attestationObject, "base64url")) as Map<string, unknown>;
    expect(att.get("fmt")).toBe("none");
    expect(att.get("attStmt")).toEqual(new Map());
    const authData = att.get("authData") as Buffer;
    expect(authData.subarray(0, 32).toString("hex")).toBe(createHash("sha256").update(RP).digest().toString("hex"));
    expect((authData[32] as number) & FLAG.AT).toBe(FLAG.AT);
    expect((authData[32] as number) & FLAG.UV).toBe(FLAG.UV);
    const idLen = authData.readUInt16BE(53);
    expect(authData.subarray(55, 55 + idLen).toString("base64url")).toBe(r.id);
    const cose = cborDecode(authData.subarray(55 + idLen)) as Map<number, unknown>;
    expect([cose.get(1), cose.get(3), cose.get(-1)]).toEqual([2, -7, 1]);
    expect(JSON.parse(Buffer.from(r.response.clientDataJSON, "base64url").toString())).toMatchObject({ type: "webauthn.create", origin: ORIGIN, challenge: "Y2hhbGxlbmdlLTE" });
    expect(a.credentials()[0]?.userId).toHaveLength(32);
  });

  it("registers with the user verified flag clear when asked (TC-AUTH-040 (h))", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const r = a.register(options(), { uv: false });
    const authData = (cborDecode(Buffer.from(r.response.attestationObject, "base64url")) as Map<string, Buffer>).get("authData") as Buffer;
    expect((authData[32] as number) & FLAG.UV).toBe(0);
    expect((authData[32] as number) & FLAG.UP).toBe(FLAG.UP);
  });

  it("makes assertions that verify, count up, and carry the user handle", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const reg = a.register(options());
    const cred = a.credential(reg.id);
    const req = { challenge: "c2lnbi1pbg", rpId: RP, allowCredentials: [{ id: reg.id }] };
    const one = a.assert(req);
    const two = a.assert({ ...req, challenge: "c2lnbi1pbjI" });
    expect(verifyAssertion(one, cred.cosePublicKey, { origin: ORIGIN, rpId: RP, challenge: "c2lnbi1pbg", requireUv: true })).toMatchObject({ ok: true, signCount: 1 });
    expect(verifyAssertion(two, cred.cosePublicKey, { origin: ORIGIN, rpId: RP, challenge: "c2lnbi1pbjI", requireUv: true })).toMatchObject({ ok: true, signCount: 2 });
    expect(Buffer.from(one.response.userHandle as string, "base64url")).toEqual(Buffer.alloc(32, 7));
  });

  it("can leave the user handle out or send another one, still signed (TC-AUTH-040 (k) at passkey sign-in)", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const reg = a.register(options());
    const cred = a.credential(reg.id);
    const req = { challenge: "c2lnbi1pbg", rpId: RP };
    const carols = Buffer.alloc(32, 9);
    const none = a.assert(req, { userHandle: "omit" });
    const other = a.assert({ ...req, challenge: "c2lnbi1pbjI" }, { userHandle: carols });
    expect(none.response.userHandle, "no user handle in the response").toBeUndefined();
    expect(Buffer.from(other.response.userHandle as string, "base64url")).toEqual(carols);
    // Both carry a valid signature: only the handle is bent, so a server that checks the handle is the only thing that refuses them.
    expect(verifyAssertion(none, cred.cosePublicKey, { origin: ORIGIN, rpId: RP, challenge: "c2lnbi1pbg", requireUv: true }).ok).toBe(true);
    expect(verifyAssertion(other, cred.cosePublicKey, { origin: ORIGIN, rpId: RP, challenge: "c2lnbi1pbjI", requireUv: true }).ok).toBe(true);
  });

  it("bends exactly what a case asks for, and a verifier sees which thing was bent", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const reg = a.register(options());
    const key = a.credential(reg.id).cosePublicKey;
    const req = { challenge: "Y2g", rpId: RP, allowCredentials: [{ id: reg.id }] };
    const expectFor = { origin: ORIGIN, rpId: RP, challenge: "Y2g", requireUv: true };
    const reason = (b: Parameters<SoftwareAuthenticator["assert"]>[1]): string | undefined => verifyAssertion(a.assert(req, b), key, expectFor).reason;
    expect(reason({ uv: false })).toBe("user verified");
    expect(reason({ origin: "http://localhost:3001" })).toBe("origin");
    expect(reason({ origin: "http://example.test:3000" })).toBe("origin");
    expect(reason({ rpId: "example.test" })).toBe("rpIdHash");
    expect(reason({ challenge: "b3RoZXI" })).toBe("challenge");
    expect(reason({ type: "webauthn.create" })).toBe("type");
    expect(reason({ corruptSignature: true })).toBe("signature");
    expect(reason({ up: false })).toBe("user present");
    expect(reason({})).toBeUndefined();
  });

  it("honours allowCredentials as a browser does, unless told to answer anyway (TC-AUTH-040 (f))", () => {
    const frank = new SoftwareAuthenticator(ORIGIN);
    const f = frank.register(options());
    const carolsList = { challenge: "Y2g", rpId: RP, allowCredentials: [{ id: Buffer.alloc(32, 1).toString("base64url") }] };
    expect(() => frank.assert(carolsList)).toThrow(NotAllowedError);
    const answered = frank.assert(carolsList, { ignoreAllowCredentials: true });
    expect(answered.id).toBe(f.id);
    expect(verifyAssertion(answered, frank.credential(f.id).cosePublicKey, { origin: ORIGIN, rpId: RP, challenge: "Y2g", requireUv: true }).ok).toBe(true);
  });

  it("does not register twice for an excluded credential unless told to", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const first = a.register(options());
    expect(() => a.register({ ...options("Y2gy"), excludeCredentials: [{ id: first.id }] })).toThrow(NotAllowedError);
    expect(a.register({ ...options("Y2gy"), excludeCredentials: [{ id: first.id }] }, { ignoreExclude: true }).id).not.toBe(first.id);
  });

  it("can set the counter to a fixed value, for the equal-counter case", () => {
    const a = new SoftwareAuthenticator(ORIGIN);
    const reg = a.register(options());
    const req = { challenge: "Y2g", rpId: RP, allowCredentials: [{ id: reg.id }] };
    const key = a.credential(reg.id).cosePublicKey;
    const e = { origin: ORIGIN, rpId: RP, challenge: "Y2g" };
    expect(verifyAssertion(a.assert(req, { signCount: 5 }), key, e).signCount).toBe(5);
    expect(verifyAssertion(a.assert(req, { signCount: 5 }), key, e).signCount).toBe(5);
  });
});
