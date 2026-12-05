// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";

/**
 * The reference a `factor` audit reference carries (REQ-CRYPT-111 item 9): random, made on the server when the factor is created, stored beside the
 * factor, and never a credential ID, a nickname or anything the person or the authenticator chose. A branded string, made only in this file, so a
 * builder cannot be handed a credential ID by mistake (an import scan in `test/audit/interface.test.ts` forbids a cast to `FactorRef` anywhere else).
 */
declare const factorRefBrand: unique symbol;
export type FactorRef = string & { readonly [factorRefBrand]: true };

/** The shape of a stored factor reference; `validateEntry` applies it to every reference of type `factor` (fix round 1 item 12). */
export const FACTOR_REF_SHAPE = /^fac_[A-Za-z0-9_-]{22}$/;

/** A new random reference: 128 bits, URL-safe, with the `fac_` prefix that tells it from a credential ID. */
export function newFactorRef(): FactorRef {
  return `fac_${randomBytes(16).toString("base64url")}` as FactorRef;
}

/**
 * Reads a reference back from the column that holds it (the accounts module's own factor row). Anything that is not the shape `newFactorRef` makes is
 * refused, so a credential ID or a nickname read from the wrong column fails here and not in a record.
 */
export function factorRefFromStore(stored: string): FactorRef {
  if (typeof stored !== "string" || !FACTOR_REF_SHAPE.test(stored)) throw new Error("not a factor reference");
  return stored as FactorRef;
}
