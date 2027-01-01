// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The read permit. A `Permit` is the only thing `items/sealing.ts` accepts before it decrypts a version (Task 5), and only `authz/pep.ts` may
// make one. The brand is a symbol that is declared but never exported as a value, so no other module can write a `Permit` without a cast, and an
// import scan (`test/authz/imports.test.ts`) keeps every module but `pep.ts` from importing `issuePermit`.

declare const permitBrand: unique symbol;

/** The plaintext metadata of a version that an access decision is about. Class M columns only; never item content. */
export interface VersionRef {
  id: string;
  scopeId: string;
  status: string;
  writerHandle: string;
  /** Set exactly for a pending version. */
  targetScopeId: string | null;
}

export type Permit = Readonly<VersionRef & { personHandle: string; agentClientId: string }> & { readonly [permitBrand]: true };

/** Imported by `authz/pep.ts` only. */
export function issuePermit(ref: VersionRef, who: { personHandle: string; agentClientId: string }): Permit {
  return Object.freeze({ ...ref, ...who }) as unknown as Permit;
}

declare const pagePermitBrand: unique symbol;

/**
 * The read permit of a human page (Task 9): the human subject only, for one purpose. A second brand, so a page can never use a tool's `Permit` and a
 * tool can never take a `PagePermit`: `openVersions` accepts either, every tool function takes `Permit` only (a type test checks it).
 */
export type PagePermit = Readonly<VersionRef & { personHandle: string; purpose: "approve" | "declassify" | "delete" | "brain" }> & { readonly [pagePermitBrand]: true };

/** Imported by `authz/page.ts` only. */
export function issuePagePermit(ref: VersionRef, who: { personHandle: string; purpose: "approve" | "declassify" | "delete" | "brain" }): PagePermit {
  return Object.freeze({ ...ref, ...who }) as unknown as PagePermit;
}
