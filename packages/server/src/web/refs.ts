// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The references a page puts in a URL and a form (REQ-CRYPT-025, REQ-SEC-028 item 5, REQ-SEC-029). A page reference is the version ID, which the human
// who may act on the version already holds, and the proposal reference, a random value of the proposal row that is new at every opening of the proposal.
// Neither is sealed: a page shows them only to a human who may act on the version, and a reference of any other shape gets the answer of a random one.

const VERSION_ID = /^iv_[0-9a-hjkmnp-tv-z]{26}$/;
const DELETE_REF = /^c_[0-9a-hjkmnp-tv-z]{26}$/;
const PROPOSAL_REF = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const isVersionId = (v: unknown): v is string => typeof v === "string" && VERSION_ID.test(v);
export const isProposalRef = (v: unknown): v is string => typeof v === "string" && PROPOSAL_REF.test(v);
/** The request's own random ID, the reference of a declassification page (a version or proposal ID is on no declassification URL or form field). */
export const isRequirementRef = isProposalRef;
/** The random ID of a question whether a hidden note may come back. */
export const isQuestionRef = isProposalRef;

/** The reference of a delete link. It is a secret of the person who asked for it: the server keeps its hash alone (REQ-WRT-027). */
export const isDeleteRef = (v: unknown): v is string => typeof v === "string" && DELETE_REF.test(v);
export const deletePath = (ref: string): string => `/confirm/${ref}`;

/** The one value of a form field: a plain string. A repeated field, a list or an object is `null`, never the first of them. */
export const oneValue = (body: unknown, name: string): string | null => {
  const v = (body as Record<string, unknown> | undefined | null)?.[name];
  return typeof v === "string" ? v : null;
};

/** The URL of the version page (the version ID only: the proposal reference travels in the form). */
export const versionPath = (versionId: string): string => `/approvals/${versionId}`;

/** The URL of the page that shows one note (REQ-BRAIN-010), where the title of the note that a correction replaces leads too (REQ-WRT-021). */
export const notePath = (versionId: string): string => `/brain/notes/${versionId}`;

/** The URL of one declassification request: the request's own random ID. */
export const declassPath = (requirementId: string): string => `/declassifications/${requirementId}`;

/** The URL of one hidden note, for the stewards of its place, and of the question whether to delete it for good. */
export const hiddenPath = (versionId: string): string => `/hidden/${versionId}`;
export const hiddenDeletePath = (versionId: string): string => `${hiddenPath(versionId)}/delete`;

/** The URL of one request to bring back a hidden note: a random ID. The version ID is on no such URL or form field. */
export const restoreRequestPath = (questionId: string): string => `/restore-requests/${questionId}`;
