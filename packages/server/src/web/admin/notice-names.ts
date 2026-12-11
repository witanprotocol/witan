// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The name markup of a notice read by an administrator (plan Task 19; REQ-PRIN-026 exception 2, REQ-ADM-050; Uma wireframe 16, I8). This is the hook `web/notices.ts`
// calls: given the notice kind and the account it is about, resolved at render for a recipient who is an administrator at render, it returns the sentence, the
// advice and the link. A recipient who is not an administrator, or one demoted before render, never reaches it and keeps "another account" with no link.
import { html, type Html } from "../html.js";
import { whenText } from "../time.js";
import { NOTICE_ADMIN, NOTICE_ADVICE, NOTICE_HOLDER, NOTICE_OPEN_ACCOUNT, NOTICE_OPEN_NAMED } from "./copy.js";
import { P } from "./paths.js";

/** The account a notice is about as an administrator may see it: its name and handle, or `name: null` when its record does not open. */
export interface NoticeSubject {
  handle: string;
  name: string | null;
}

/** True where this module has the administrator wording for the kind. */
export const hasAdminWording = (kind: string): boolean => kind in NOTICE_ADMIN;

/** The administrator's sentence, with the time, and what to do where there is something to do. */
export function adminNoticeText(kind: string, subject: NoticeSubject, at: Date): string {
  const what = NOTICE_ADMIN[kind];
  if (!what) return "";
  const advice = NOTICE_ADVICE[kind];
  return `${what(subject.name)} on ${whenText(at)}.${advice ? ` ${advice}` : ""}`;
}

/** The link to the account, for an administrator only. */
export function adminNoticeLink(subject: NoticeSubject): Html {
  return html`<a href="${P.account(subject.handle)}">${subject.name === null ? NOTICE_OPEN_ACCOUNT : NOTICE_OPEN_NAMED(subject.name)}</a>`;
}

/** The sentence for the person it happened to, for the kinds added in slice 3. */
export function holderNoticeText(kind: string, at: Date): string {
  const what = NOTICE_HOLDER[kind];
  return what ? `${what} on ${whenText(at)}.` : "";
}
