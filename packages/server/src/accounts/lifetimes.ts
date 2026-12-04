// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Lifetimes of the short-lived account states, in one place so the test build can declare them (the test build's limits route) from the same constants the
// server uses. The freshness window lives with its code (`auth/sessions.ts`).

/** A TOTP secret that is not confirmed by then is gone (REQ-SEC-075 item 4: RECOMMENDED 10 minutes). */
export const PENDING_TOTP_SECONDS = 600;
/** A recovery session ends at most this long after it starts (REQ-SEC-077 item 4). */
export const RECOVERY_SESSION_SECONDS = 600;
/** A passkey challenge is good for this long, once, for one purpose and one owner (REQ-SEC-074). */
export const CHALLENGE_SECONDS = 300;
