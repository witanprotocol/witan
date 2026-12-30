// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// What a person cannot see in a text (REQ-SEC-078 item 4), and whether a title has anything left that they can (REQ-ITEM-044).

/** A code point with no glyph of its own. The pages show each as a marker (`web/html.ts`). */
export const INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Cc}\p{Cs}\p{Noncharacter_Code_Point}]/u;
const WHITE_SPACE = /\p{White_Space}/u;
/** Drawn as nothing without being in either set: the blank braille pattern and the interlinear annotation controls. A title needs more than these. */
const BLANK = /[\u2800\uFFF9-\uFFFB]/u;

export const hasVisibleChar = (s: string): boolean => [...s].some((ch) => !WHITE_SPACE.test(ch) && !INVISIBLE.test(ch) && !BLANK.test(ch));
