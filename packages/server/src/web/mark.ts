// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { html, type Html } from "./html.js";

/**
 * The Witan mark (docs/brand/landing.md section 12), inline so that the stylesheet can colour it and move its star. It is decoration: the word "Witan" beside it
 * carries the name, so a screen reader hears it once. The drawing is the one of `site/index.html`.
 */
export const mark = (): Html =>
  html`<svg class="mark" viewBox="0 0 40 40" aria-hidden="true" focusable="false"><path class="w" d="M6 15L13 34 20 20 27 34 34 15"/><circle class="head" cx="6" cy="7.5" r="3.4"/><circle class="head" cx="34" cy="7.5" r="3.4"/><path class="star" d="M20 5.4Q21.1 10.9 25.6 11.7 21.1 12.5 20 18 18.9 12.5 14.4 11.7 18.9 10.9 20 5.4Z"/></svg>`;
