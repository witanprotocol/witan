// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { expect, it } from "vitest";
import { nextSource } from "../src/accounts.js";

it("gives every browser of a run an address of its own, in 198.18.0.0/15", () => {
  const n = 100_000;
  const all = Array.from({ length: n }, () => nextSource());
  expect(new Set(all).size).toBe(n);
  expect(all.filter((s) => !/^198\.1[89]\.(?:\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])\.(?:[1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])$/.test(s))).toEqual([]);
});
