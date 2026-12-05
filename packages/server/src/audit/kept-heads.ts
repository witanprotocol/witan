// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readFileSync } from "node:fs";
import { HEAD_KEYS, MAC_PATTERN, TIME_PATTERN, type ChainHead } from "./schema-types.js";

/** A kept-head file is not a `ChainHead`. The message names the condition and never quotes the file's text. */
export class KeptHeadInvalid extends Error {}

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const isPositiveInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;

/** Parses one `ChainHead` of `schemas/audit-log.schema.json` (exactly its five fields, with its patterns), as `witan audit head --json` prints it. */
export function parseKeptHead(text: string): ChainHead {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new KeptHeadInvalid("not a chain head: the text is not JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new KeptHeadInvalid("not a chain head: not a JSON object");
  const o = value as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  if (keys.length !== HEAD_KEYS.length || keys.join() !== [...HEAD_KEYS].sort().join()) throw new KeptHeadInvalid("not a chain head: wrong set of fields");
  if (typeof o.org_id !== "string" || !ID_PATTERN.test(o.org_id)) throw new KeptHeadInvalid("not a chain head: org_id is not an ID");
  if (!isPositiveInt(o.seq)) throw new KeptHeadInvalid("not a chain head: seq is not a positive integer");
  if (!isPositiveInt(o.epoch)) throw new KeptHeadInvalid("not a chain head: epoch is not a positive integer");
  if (typeof o.mac !== "string" || !MAC_PATTERN.test(o.mac)) throw new KeptHeadInvalid("not a chain head: mac is not 64 lowercase hexadecimal characters");
  if (typeof o.time !== "string" || !TIME_PATTERN.test(o.time)) throw new KeptHeadInvalid("not a chain head: time is not a UTC time with milliseconds");
  return { org_id: o.org_id, seq: o.seq, epoch: o.epoch, mac: o.mac, time: o.time };
}

/** Reads the kept-head files in order; a file that cannot be read or is not a head fails the whole command, naming the file. */
export function readKeptHeads(paths: readonly string[]): ChainHead[] {
  return paths.map((p) => {
    let text: string;
    try {
      text = readFileSync(p, "utf8");
    } catch {
      throw new KeptHeadInvalid(`${p}: the file cannot be read`);
    }
    try {
      return parseKeptHead(text);
    } catch (e) {
      if (e instanceof KeptHeadInvalid) throw new KeptHeadInvalid(`${p}: ${e.message}`);
      throw e;
    }
  });
}
