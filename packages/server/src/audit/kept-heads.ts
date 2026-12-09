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

/** At most ten kept heads in one check from the admin page (REQ-AUD-041 item 2), in a bounded text: ten pretty-printed heads fit well within it. */
export const MAX_POSTED_HEADS = 10;
export const MAX_POSTED_HEADS_TEXT = 32 * 1024;

/** More than `MAX_POSTED_HEADS` kept heads were posted. */
export class KeptHeadsTooMany extends Error {}

/**
 * The kept heads posted in the admin page's text field: zero or more `ChainHead` JSON objects, as the head download and `witan audit head --json` give
 * them, separated only by white space. Each is checked as `parseKeptHead` checks a file. Throws `KeptHeadsTooMany`, or `KeptHeadInvalid` for anything
 * else (a text over the bound, text between the objects, an object that is not a head); the message never quotes the text.
 */
export function parsePostedKeptHeads(text: string): ChainHead[] {
  if (text.length > MAX_POSTED_HEADS_TEXT) throw new KeptHeadInvalid("not chain heads: the text is too long");
  const objects: string[] = [];
  let depth = 0;
  let start = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
    } else if (c === '"') {
      if (depth === 0) throw new KeptHeadInvalid("not chain heads: text outside a head");
      inString = true;
    } else if (c === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (c === "}") {
      depth--;
      if (depth < 0) throw new KeptHeadInvalid("not chain heads: text outside a head");
      if (depth === 0) objects.push(text.slice(start, i + 1));
    } else if (depth === 0 && !/\s/.test(c)) {
      throw new KeptHeadInvalid("not chain heads: text outside a head");
    }
  }
  if (depth !== 0 || inString) throw new KeptHeadInvalid("not chain heads: a head is not complete");
  if (objects.length > MAX_POSTED_HEADS) throw new KeptHeadsTooMany();
  return objects.map((o) => parseKeptHead(o));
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
