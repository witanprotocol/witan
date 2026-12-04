// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The openai-compatible embedding provider (ruling #152): POST {base URL}/embeddings, the request and response shape most hosted and self-hosted
// embedding services share. It is a choice the operator makes: note text and search queries leave the deployment for that endpoint, on every write,
// every search and every rebuild, and the server says so at startup (`externalEmbedderWarning`). The API key is read from a secret file, never from the
// environment, and appears nowhere: not in the model ID, not in an error, not in a log line.
import { readFile } from "node:fs/promises";
import type { Embedder } from "./embedder.js";

export interface OpenAiEmbedderConfig {
  /** The service root, for example `https://api.example.com/v1`; `/embeddings` is appended. */
  baseUrl: string;
  /** The model name the service expects. */
  model: string;
  /** A file holding the API key (one line). Read when first needed, and again after a 401. */
  apiKeyFile: string;
}

export interface OpenAiEmbedderOptions {
  timeoutMs?: number;
  /** Most texts in one request. */
  batch?: number;
  /** A text is cut to this many characters: services have a context limit, and one long note must not fail every rebuild. */
  maxChars?: number;
  fetch?: typeof fetch;
}

const MAX_BODY_BYTES = 64 * 1024 * 1024;

const isLoopback = (host: string): boolean => host === "localhost" || host === "[::1]" || /^127(\.\d{1,3}){3}$/.test(host);

/** The base URL as an origin and path with no trailing slash, or a refusal that names the variable and never echoes the value. */
export function normaliseBaseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("WITAN_EMBEDDER_BASE_URL must be an absolute URL");
  }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopback(u.hostname))) {
    throw new Error("WITAN_EMBEDDER_BASE_URL must use https (http is accepted only for localhost)");
  }
  if (u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "") {
    throw new Error("WITAN_EMBEDDER_BASE_URL must not carry credentials, a query or a fragment: the API key comes from WITAN_EMBEDDER_API_KEY_FILE");
  }
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

/** What the operator must be told when this provider is chosen (REQ-RET-011 no longer holds for this deployment). */
export function externalEmbedderWarning(baseUrl: string): string {
  return `witan: the embedding provider is openai-compatible at ${normaliseBaseUrl(baseUrl)}. The text of notes and search queries is sent to that endpoint, on every write and search and on every rebuild of the search index. Nothing stays inside this deployment.`;
}

export function createOpenAiEmbedder(cfg: OpenAiEmbedderConfig, opts: OpenAiEmbedderOptions = {}): Embedder & { readonly dimension: number | null } {
  const base = normaliseBaseUrl(cfg.baseUrl);
  const url = `${base}/embeddings`;
  const doFetch = opts.fetch ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const batch = opts.batch ?? 32;
  const maxChars = opts.maxChars ?? 6000;
  let key: string | null = null;
  let dimension: number | null = null;

  const readKey = async (): Promise<string> => {
    let raw: string;
    try {
      raw = await readFile(cfg.apiKeyFile, "utf8");
    } catch {
      throw new Error("the embedding API key file cannot be read");
    }
    const k = raw.replace(/\r?\n$/, "");
    if (k === "" || /[\r\n\0]/.test(k)) throw new Error("the embedding API key file must hold one non-empty line");
    return k;
  };

  async function request(texts: readonly string[], retry: boolean): Promise<number[][]> {
    key ??= await readKey();
    let res: Response;
    try {
      res = await doFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
        body: JSON.stringify({ model: cfg.model, input: texts.map((t) => (t.length > maxChars ? t.slice(0, maxChars) : t)), encoding_format: "float" }),
        // A redirect would carry the key to another host.
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new Error("the embedding endpoint could not be reached");
    }
    if (res.status === 401 && retry) {
      // The key may have been rotated in the file.
      await res.body?.cancel().catch(() => undefined);
      key = await readKey();
      return request(texts, false);
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`the embedding endpoint answered ${res.status}`);
    }
    const length = Number(res.headers.get("content-length") ?? 0);
    if (length > MAX_BODY_BYTES) throw new Error("the embedding endpoint answered with too much data");
    let body: unknown;
    try {
      body = JSON.parse(await res.text());
    } catch {
      throw new Error("the embedding endpoint answered with something that is not JSON");
    }
    const data = (body as { data?: unknown } | null)?.data;
    if (!Array.isArray(data) || data.length !== texts.length) throw new Error("the embedding endpoint returned a different number of vectors");
    const ordered = new Array<number[] | undefined>(texts.length).fill(undefined);
    data.forEach((d: { index?: unknown; embedding?: unknown } | null, pos: number) => {
      const i = typeof d?.index === "number" ? d.index : pos;
      const v = d?.embedding;
      if (!Number.isInteger(i) || i < 0 || i >= texts.length || ordered[i] !== undefined) throw new Error("the embedding endpoint returned vectors out of order");
      if (!Array.isArray(v) || v.length === 0 || !v.every((x) => typeof x === "number" && Number.isFinite(x))) throw new Error("the embedding endpoint returned a vector that is not numbers");
      ordered[i] = v as number[];
    });
    // The vectors of one response have one size. Across calls the size is not locked (Remy-2): an endpoint reconfigured behind the same model ID answers
    // with another size, the projection sees it and rebuilds, and a lock would refuse every call until a restart.
    return ordered.map((v) => {
      const vec = v as number[];
      if (vec.length !== (ordered[0] as number[]).length) throw new Error("the embedding endpoint changed the size of its vectors");
      return vec;
    });
  }

  return {
    modelId: `openai-compatible:${base}:${cfg.model}`,
    get dimension() {
      return dimension;
    },
    async healthy() {
      try {
        key ??= await readKey();
        return true;
      } catch {
        return false;
      }
    },
    async embed(texts) {
      const out: number[][] = [];
      for (let i = 0; i < texts.length; i += batch) {
        out.push(...(await request(texts.slice(i, i + batch), true)));
        // Every batch of one call has the size of the first, so a rebuild never stores a mixed set.
        if (out.some((v) => v.length !== (out[0] as number[]).length)) throw new Error("the embedding endpoint changed the size of its vectors");
      }
      dimension = out[0]?.length ?? dimension;
      return out;
    },
  };
}
