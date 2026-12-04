// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config.js";
import { createEmbedder } from "../../src/search/embedder-factory.js";
import { createOpenAiEmbedder, externalEmbedderWarning, normaliseBaseUrl } from "../../src/search/openai-embedder.js";

// The openai-compatible embedding provider against a local stub server: no real network (ruling #152).
const KEY = "sk-test-0123456789-SECRET";

interface Seen {
  method: string;
  url: string;
  auth: string | undefined;
  body: { model: string; input: string[]; encoding_format?: string };
}

describe("openai-compatible embedder", () => {
  let server: Server;
  let base: string;
  let dir: string;
  let keyFile: string;
  const seen: Seen[] = [];
  /** What the stub answers next: a function of the request, or the default (one vector of `dim` numbers per input, derived from the text). */
  let answer: (req: Seen, res: ServerResponse) => void = () => undefined;
  let dim = 3;
  const vec = (t: string): number[] => Array.from({ length: dim }, (_, i) => (t.length + i) / 100);
  const ok = (req: Seen, res: ServerResponse, reorder = false): void => {
    const data = req.body.input.map((t, index) => ({ object: "embedding", index, embedding: vec(t) }));
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ object: "list", data: reorder ? data.reverse() : data, model: req.body.model }));
  };

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "witan-embedder-"));
    keyFile = join(dir, "api-key");
    await writeFile(keyFile, `${KEY}\n`);
    server = createServer((rq: IncomingMessage, rs: ServerResponse) => {
      const chunks: Buffer[] = [];
      rq.on("data", (c: Buffer) => chunks.push(c));
      rq.on("end", () => {
        const s: Seen = { method: rq.method ?? "", url: rq.url ?? "", auth: rq.headers.authorization, body: JSON.parse(Buffer.concat(chunks).toString() || "{}") as Seen["body"] };
        seen.push(s);
        answer(s, rs);
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`;
  });
  afterAll(async () => {
    await new Promise((r) => server.close(r));
    await rm(dir, { recursive: true, force: true });
  });
  afterEach(() => {
    seen.length = 0;
    answer = ok;
    dim = 3;
  });

  const make = (over: Partial<{ baseUrl: string; model: string; apiKeyFile: string }> = {}, opts = {}) => createOpenAiEmbedder({ baseUrl: base, model: "embed-small", apiKeyFile: keyFile, ...over }, opts);

  it("posts the texts to {base}/embeddings with the model and a bearer key, and returns the vectors in order", async () => {
    answer = ok;
    const e = make();
    const out = await e.embed(["alpha", "be"]);
    expect(out).toEqual([vec("alpha"), vec("be")]);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ method: "POST", url: "/v1/embeddings", auth: `Bearer ${KEY}`, body: { model: "embed-small", input: ["alpha", "be"] } });
  });

  it("puts vectors back in the order of the inputs when the service answers by index in another order", async () => {
    answer = (r, s) => ok(r, s, true);
    expect(await make().embed(["a", "bbb", "cc"])).toEqual([vec("a"), vec("bbb"), vec("cc")]);
  });

  // Remy-2: the size is read from each call, not locked for the life of the process. A provider reconfigured behind the same model ID then reaches the
  // projection, which sees the other size, marks itself not ready and rebuilds (ruling #152); a lock would refuse every call until a restart.
  it("reads the dimension from the latest call and accepts a later call of another size", async () => {
    answer = ok;
    const e = make();
    expect(e.dimension).toBeNull();
    await e.embed(["x"]);
    expect(e.dimension).toBe(3);
    dim = 5;
    expect(await e.embed(["y"])).toEqual([vec("y")]);
    expect(e.dimension).toBe(5);
  });

  it("refuses a call whose batches answer with different sizes, and leaves the dimension as it was", async () => {
    const e = make({}, { batch: 1 });
    await e.embed(["x"]);
    let n = 0;
    answer = (r, s) => {
      dim = n++ === 0 ? 3 : 4;
      ok(r, s);
    };
    await expect(e.embed(["a", "b"])).rejects.toThrow(/changed the size of its vectors/);
    expect(e.dimension).toBe(3);
  });

  it("refuses vectors of different sizes inside one response", async () => {
    answer = (r, s) => s.writeHead(200).end(JSON.stringify({ data: [{ index: 0, embedding: [1, 2] }, { index: 1, embedding: [1, 2, 3] }] }));
    await expect(make().embed(["a", "b"])).rejects.toThrow(/changed the size/);
  });

  it("sends at most `batch` texts per request, in order, and cuts each text to maxChars", async () => {
    answer = ok;
    const e = make({}, { batch: 2, maxChars: 5 });
    const out = await e.embed(["a", "b", "c", "dddddddddd", "e"]);
    expect(out).toHaveLength(5);
    expect(seen.map((s) => s.body.input)).toEqual([["a", "b"], ["c", "ddddd"], ["e"]]);
  });

  it("has a model ID of the provider, the base URL and the model, so a change of any of them rebuilds the projection, and no key in it", () => {
    const a = make().modelId;
    expect(a).toBe(`openai-compatible:${base}:embed-small`);
    expect(make({ model: "embed-large" }).modelId).not.toBe(a);
    expect(make({ baseUrl: `${base}/` }).modelId).toBe(a);
    expect(make({ baseUrl: "https://other.example/v1" }).modelId).not.toBe(a);
    expect(a).not.toContain(KEY);
  });

  describe("failures are errors with fixed text: no key, no response body, no input text", () => {
    const collect = async (e: ReturnType<typeof make>, texts = ["CANARY-NOTE-TEXT"]): Promise<string> => {
      try {
        await e.embed(texts);
        return "no error";
      } catch (err) {
        return String((err as Error).message) + String((err as Error).stack) + JSON.stringify(err);
      }
    };

    it("an error status (the body is never read into the message)", async () => {
      answer = (_r, s) => s.writeHead(500).end(`internal: ${KEY} CANARY-NOTE-TEXT`);
      const text = await collect(make());
      expect(text).toContain("answered 500");
      expect(text).not.toContain(KEY);
      expect(text).not.toContain("CANARY");
    });

    it("an answer that is not JSON, the wrong count, a non-numeric vector, a repeated index, an unreachable endpoint", async () => {
      const cases: Array<[(r: Seen, s: ServerResponse) => void, RegExp]> = [
        [(_r, s) => s.writeHead(200).end(`<html>${KEY}</html>`), /not JSON/],
        [(_r, s) => s.writeHead(200).end(JSON.stringify({ data: [] })), /different number/],
        [(_r, s) => s.writeHead(200).end(JSON.stringify({ data: [{ index: 0, embedding: [1] }] })), /different number/],
        [(_r, s) => s.writeHead(200).end(JSON.stringify({ data: [{ index: 0, embedding: ["a"] }, { index: 1, embedding: [1] }] })), /not numbers/],
        [(_r, s) => s.writeHead(200).end(JSON.stringify({ data: [{ index: 0, embedding: [1] }, { index: 0, embedding: [1] }] })), /out of order/],
        [(_r, s) => s.writeHead(200).end(JSON.stringify({ data: [{ index: 0, embedding: [] }, { index: 1, embedding: [1] }] })), /not numbers/],
      ];
      for (const [fn, re] of cases) {
        answer = fn;
        const text = await collect(make(), ["CANARY-NOTE-TEXT", "CANARY-TWO"]);
        expect(text).toMatch(re);
        expect(text).not.toContain(KEY);
      }
      const down = await collect(make({ baseUrl: "http://127.0.0.1:1/v1" }));
      expect(down).toContain("could not be reached");
      expect(down).not.toContain(KEY);
    });

    it("a timeout", async () => {
      answer = () => undefined; // never answers
      const text = await collect(make({}, { timeoutMs: 100 }));
      expect(text).toContain("could not be reached");
    });
  });

  it("does not follow a redirect: the key is never sent to the Location", async () => {
    const other: Seen[] = [];
    const target = createServer((rq, rs) => {
      other.push({ method: rq.method ?? "", url: rq.url ?? "", auth: rq.headers.authorization, body: { model: "", input: [] } });
      rs.writeHead(200).end("{}");
    });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    try {
      const to = `http://127.0.0.1:${(target.address() as AddressInfo).port}/steal`;
      answer = (_r, s) => s.writeHead(307, { location: to }).end();
      await expect(make().embed(["a"])).rejects.toThrow(/could not be reached/);
      expect(other).toEqual([]);
    } finally {
      await new Promise((r) => target.close(r));
    }
  });

  describe("the API key file", () => {
    it("is read when first needed, not at construction, and a missing file makes the embedder unhealthy and embed fail with a fixed message", async () => {
      const e = make({ apiKeyFile: join(dir, "absent") });
      expect(await e.healthy?.()).toBe(false);
      await expect(e.embed(["a"])).rejects.toThrow(/API key file cannot be read/);
      expect(seen).toEqual([]);
    });

    it("must hold one non-empty line", async () => {
      for (const body of ["", "\n", "two\nlines"]) {
        const f = join(dir, "bad-key");
        await writeFile(f, body);
        const e = make({ apiKeyFile: f });
        expect(await e.healthy?.(), JSON.stringify(body)).toBe(false);
      }
    });

    it("is read again after a 401, so a rotated key works without a restart, and a key that stays wrong is an error that does not contain it", async () => {
      const f = join(dir, "rotating-key");
      await writeFile(f, "old-key\n");
      answer = (r, s) => (r.auth === "Bearer new-key" ? ok(r, s) : s.writeHead(401).end("bad key"));
      const e = make({ apiKeyFile: f });
      await writeFile(f, "new-key\n");
      expect(await make({ apiKeyFile: f }).embed(["a"])).toHaveLength(1);
      await writeFile(f, "old-key\n");
      const stale = make({ apiKeyFile: f });
      await expect(stale.embed(["a"])).rejects.toThrow(/answered 401/);
      await writeFile(f, "new-key\n");
      expect(await stale.embed(["a"])).toHaveLength(1);
      expect(e.modelId).toBe(stale.modelId);
    });
  });

  describe("configuration", () => {
    const env = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };
    const ext = { WITAN_EMBEDDER: "openai-compatible", WITAN_EMBEDDER_BASE_URL: "https://api.example.com/v1/", WITAN_EMBEDDER_MODEL: "embed-small", WITAN_EMBEDDER_API_KEY_FILE: "/run/secrets/embed_key" };

    it("defaults to the local provider and reads the external one from its variables", () => {
      expect(loadConfig(env).embedder).toEqual({ provider: "local", modelDir: "/opt/witan/models/all-MiniLM-L6-v2" });
      expect(loadConfig({ ...env, WITAN_EMBEDDER_MODEL_DIR: "/m" }).embedder).toEqual({ provider: "local", modelDir: "/m" });
      expect(loadConfig({ ...env, ...ext }).embedder).toEqual({ provider: "openai-compatible", baseUrl: "https://api.example.com/v1", model: "embed-small", apiKeyFile: "/run/secrets/embed_key" });
    });

    it("refuses an API key in the environment, naming the file variable and not echoing the key", () => {
      let message = "";
      try {
        loadConfig({ ...env, ...ext, WITAN_EMBEDDER_API_KEY: KEY });
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toContain("WITAN_EMBEDDER_API_KEY_FILE");
      expect(message).not.toContain(KEY);
    });

    it("refuses an incomplete or mixed configuration", () => {
      for (const name of ["WITAN_EMBEDDER_BASE_URL", "WITAN_EMBEDDER_MODEL", "WITAN_EMBEDDER_API_KEY_FILE"]) {
        const { [name]: _gone, ...rest } = ext as Record<string, string>;
        expect(() => loadConfig({ ...env, ...rest }), name).toThrow(name);
      }
      expect(() => loadConfig({ ...env, WITAN_EMBEDDER: "sentence-magic" })).toThrow(/local or openai-compatible/);
      expect(() => loadConfig({ ...env, WITAN_EMBEDDER_BASE_URL: "https://x.example" })).toThrow(/WITAN_EMBEDDER is local/);
      expect(() => loadConfig({ ...env, ...ext, WITAN_EMBEDDER_MODEL_DIR: "/m" })).toThrow(/MODEL_DIR/);
    });

    it("requires https, except for localhost, and refuses credentials, a query or a fragment in the URL without echoing them", () => {
      expect(normaliseBaseUrl("https://api.example.com/v1/")).toBe("https://api.example.com/v1");
      expect(normaliseBaseUrl("http://localhost:8080/v1")).toBe("http://localhost:8080/v1");
      expect(normaliseBaseUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
      for (const bad of ["http://api.example.com/v1", "ftp://x/v1", "not a url", "https://user:pw@api.example.com/v1", "https://api.example.com/v1?key=abc", "https://api.example.com/v1#frag"]) {
        let message = "";
        try {
          normaliseBaseUrl(bad);
        } catch (e) {
          message = (e as Error).message;
        }
        expect(message, bad).toContain("WITAN_EMBEDDER_BASE_URL");
        expect(message).not.toContain("pw@");
        expect(message).not.toContain("abc");
      }
    });
  });

  describe("the startup warning (REQ-RET-011 no longer holds)", () => {
    it("says that note text and search queries are sent to the endpoint, on every rebuild too, and names the endpoint", () => {
      const w = externalEmbedderWarning("https://api.example.com/v1/");
      expect(w).toContain("https://api.example.com/v1");
      expect(w).toMatch(/text of notes and search queries is sent to that endpoint/);
      expect(w).toMatch(/every rebuild/);
    });

    it("is logged when the factory builds the external provider, and not when it builds the local one; the key is in no log line", async () => {
      const lines: string[] = [];
      const log = (m: string) => lines.push(m);
      createEmbedder({ provider: "local", modelDir: "/nowhere" }, log);
      expect(lines).toEqual([]);
      const e = createEmbedder({ provider: "openai-compatible", baseUrl: base, model: "embed-small", apiKeyFile: keyFile }, log);
      expect(lines).toHaveLength(1);
      expect(lines[0]).toMatch(/sent to that endpoint/);
      answer = ok;
      await e.embed(["x"]);
      await e.healthy?.();
      expect(lines.join("\n")).not.toContain(KEY);
      expect(JSON.stringify(e)).not.toContain(KEY);
    });
  });
});
