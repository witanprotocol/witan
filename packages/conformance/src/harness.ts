// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The harness listener: the one host the test build exempts from the SSRF guard (REQ-SEC-068). It serves what a
// case configures (a CIMD document, a 302, an oversized body, a slow body) over HTTP and over HTTPS with a
// per-run CA, and logs every request so a case can prove the server did or did not reach it.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer as httpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as httpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface HarnessTls {
  caPem: string;
  caPath: string;
  certPem: string;
  keyPem: string;
}

/** A fresh CA and a leaf for `host` and any extra names (DNS names or `localhost`). Needs the openssl CLI; keeps everything in a temp dir. */
export function makeHarnessCa(host: string, dir: string = mkdtempSync(join(tmpdir(), "witan-harness-")), extraNames: string[] = []): HarnessTls {
  const sh = (args: string[]): void => void execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
  const caCnf = ["[req]", "distinguished_name=dn", "x509_extensions=v3", "prompt=no", "[dn]", "CN=witan-harness-ca", "[v3]", "basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign"].join("\n");
  writeFileSync(join(dir, "ca.cnf"), caCnf);
  sh(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-config", "ca.cnf"]);
  writeFileSync(join(dir, "leaf.cnf"), `[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=${host}\n`);
  writeFileSync(join(dir, "leaf.ext"), `subjectAltName=${[host, ...extraNames].map((n) => `DNS:${n}`).join(",")}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
  sh(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-config", "leaf.cnf"]);
  sh(["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext"]);
  return loadHarnessTls(dir);
}

export interface Served {
  status: number;
  headers?: Record<string, string>;
  body?: string;
  /** Pad the body with spaces to this many bytes (an oversized document). */
  padTo?: number;
  /** Hold the response back this long (a slow server). */
  delayMs?: number;
}
export interface Hit {
  scheme: "http" | "https";
  method: string;
  path: string;
  host: string;
}

/** A TCP connection the listener accepted (before any request), or a TLS handshake that failed. */
export interface Conn {
  scheme: "http" | "https";
  kind: "connection" | "tls-error";
  detail?: string;
}

export class HarnessListener {
  private readonly log: Hit[] = [];
  private readonly conns: Conn[] = [];
  private readonly routes = new Map<string, Served>();
  private constructor(
    readonly host: string,
    readonly tls: HarnessTls,
    private readonly servers: Server[],
    readonly httpPort: number,
    readonly httpsPort: number,
  ) {}

  /** Binds all interfaces (a container reaches the host by name); ports default to 0 (ephemeral). */
  static async start(o: { host: string; tls: HarnessTls; httpPort?: number; httpsPort?: number }): Promise<HarnessListener> {
    const holder: { l?: HarnessListener } = {};
    const handler = (scheme: "http" | "https") => (req: IncomingMessage, res: ServerResponse): void => {
      holder.l?.handle(scheme, req, res);
    };
    const h = httpServer(handler("http"));
    const s = httpsServer({ cert: o.tls.certPem, key: o.tls.keyPem }, handler("https"));
    const listen = (srv: Server, port: number): Promise<number> =>
      new Promise((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(port, "0.0.0.0", () => resolve((srv.address() as { port: number }).port));
      });
    const [hp, sp] = [await listen(h, o.httpPort ?? 0), await listen(s, o.httpsPort ?? 0)];
    holder.l = new HarnessListener(o.host, o.tls, [h, s], hp, sp);
    // Every TCP connection counts, whether or not it ever sends a request: a refusal that is proved only by an empty
    // request log would pass a server that connected and then gave up at the TLS handshake.
    for (const [srv, scheme] of [[h, "http"], [s, "https"]] as const) srv.on("connection", () => holder.l?.conns.push({ scheme, kind: "connection" }));
    s.on("tlsClientError", (err) => holder.l?.conns.push({ scheme: "https", kind: "tls-error", detail: err.message }));
    return holder.l;
  }

  /** Where this process reaches the listener (the host name as the server is told it is handled by the caller). */
  get httpUrl(): string {
    return `http://localhost:${this.httpPort}`;
  }
  get httpsUrl(): string {
    return `https://localhost:${this.httpsPort}`;
  }

  /** The URL of this listener as the server under test must name it (the exempted harness host name). */
  serverUrl(path = "", scheme: "http" | "https" = "https"): string {
    return `${scheme}://${this.host}:${scheme === "https" ? this.httpsPort : this.httpPort}${path}`;
  }

  serve(path: string, r: Served): void {
    this.routes.set(path, r);
  }
  hits(): Hit[] {
    return [...this.log];
  }
  /** Every TCP connection and failed TLS handshake since the last `clear()`. A case that must prove "never contacted" asserts this is empty. */
  connections(): Conn[] {
    return [...this.conns];
  }
  clear(): void {
    this.log.length = 0;
    this.conns.length = 0;
  }
  async close(): Promise<void> {
    await Promise.all(this.servers.map((s) => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); })));
  }

  private handle(scheme: "http" | "https", req: IncomingMessage, res: ServerResponse): void {
    const path = (req.url ?? "/").split("?")[0] ?? "/";
    this.log.push({ scheme, method: req.method ?? "", path, host: req.headers.host ?? "" });
    const r = this.routes.get(path);
    if (!r) {
      res.writeHead(404).end();
      return;
    }
    const body = r.padTo !== undefined ? (r.body ?? "").padEnd(r.padTo, " ") : (r.body ?? "");
    const send = (): void => void res.writeHead(r.status, r.headers).end(body);
    if (r.delayMs) setTimeout(send, r.delayMs);
    else send();
  }
}

/** Loads the CA and leaf written by scripts/harness-ca.sh (WITAN_CONFORMANCE_HARNESS_DIR). */
export function loadHarnessTls(dir: string): HarnessTls {
  const read = (f: string): string => readFileSync(join(dir, f), "utf8");
  return { caPem: read("ca.pem"), caPath: join(dir, "ca.pem"), certPem: read("leaf.pem"), keyPem: read("leaf.key") };
}

/**
 * Starts the run's listener when the run script prepared one. Ports default to 8081 (http) and 8443 (https) and are
 * the ones a CIMD client_id on the harness host names. Returns undefined when no harness is configured.
 */
export async function startHarnessFromEnv(): Promise<HarnessListener | undefined> {
  const dir = process.env["WITAN_CONFORMANCE_HARNESS_DIR"];
  const host = process.env["WITAN_TEST_HARNESS_HOST"];
  if (!dir || !host) return undefined;
  return HarnessListener.start({
    host,
    tls: loadHarnessTls(dir),
    httpPort: Number(process.env["WITAN_CONFORMANCE_HARNESS_HTTP_PORT"] ?? 8081),
    httpsPort: Number(process.env["WITAN_CONFORMANCE_HARNESS_HTTPS_PORT"] ?? 8443),
  });
}
