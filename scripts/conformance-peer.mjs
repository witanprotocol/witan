// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// A second host for TC-AUTH-014 (e): it sits on an address the server's SSRF guard permits and counts every TCP
// connection made to it, so a server that follows a cross-host redirect is caught by the redirect rule alone.
// PEER_PORT takes the connections; PEER_STATS_PORT answers GET /stats and POST /reset over HTTP.
// Without PEER_CERT and PEER_KEY (paths) a connection is closed at once. With them the port speaks TLS with that
// certificate (TC-AUTH-014 (c3): a leaf for this host signed by the harness trust anchor, which the server must not
// trust for it), counts every request it receives, counts failed handshakes, and answers a valid client metadata document.
import { readFileSync } from "node:fs";
import { createServer as http } from "node:http";
import { createServer as https } from "node:https";
import { createServer as tcp } from "node:net";

const bind = process.env.PEER_BIND ?? "0.0.0.0";
let connections = 0;
let requests = 0;
let tlsErrors = 0;
const port = Number(process.env.PEER_PORT ?? 8444);
if (process.env.PEER_CERT && process.env.PEER_KEY) {
  const srv = https({ cert: readFileSync(process.env.PEER_CERT), key: readFileSync(process.env.PEER_KEY) }, (req, res) => {
    requests += 1;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ client_id: `https://${req.headers.host}${req.url}`, redirect_uris: ["https://client.example.test/cb"], token_endpoint_auth_method: "none" }));
  });
  srv.on("connection", (s) => {
    connections += 1;
    s.on("error", () => {});
  });
  srv.on("tlsClientError", () => {
    tlsErrors += 1;
  });
  srv.listen(port, bind);
} else {
  tcp((s) => {
    connections += 1;
    s.on("error", () => {});
    s.destroy();
  }).listen(port, bind);
}
http((req, res) => {
  if (req.method === "POST" && req.url === "/reset") {
    connections = requests = tlsErrors = 0;
    res.writeHead(200).end();
  } else if (req.method === "GET" && req.url === "/stats") res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ connections, requests, tlsErrors }));
  else res.writeHead(404).end();
}).listen(Number(process.env.PEER_STATS_PORT ?? 8445), bind);
