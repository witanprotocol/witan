# Embedding: the local default and the external option

<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->

Search ranks notes by comparing vectors (embeddings) of the note text and of the query. The server makes those vectors with an embedder. Two providers exist; the operator chooses with `WITAN_EMBEDDER`. Whichever is chosen, a change of provider, model or vector size marks the search projection not ready and rebuilds it (REQ-CRYPT-126), and the server keeps answering `unavailable` for search until the rebuild is done.

## The local provider (default)

`WITAN_EMBEDDER=local` runs the model `all-MiniLM-L6-v2` on the server's CPU, inside the container. Nothing leaves the server (REQ-RET-011). The model files are fetched at image build, pinned by revision and SHA-256, and checked again at startup. Nothing is fetched while the server runs. `WITAN_EMBEDDER_MODEL_DIR` points at the model directory (default `/opt/witan/models/all-MiniLM-L6-v2`). The licences of the model and the runtime are in `THIRD_PARTY_NOTICES.md`.

### The runtime's telemetry

The local provider runs `onnxruntime-node`. Microsoft's official Linux build of that runtime contains a telemetry client that can send a device identifier, host details (processor model, memory, whether it runs in a container), model hashes and run counts and timings to Microsoft. It never receives note text: the server turns text into token numbers before the runtime sees anything, and none of the runtime's events carry them.

Witan switches that client off inside the server process before the runtime loads, whatever `ORT_DISABLE_TELEMETRY` says in the environment, and the container image sets the same switch. A promise from a vendor feature is not enough on its own, so every release, and every update of the runtime, is checked by `scripts/check-no-egress.sh`: the server runs with a proxy and a CA bundle configured, on a network with no way out, and the check fails if it opens any connection other than to its database, sends any DNS question for another name, or changes any file. The same run starts the runtime without the switch as a control and requires the detector to see its telemetry, so a silent pass cannot mean a broken detector.

As a second layer, deny the server container all outbound traffic except your identity provider (and the embedding service, if you chose an external one).

## The external provider

`WITAN_EMBEDDER=openai-compatible` sends text to an embedding service that speaks the `POST {base URL}/embeddings` interface most hosted and self-hosted services share. Set `WITAN_EMBEDDER_BASE_URL`, `WITAN_EMBEDDER_MODEL` and `WITAN_EMBEDDER_API_KEY_FILE` (a secret file holding the key; the key is never read from an environment variable and never appears in a log, an error or the model ID).

Choosing it means the text of every note and every search query leaves your deployment for that service, on every write, every search and every rebuild of the projection. The server says so in its log at every start. Pick a service you already trust with that content, over `https` (plain `http` is accepted only for a loopback address). The vector size is read from the service's first answer and stored with the model name, so a model change is noticed and rebuilt.
