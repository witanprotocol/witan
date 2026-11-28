# Cass (crypto-architect)

# BrainProtocol v0.1: encryption at rest, key management and crypto-shredding

Status: first draft (BP-9), 2026-11-28. Normative unless marked informative.
Owner: crypto-architect. Companion files: `operator-access.md`, `conformance-cases.md`, `open-questions.md` in this folder. Builds on `spec/security/access-model.md` and `spec/security/threat-model.md` (authz-architect).

## 0. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Requirement IDs use the prefix `BP-CRYPT-nnn`. A requirement tagged **[pending Cn]** follows a recommendation in `open-questions.md` that the project owner has not yet ruled on.

Most requirements here bind the **reference server and any server that claims the storage profile** in section 1.3. The protocol itself (what a client sees) does not change with encryption: a client cannot tell whether a server encrypts at rest, except through the transport requirements in section 9.

### 0.1 What encryption is for here

**BP-CRYPT-001.** Encryption at rest supports the access model; it never replaces it. Every read MUST pass the access checks of `access-model.md` before any item data is decrypted or returned. A successful decryption MUST NOT be treated as evidence that a principal may read the data.

**BP-CRYPT-002.** Any cryptographic failure on a read path (unwrap failure, authentication tag mismatch, unknown key ID, unknown format version, key provider unreachable beyond the bound in BP-CRYPT-034) MUST result in the same not-found or error response the access model gives for a hidden item (BP-AUTHZ-001, BP-AUTHZ-030), MUST NOT fall back to any unencrypted copy, and MUST raise an integrity alert to the admin that carries no content.

## 1. Threats this design addresses, and those it does not

### 1.1 Adversaries considered (adds to `threat-model.md` section 3)

| ID | Adversary | Capability |
|---|---|---|
| C1 | Disk or volume thief | Has a copy of a data volume or a cloud disk snapshot. No running process, no key provider access. |
| C2 | Backup holder | Has some or all backup sets, possibly years old. No key provider access, or (C2+) also has the key provider. |
| C3 | Database reader | Can run SQL against the item store or read a dump (for example a misconfigured replica, a leaked dump, a DBA). Not inside the application process. |
| C4 | Database writer | Can modify rows (operator console, compromised migration, SQL injection elsewhere). |
| C5 | Operator | The party running the deployment: for the design partner, us (decision #20) and our hosting provider. Has infrastructure access and can deploy code. |
| C6 | Log and telemetry reader | Reads application logs, database server logs, traces and metrics, often with weaker controls than the data. |
| C7 | Former data subject's re-identifier | Tries to link an erased person to their pseudonym or recover their private items after erasure, from live data or backups. |

### 1.2 What each layer protects against

| Layer | C1 | C2 | C3 | C4 | C5 live | C6 | C7 |
|---|---|---|---|---|---|---|---|
| Volume encryption (section 3.3) | yes | no | no | no | no | no | partly |
| Application-level envelope encryption with keys outside the data store (sections 2 to 4) | yes | yes, unless C2+ | yes | detects (AAD binding) | no | no | no |
| Customer-held KEK with audited unwrap (`operator-access.md`) | yes | yes, also C2+ if the customer revokes | yes | detects | no, but every key release is logged in the customer's vault and the customer can revoke | no | no |
| Crypto-shredding with a separately retained keyring (section 6) | n/a | yes, after the erasure bound | yes | n/a | yes for erased data, after the bound | no | yes, after the bound |
| Content-free logs (section 8) | n/a | n/a | n/a | n/a | partly | yes | yes |

### 1.3 What this design does not protect against (stated plainly)

1. **A running, compromised server or a malicious operator with live access.** The application process holds the org key in memory while it serves requests. Anyone who can run code in it, attach a debugger, read its memory or ship a modified image can read everything the server can. Customer-held keys make this auditable and revocable, not impossible. Only confidential computing with attested key release narrows it (`operator-access.md` option O4), and even that depends on who controls the image.
2. **The search projection while the system runs.** Server-side keyword and vector search need plaintext terms and plaintext vectors inside the database engine. They are protected by volume encryption, database access control and the access model, not by application-level encryption (section 3.2).
3. **Copies outside the server.** Content returned to Claude, ChatGPT or a custom app lives in their conversation history, logs and any model provider cache. An embedding provider the admin configured (scope section 9) has seen the text. Erasure cannot reach any of these.
4. **Physical remnants on live storage.** Deleted database rows and freed blocks can remain on the live disk (dead tuples, unvacuumed pages, SSD remapping) until overwritten. Volume encryption covers them; crypto-shredding covers them only where the data was encrypted under a key that is then destroyed.
5. **Personal data about a person inside shared content** (BP-SEC-045). Crypto-shredding removes what was encrypted under the person's key; it does not find their name in an org item.
6. **Timing, size and access-pattern side channels.** Ciphertext length reveals approximate content length; the item store reveals item counts, scope IDs and timestamps to C3.

## 2. Storage model

### 2.1 Three stores

**BP-CRYPT-010.** A conforming server MUST keep persistent data in three logically separate stores:

| Store | Holds | Encryption | Backed up |
|---|---|---|---|
| **Item store** (sealed) | Items and versions, titles, content, declared sources, embeddings (sealed copy), provenance, audit log, person records, scope definitions, grants | Application-level AEAD for every field in section 3.1 class S; plaintext only for class M fields | Yes, long retention allowed |
| **Keyring** | Wrapped org key record, wrapped person keys, wrapped item data keys, directory lookup index, key lifecycle log, erasure log | Every key wrapped (section 4); lookup index is a keyed MAC | Yes, separately, with retention no longer than the erasure bound (BP-CRYPT-061) |
| **Search projection** | Plaintext keyword index terms and plaintext vectors for live, non-erased items; observed-source records (BP-SEC-035) | Volume encryption only | **Never**. Rebuilt from the item store and keyring |

**BP-CRYPT-011.** The keyring MUST be stored so that it can be backed up, restored and deleted independently of the item store. Item-store backups, snapshots, replicas and write-ahead-log archives MUST NOT contain the keyring.

**BP-CRYPT-012.** The search projection MUST be excluded from every backup, snapshot, write-ahead-log archive and logical dump. It MUST be fully rebuildable from the item store and keyring. After a restore or crash that empties the projection, search MUST return an explicit "search unavailable" error until the rebuild completes, never a silently partial result set.

Informative (Postgres, the reference storage): the three stores can be two or three Postgres databases. For the projection, `UNLOGGED` tables are excluded from WAL and from `pg_basebackup` (which keeps only the init fork), but `pg_dump` includes their data unless run with `--no-unlogged-table-data`. Physical backups and WAL archiving are per cluster, so an install that uses point-in-time recovery MUST put the keyring in a separate cluster (or a separate key-value store) to meet BP-CRYPT-011. A `docker compose` install that uses logical dumps can keep all three databases in one cluster.

### 2.2 Data classes

**BP-CRYPT-013.** Every persisted field MUST be assigned one of these classes, and the server's schema documentation MUST list the class of each field:

- **Class S (sealed):** encrypted with an item or person data key (section 4). Item title, content, every version, chunk text, sealed embedding vectors, declared outside-document citations (URLs and titles), sensitivity label free text if any, scope display names and descriptions, person record (directory subject identifiers, display name, email, UPN), notification payloads queued for delivery.
- **Class M (metadata, plaintext in the item store):** needed for access decisions, filtering and joins: random item, version, scope and person-handle IDs, status, scope ID, owner handle, agent ID, timestamps, trust level, agent-written flag, brain-item source IDs, `supersedes`, key IDs and format versions.
- **Class P (projection plaintext):** keyword index terms and vectors in the search projection only.
- **Class X (never persisted):** access and refresh token values (only their SHA-256 hashes are stored), search query text, request bodies, decrypted keys outside the keyring's wrapped form.

**BP-CRYPT-014.** Embeddings MUST be treated as content (class S in the item store, class P in the projection). Published research shows text can be largely reconstructed from its embedding (Morris et al., "Text Embeddings Reveal (Almost) As Much As Text", EMNLP 2023).

**BP-CRYPT-015.** Scope IDs, item IDs and person handles MUST be random (at least 122 bits, for example UUIDv4) and MUST NOT encode names, titles or directory identifiers, because they are class M and visible to C3.

## 3. Encryption at rest

### 3.1 Primitives

**BP-CRYPT-020.** Only these primitives are used, from vetted libraries:

| Purpose | Primitive | Reference |
|---|---|---|
| Field and key encryption | AES-256-GCM, 96-bit random nonce, 128-bit tag | NIST SP 800-38D |
| Subkey derivation | HKDF-SHA-256 | RFC 5869 |
| Blind lookup index, audit chain MAC | HMAC-SHA-256 | RFC 2104 |
| Escrow and backup sealing to a public key | HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; or `age` (X25519, ChaCha20-Poly1305) for files | RFC 9180; age-encryption.org/v1 |
| Brain token signing | ES256 or EdDSA (Ed25519) | RFC 7518, RFC 8037 |
| Random values | the operating system CSPRNG | |

No other cipher, mode or construction MAY be used. Unauthenticated modes (CBC, CTR, ECB without a MAC) MUST NOT be used for any data the server writes.

**BP-CRYPT-021.** Every ciphertext MUST carry a header with a format version, an algorithm identifier and the ID and version of the key that protects it, so that algorithms and keys can rotate without ambiguity. A reader MUST reject any unknown format version or algorithm identifier (BP-CRYPT-002).

**BP-CRYPT-022.** Every AEAD operation MUST bind associated data (AAD) built as an unambiguous, length-prefixed encoding of: format version, org ID, record type, record ID, field name, item version (where applicable) and key ID. Wrapped item data keys MUST additionally bind the wrapping context: for a key wrapped under a person key, the owner handle; for a key wrapped under the shared key, the scope ID. Effect: a database writer (C4) who copies a ciphertext into another row, another item, another version or another org, or who changes an item's scope or owner column, causes an authentication failure on read, and BP-CRYPT-002 denies.

**BP-CRYPT-023.** A key used with random 96-bit nonces MUST NOT be used for more than 2^32 encryptions (SP 800-38D section 8.3). Data keys encrypt only one item version's fields, so they stay far below this. Wrapping keys (person keys, shared key epochs) MUST carry a use counter in the keyring and MUST be rotated before 2^31 wraps.

Informative: AES-GCM is not key-committing. Partitioning-oracle attacks need the attacker to choose or influence keys; here every key comes from the keyring through an authenticated unwrap, and the key ID is bound in the AAD, so the condition does not arise. Revisit if a future version lets clients supply keys.

### 3.2 What is encrypted, and with which key

| Data | Store | Protection | Key |
|---|---|---|---|
| Private and pending item content, title, versions, sealed embeddings | Item store | AEAD per field | Item data key, wrapped under the **owner's person key** |
| Published and superseded item content, title, sealed embeddings | Item store | AEAD per field | Item data key, wrapped under the **org shared key** (current epoch) |
| Withheld items | Item store | As before withholding | Unchanged |
| Provenance | Item store | Class M handles and IDs only; human-readable identity resolved from the person record at read time | Person key (person record) |
| Person record | Item store | AEAD | Person key |
| Audit log | Item store | Class M fields plus a sealed detail field; hash chain (BP-CRYPT-071) | Audit key (derived) |
| Directory lookup (`tid`+`oid` or `iss`+`sub` to person handle) | Keyring | HMAC blind index; the handle is the only value | Lookup key (derived) |
| Observed-source records (BP-SEC-035) | Search projection | Volume only; expire at the observation window | n/a |
| Keyword index, vector index | Search projection | Volume only | n/a |
| Sessions, refresh token hashes, authorization codes | Item store | SHA-256 hashes of token values; session metadata class M | n/a |
| Pagination tokens (BP-AUTHZ-038) | Not stored | AEAD-sealed, AAD binds request context and query hash | Pagination key (derived, rotated daily) |
| Backups | Backup media | Whole-set AEAD in addition to field encryption (section 7) | Backup recipient key |

**BP-CRYPT-024.** Item store content in class S MUST be encrypted before it leaves the application process. Database-level transparent encryption (for example the pg_tde extension) or volume encryption alone does not satisfy this requirement, because a database reader (C3) sees plaintext through them.

**BP-CRYPT-025.** Pagination tokens, approval links and any other opaque value the server hands to a client MUST be AEAD-sealed (not only signed) when they carry any item ID, query, offset or scope, so that decoding them yields nothing (TC-LEAK CANARY assertion).

### 3.3 Volume encryption

**BP-CRYPT-026.** Every volume that holds the item store, the keyring, the search projection, logs or temporary files SHOULD be encrypted at the block or filesystem layer (for example LUKS/dm-crypt, or the hosting provider's disk encryption). Deployments that we operate (decision #20) MUST do so. The volume key MUST NOT be stored on the volume it protects.

**BP-CRYPT-027.** Swap MUST be disabled or encrypted on hosts running the application or the database. Core dumps and heap snapshots of the application MUST be disabled in production, and debugger or inspector ports (for Node, `--inspect`) MUST NOT be enabled, because each is a way to read keys out of memory.

## 4. Key hierarchy

### 4.1 Keys

```
KEK (key encryption key)          held by the key provider, never leaves it when the provider is external
 └─ Org key (256-bit random)      stored only wrapped by the KEK, in the keyring
     ├─ Shared key, epoch e       HKDF(org key, info = "bp/v1/shared" || org ID || e)
     ├─ Lookup key                HKDF(org key, info = "bp/v1/lookup" || org ID)
     ├─ Audit key                 HKDF(org key, info = "bp/v1/audit" || org ID || epoch)
     ├─ Pagination key, day d     HKDF(org key, info = "bp/v1/page" || org ID || d)
     └─ Person key (random, one per user)   wrapped by the org key, in the keyring
 Item data key (random, one per item version)
     wrapped by the owner's person key while private or pending,
     wrapped by the shared key once published
 Separate roots: brain token signing key, Entra app credential, backup recipient key, recovery escrow key
```

**BP-CRYPT-030.** All data keys, person keys and the org key MUST be generated from the operating system CSPRNG with 256 bits of entropy. Person keys and item data keys MUST NOT be derived from any other key or identifier, so that destroying them is final.

**BP-CRYPT-031.** Keys MUST NOT be stored next to the data they protect: the org key exists at rest only wrapped by the KEK; person keys and item data keys exist at rest only wrapped, and only in the keyring; the KEK is never in the item store, keyring, projection or any backup of them.

**BP-CRYPT-032.** On publication (approval page, BP-SEC-030), the server MUST, in one atomic keyring operation, wrap the item version's data key under the current shared key epoch and delete the copy wrapped under the writer's person key. On rejection back to private, the reverse. Content is not re-encrypted; the AAD of the wrapped key binds the new scope (BP-CRYPT-022).

**BP-CRYPT-033.** The org key record in the keyring MUST include a key-check value (HMAC-SHA-256 under the org key over a fixed label and the org ID). After unwrap, the server MUST verify it before use; a mismatch is a fatal startup error. This binds the KEK-wrapped blob to the org even when the provider's wrap operation accepts no AAD.

**BP-CRYPT-034.** The server holds the unwrapped org key in memory only, as an opaque key object, never as a string, never logged. It MUST unwrap again through the key provider at least every 15 minutes (aligned with decision #14). If the provider is unreachable or refuses, the server MAY keep serving with the cached org key until 15 minutes after the last successful unwrap, and MUST then deny every request that needs decryption [pending C4]. A customer who revokes the KEK therefore cuts off the running service within about 15 minutes.

### 4.2 Key provider interface

**BP-CRYPT-035.** The server MUST access the KEK only through a key provider interface with these operations:

| Operation | Input | Output |
|---|---|---|
| `wrap` | KEK reference, plaintext key (32 bytes), context (org ID, purpose) | wrapped blob, KEK version used |
| `unwrap` | KEK reference, KEK version, wrapped blob, context | plaintext key, or a failure |
| `describe` | KEK reference | provider type, KEK versions available, whether the provider binds context, whether keys are non-exportable |
| `health` | | reachable or not |

The interface wraps keys only; it never sees item data. Providers SHOULD bind the context as AAD or encryption context where they support it. Every `wrap` and `unwrap` MUST be logged by the brain (key lifecycle log, BP-CRYPT-072) with time, KEK reference and version, purpose and the triggering event (startup, periodic refresh, rotation), and SHOULD be logged by the provider itself.

**BP-CRYPT-036.** A conforming server MUST ship a **local provider** that needs no external service, and SHOULD ship at least one external provider. The reference server targets:

| Provider | KEK lives in | Operations used | Notes |
|---|---|---|---|
| `local` | A 32-byte file mounted read-only from outside every data volume (for example a Docker secret), mode 0400 | AES-256-GCM wrap in process | Default for `docker compose`. Protects volume copies and backups stored elsewhere; does not protect against a host compromise, because KEK and data sit on one host. |
| `vault-transit` | HashiCorp Vault or OpenBao transit engine, key type `aes256-gcm96`, not exportable | `encrypt`/`decrypt` with `associated_data`, `rewrap` | Cloud independent; Vault audit device logs every call. |
| `azure-keyvault` | Azure Key Vault (RSA 3072 or 4096, HSM-backed in Premium) or Managed HSM (AES-256) | `wrapKey`/`unwrapKey` (RSA-OAEP-256, or A256KW/AES-GCM on Managed HSM) | The brain's identity needs only get, wrap and unwrap (built-in role "Key Vault Crypto Service Encryption User"), never delete, purge or export. Authenticate with a certificate or workload identity federation, not a client secret. Diagnostic logs (AuditEvent) go to the customer's workspace. |
| `aws-kms`, `gcp-kms`, `pkcs11` | AWS KMS, Google Cloud KMS, an HSM | Encrypt/Decrypt with encryption context; PKCS#11 wrap | Optional, community. |

**BP-CRYPT-037.** No external key provider is REQUIRED by the protocol or the reference server. Choosing one MUST NOT change any protocol behaviour or conformance result except the TC-CRYPT cases that name a provider capability.

Informative, TypeScript/Node examples (the reference server's language): `node:crypto` (`createCipheriv('aes-256-gcm')` with `setAAD` and an explicit 16-byte `authTagLength`, `hkdfSync('sha256', ...)`, `createHmac`, `randomBytes`, `createSecretKey` for key objects, `timingSafeEqual`); `@hpke/core` for HPKE; `age-encryption` (typage) or the `age` CLI for backup files; `@azure/keyvault-keys` (`CryptographyClient.wrapKey`/`unwrapKey`) with `@azure/identity`; Vault and OpenBao transit over their HTTP API; `@aws-sdk/client-kms`. Do not use `crypto.createCipher` (deprecated, no IV), `crypto-js`, or any hand-written mode. Node cannot guarantee that key bytes are wiped from memory; key objects reduce copies but do not remove the risk in section 1.3 item 1.

### 4.3 Recovery escrow

**BP-CRYPT-038.** [pending C5] At org creation and after every org key rotation, the server SHOULD seal the org key to a recovery public key held offline by the customer (HPKE, BP-CRYPT-020), and store the sealed blob with the backups. The server never holds the recovery private key. Escrow recovers shared knowledge and the ability to read item-store backups if the KEK is lost; it does not recover person keys (they stay shreddable) and so does not recover private items whose keyring entries are lost.

## 5. Rotation and key lifecycle

**BP-CRYPT-040.** Cryptoperiods (after NIST SP 800-57 Part 1): KEK, at most 2 years of wrapping use, rotated in the provider; org key, rotated on suspicion of compromise and at least every 2 years; shared key, new epoch at least yearly and at every org key rotation; pagination key, daily; brain token signing key, at most 90 days, with the previous public key kept until every token it signed has expired; item data keys are never reused across item versions and are not rotated (shared items are immutable, BP-SEC-033).

**BP-CRYPT-041.** KEK rotation MUST be done by rewrapping the org key under the new KEK version (one `unwrap` and one `wrap`, or the provider's `rewrap`). The old KEK version MAY be disabled once the rewrap is confirmed and every item-store backup that the escrow does not cover has been checked to be restorable.

**BP-CRYPT-042.** Org key rotation MUST: create a new org key; rewrap every person key; start a new shared key epoch; rewrap every published item data key in the background; and destroy the old org key once no keyring entry refers to it. Until the rewrap completes, both org keys are held.

**BP-CRYPT-043.** Rotation alone does not answer a compromise of decrypted data keys (an attacker who read process memory). After such a compromise the server MUST also re-encrypt the affected items under new data keys. The admin page SHOULD offer this as a separate action.

**BP-CRYPT-044.** Every key creation, rotation, rewrap, destruction and failed unwrap MUST be recorded in the key lifecycle log (BP-CRYPT-072).

## 6. Crypto-shredding and erasure

Decision #15 sets the semantics; `access-model.md` section 6.6 sets the access requirements. This section makes erasure reach backups and makes it hold even when a restore procedure is not followed.

### 6.1 Person handles as pseudonyms

**BP-CRYPT-050.** Every user principal MUST be represented in the item store by a random **person handle** (BP-CRYPT-015), assigned when the account is first seen. Provenance, history, audit records, steward assignments, sessions and grants MUST refer to the handle, never to the directory subject identifier, email, UPN or name. These attributes MUST exist only in the person record, sealed under the person key, and in the keyring's lookup index as a keyed MAC.

**BP-CRYPT-051.** After erasure, the handle is the pseudonym required by BP-SEC-043 and BP-SEC-046: it was random, it is the same in every record (so rollback by writer still works, TC-POIS-023), and once the person key and lookup entry are destroyed no mapping to the former identity exists in the live system. Pre-erasure backups still hold the sealed person record, which becomes unreadable once every keyring backup holding the person key has expired (BP-CRYPT-061).

**BP-CRYPT-052.** On sign-in, the server MUST find the person handle through the lookup index (HMAC-SHA-256 under the lookup key over a length-prefixed encoding of the directory issuer and immutable subject, per BP-PRIN-003). If no entry exists, a new handle and person key are created. A person who signs in again after erasure therefore gets a new handle and nothing of their former private scope.

### 6.2 What an erasure does

**BP-CRYPT-053.** A personal-data erasure of a user MUST, in this order:
1. Revoke their sessions (BP-SEC-043).
2. In the keyring, in one transaction: delete every item data key wrapped under their person key, delete their person key, delete their lookup index entry, and append an erasure log entry (handle, time, acting admin handle, counts; no identity).
3. Delete their private and pending items, every version, chunk and sealed embedding, from the item store (BP-SEC-042).
4. Delete their entries and observed-source records from the search projection.
5. Report completion, stating the date by which backups no longer hold the person key (BP-CRYPT-061).

Step 2 comes before step 3 so that a failure part-way leaves the person's data unreadable rather than readable.

**BP-CRYPT-054.** Deleting any single item MUST delete its data key from the keyring in the same operation that marks it deleted, before the delete is reported complete. Every deletion is therefore a crypto-shred: an item-store backup restored with a later keyring cannot decrypt it, even if the erasure log replay required by BP-SEC-042 is skipped.

**BP-CRYPT-055.** Items the erased person wrote that were already published stay readable (BP-SEC-044): their data keys are wrapped under the shared key, not the person key. Their provenance shows the handle; the person's name is no longer resolvable.

**BP-CRYPT-056.** The keyring MUST be vacuumed or compacted after an erasure (for Postgres, `VACUUM` on the keyring tables, and `VACUUM FULL` at least weekly) so that deleted key rows do not stay in live pages longer than needed. Section 1.3 item 4 still applies to the physical medium.

### 6.3 What crypto-shredding cannot reach (must be stated to the data subject and the customer)

**BP-CRYPT-057.** The erasure confirmation shown to the admin, and the server's documentation, MUST state at least:
- shared items the person wrote stay, and personal data inside their content is not removed (BP-SEC-045);
- copies held by AI clients and model providers (conversation history, client logs, provider caches, an admin-configured embedding provider) are outside the server's reach;
- backups hold the person's key until the erasure bound date, after which the person's private data in every backup is unreadable;
- before that date, a party holding both a keyring backup from before the erasure and the KEK could read it.

## 7. Backups

**BP-CRYPT-060.** Item-store backups and keyring backups MUST each be encrypted as a whole with an AEAD scheme under a backup key that is not the KEK, not the org key and not stored with the backup. Sealing to a public recipient key (`age` or HPKE) is RECOMMENDED, so that the backup job can write backups it cannot read. If a backup tool's own encryption is not authenticated (for example a CBC mode), its output MUST be additionally sealed with `age` or equivalent.

**BP-CRYPT-061.** [pending C2] Keyring backups MUST be retained for no longer than the configured **erasure bound** (RECOMMENDED default: 30 days), and MUST be taken at least as often as item-store backups. After the bound, no backup holds a destroyed person key or item data key. Item-store backups MAY be kept longer, because without the keyring they hold only ciphertext and class M metadata.

**BP-CRYPT-062.** A restore MUST restore the keyring from a backup no older than the item-store backup, MUST replay the erasure log (BP-SEC-042), and MUST rebuild the search projection only from items whose data key is present. Rows whose data key is absent MUST be treated as erased and purged.

**BP-CRYPT-063.** The KEK (or its provider reference), the backup private key and the recovery escrow private key MUST be kept apart from the backups they unlock. For the `local` provider, the KEK file MUST be backed up separately from the data, and the install SHOULD print a one-time recovery kit at first run.

Informative: the erasure bound is a data-loss trade-off. If every keyring backup within the bound is lost, private items are lost (escrow, BP-CRYPT-038, recovers shared items). This is the cost of making erasure real in backups.

## 8. Logs, telemetry and the audit log

**BP-CRYPT-070.** Application logs, database server logs, traces, metrics and error reports MUST NOT contain item content, titles, sealed field plaintext, search query text, embedding vectors, token values, keys, or directory identifiers, emails or names. They MAY contain random IDs and person handles. For Postgres this means at least: `log_statement = none`, no `log_min_duration_statement` with parameters, `log_parameter_max_length = 0`, `log_parameter_max_length_on_error = 0`, and parameterised queries only, because a logged failing statement with inline literals would carry content. OpenTelemetry spans MUST NOT record request or response bodies or query text as attributes.

**BP-CRYPT-071.** The audit log MUST be append-only and tamper-evident: each record carries an HMAC-SHA-256 under the audit key over the record and the previous record's MAC. The server MUST verify the chain on demand from the admin page and SHOULD export chain heads periodically to a store the operator cannot rewrite (for example the customer's log workspace). Audit records carry no content (BP-SEC-047); any free-text detail is sealed.

**BP-CRYPT-072.** A key lifecycle log (in the keyring) MUST record every event in BP-CRYPT-035 and BP-CRYPT-044. It carries key IDs, versions, purposes and actors (handles), never key material.

**BP-CRYPT-073.** [pending C6] The server SHOULD keep a content-free read audit: per request, the request context (user handle, agent ID, session ID) and the IDs of items whose data was decrypted. This makes every data key use attributable to a request. It does not detect decryption by code that bypasses the request path (section 1.3 item 1).

## 9. Transport

**BP-CRYPT-080.** Every client-facing endpoint (MCP endpoint, authorization server, approval and admin pages, metadata documents) MUST be served over TLS 1.2 or 1.3 with AEAD cipher suites only, SHOULD prefer TLS 1.3, and MUST send HSTS. Plain HTTP MAY only redirect and MUST NOT serve any data.

**BP-CRYPT-081.** Every connection from the application to the database, the key provider, the embedding service, the directory (Microsoft Graph) and the backup target MUST use TLS with certificate and host name verification (for Postgres, `sslmode=verify-full`), except a connection over a Unix socket or loopback inside one host or one container network namespace. A `docker compose` install MAY use the private compose network without TLS for the database and the local embedding service, and MUST document that this trusts the host. Deployments we operate MUST use TLS on every hop.

**BP-CRYPT-082.** Credentials for the key provider and the directory MUST NOT be passed as environment variables in deployments we operate; they come from mounted secrets, workload identity or certificates.

## 10. Secrets inventory (informative)

| Secret | Purpose | Lives in | Rotation |
|---|---|---|---|
| KEK | Wraps the org key | Key provider (or local file) | ≤ 2 years |
| Org key | Root of data keys | Keyring, wrapped | ≤ 2 years, on suspicion |
| Person keys | Wrap a person's private item keys and person record | Keyring, wrapped | On compromise |
| Item data keys | Encrypt one item version | Keyring, wrapped | Never (immutable) |
| Brain token signing key | Signs 15-minute access tokens | Key provider (sign operation) or keyring, wrapped | ≤ 90 days |
| Approval and admin session secret, CSRF key | Page sessions | Derived from org key or keyring, wrapped | ≤ 90 days |
| Entra app credential | Sign-in and Graph | Key provider or mounted secret; certificate preferred over client secret | Per tenant policy, ≤ 1 year |
| Backup recipient key | Seals backups | Private part offline; public part in config | ≤ 2 years |
| Recovery escrow key | Recovers org key | Offline, customer-held | On custodian change |

## 11. Traceability

| Scope item (brief) | Requirements | Cases |
|---|---|---|
| 1. What is encrypted, transit | BP-CRYPT-010 to 027, 070 to 082 | TC-CRYPT-001 to 003, 011, 014, 015 |
| 2. Key hierarchy, rotation, provider interface | BP-CRYPT-030 to 044 | TC-CRYPT-008 to 010, 016 |
| 3. Crypto-shredding | BP-CRYPT-050 to 063 | TC-CRYPT-004, 005, 012, 017 |
| 4. Operator access | `operator-access.md` BP-CRYPT-090 to 096 | TC-CRYPT-009, 018 |
| 5. Integrity | BP-CRYPT-002, 022, 071 | TC-CRYPT-006, 007, 013 |

## Sources

- NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: GCM and GMAC. https://csrc.nist.gov/pubs/sp/800/38/d/final
- NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management. https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- RFC 5869 HKDF; RFC 9180 HPKE; RFC 2104 HMAC; RFC 8446 TLS 1.3.
- OWASP Cryptographic Storage Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- PostgreSQL 19, Streaming Replication Protocol, BASE_BACKUP (unlogged relations excluded except the init fork). https://www.postgresql.org/docs/current/protocol-replication.html
- PostgreSQL, pg_basebackup (whole cluster only). https://www.postgresql.org/docs/current/app-pgbasebackup.html
- Percona pg_tde (TDE as an extension, not in core). https://www.percona.com/blog/the-pg_tde-extension-is-now-ready-for-production/
- HashiCorp Vault transit secrets engine API (associated_data, rewrap, deletion_allowed). https://developer.hashicorp.com/vault/api-docs/secret/transit
- Azure Key Vault soft-delete and purge protection (7 to 90 day retention). https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview
- Morris et al., Text Embeddings Reveal (Almost) As Much As Text, EMNLP 2023. https://arxiv.org/abs/2310.06816
