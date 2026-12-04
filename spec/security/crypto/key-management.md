# Cass (crypto-architect)

# Witan Protocol v0.1: encryption at rest, key management and crypto-shredding

Status: draft 7, 2026-12-04. Normative unless marked informative. Draft 3 applied the erasure bound ruling (`open-questions.md` C10). Draft 4 adds the built-in account record and outbound notices (REQ-CRYPT-111, 112), email confirmation and email change records (REQ-CRYPT-117) and the signing key provider operations, revocation record and restore rule (REQ-CRYPT-113 to 115). Draft 5 moves the read log out of the search projection into its own crash-safe store (REQ-CRYPT-118), and adds the local key file format and startup checks (REQ-CRYPT-119, 120), the encodings (REQ-CRYPT-121), the rule that AAD comes from the item row (REQ-CRYPT-122), the signing key at rest (REQ-CRYPT-123), the scope metadata key (REQ-CRYPT-124), one sealed record per version (REQ-CRYPT-125) and the projection rebuild path (REQ-CRYPT-126), and says which key events the key lifecycle log records (REQ-CRYPT-044); the sealed embedding copy becomes optional. Its review round expires the read log by whole storage units (REQ-CRYPT-118), states what the AAD does not bind (section 1.3 item 8), adds the deployment and periodic key checks (REQ-CRYPT-120 items 6 and 7) and the rebuild completeness check (REQ-CRYPT-126), and completes the org key rotation steps (REQ-CRYPT-042), including the archive of earlier audit epoch keys and separate audit MAC and seal subkeys (REQ-CRYPT-071). It also states the limit of read log expiry against volume snapshots (section 1.3 item 9). Draft 6 applies the rulings on OI-18, OI-21, OI-22 and OI-23: the person-wrap AAD binds the scope, the status class and the target scope, and proposing, withdrawing and rejecting rewrap the data key (REQ-CRYPT-022, 032, 122, new REQ-CRYPT-127); a restore starts the write pause of REQ-SEC-071 (REQ-CRYPT-062, 118); read log expiry follows the window in force (REQ-CRYPT-118 item 3); the key file mode refusal stays (REQ-CRYPT-119). It also states the AAD of an archived audit key (REQ-CRYPT-042) and lists the audit archive wrapping key in REQ-CRYPT-040. Its review round keeps a version whose wraps do not match its restored row (REQ-CRYPT-062), states the replay of an earlier state's wrap (section 1.3 item 8), resolves and deletes every wrap of a data key (REQ-CRYPT-032, 045, 054), and fails closed on an unknown status and scope combination (REQ-CRYPT-122). Draft 7 applies the slice 2a review: the bound of REQ-CRYPT-034 also holds on a monotonic clock, and an expired key is unwrapped again at once; a public signing key is authenticated before use (REQ-CRYPT-123 item 5), with a named MAC key for the tag of a retired key (section 4.1, REQ-CRYPT-040), a re-tag at org key rotation (REQ-CRYPT-042), no tag for an exposed or revoked key, and the public part of a provider-held key taken from the provider (REQ-CRYPT-113 item 5); the stale-wrap sweep skips its pass during a write pause and runs its startup pass only after the restore check (REQ-CRYPT-032 item 4).
Owner: crypto-architect. Companion files: `operator-access.md`, `conformance-cases.md`, `open-questions.md` in this folder. Builds on `spec/security/access-model.md` and `spec/security/threat-model.md` (authz-architect), and on `spec/provenance.md` and `spec/erasure.md` (spec author).

## 0. Conventions

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Requirement IDs use the prefix `REQ-CRYPT-nnn`. References to other sections use their own `REQ-<AREA>-nnn` IDs. Test cases use `TC-CRYPT-nnn`.

Most requirements here bind the **reference server and any server that claims the storage profile** of this document. The protocol itself (what a client sees) does not change with encryption: a client cannot tell whether a server encrypts at rest, except through the transport requirements in section 9.

"Deployments we operate" means deployments of the Witan reference server run by the Witan project or its hosted service on behalf of a customer. Their extra requirements are in `operator-access.md`.

### 0.1 What encryption is for here

**REQ-CRYPT-001.** Encryption at rest supports the access model; it never replaces it. Every read MUST pass the access checks of `access-model.md` before any item data is decrypted or returned. A successful decryption MUST NOT be treated as evidence that a principal may read the data. Paths that decrypt only to re-seal data (for example REQ-CRYPT-045, 046 and 124) or to serve a person's own sign-in (REQ-CRYPT-111, 112) return nothing to another principal and are not reads under this requirement. The projection rebuild of REQ-CRYPT-126 is the only path that hands item plaintext to another component without an access decision.

**REQ-CRYPT-002.** Any cryptographic failure on a read path (unwrap failure, authentication tag mismatch, unknown key ID, unknown format version, key provider unreachable beyond the bound in REQ-CRYPT-034) MUST result in the same not-found or error response the access model gives for a hidden item (REQ-AUTHZ-001, REQ-AUTHZ-030), MUST NOT fall back to any unencrypted copy, and MUST raise an integrity alert to the admin that carries no content.

## 1. Threats this design addresses, and those it does not

### 1.1 Adversaries considered (adds to `threat-model.md` section 3)

| ID | Adversary | Capability |
|---|---|---|
| CA1 | Disk or volume thief | Has a copy of a data volume or a cloud disk snapshot. No running process, no key provider access. |
| CA2 | Backup holder | Has some or all backup sets, possibly years old. No key provider access, or (CA2+) also has the key provider. |
| CA3 | Database reader | Can run SQL against the item store or read a dump (for example a misconfigured replica, a leaked dump, a DBA). Not inside the application process. |
| CA4 | Database writer | Can modify rows (operator console, compromised migration, SQL injection elsewhere). |
| CA5 | Operator | The party running the deployment: in deployments we operate, us and our hosting provider (actor T9 in `threat-model.md`). Has infrastructure access and can deploy code. |
| CA6 | Log and telemetry reader | Reads application logs, database server logs, traces and metrics, often with weaker controls than the data. |
| CA7 | Former data subject's re-identifier | Tries to link an erased person to their pseudonym or recover their private items after erasure, from live data or backups. |

### 1.2 What each layer protects against

| Layer | CA1 | CA2 | CA3 | CA4 | CA5 live | CA6 | CA7 |
|---|---|---|---|---|---|---|---|
| Volume encryption (section 3.3) | yes | no | no | no | no | no | partly |
| Application-level envelope encryption with keys outside the data store (sections 2 to 4) | yes | yes, unless CA2+ | yes | partly: detects moved ciphertext and the changes REQ-CRYPT-022 and 122 name (AAD binding), not changed access data (section 1.3 item 8) | no | no | no |
| Provider-managed KEK in a separate, non-exportable key service, with two-person break-glass (`operator-access.md` section 5) | yes | yes, unless the attacker also controls our key service | yes | partly, as above | no; every key use is logged and shown to the customer, but the customer cannot revoke on their own | no | no |
| Customer-held KEK (bring your own key) with audited unwrap (`operator-access.md` section 5) | yes | yes, also CA2+ once the customer revokes | yes | partly, as above | no, but every key release is logged in the customer's vault and the customer can revoke | no | no |
| Crypto-shredding with a separately retained keyring (section 6) | n/a | yes, after the erasure bound | yes | n/a | yes for erased data, after the bound | no | yes, after the bound |
| Content-free logs (section 8) | n/a | n/a | n/a | n/a | partly | yes | yes |

### 1.3 What this design does not protect against (stated plainly)

1. **A running, compromised server or a malicious operator with live access.** The application process holds the org key in memory while it serves requests. Anyone who can run code in it, attach a debugger, read its memory or ship a modified image can read everything the server can. Either key ownership mode makes this auditable; only bring your own key makes it revocable by the customer. Neither makes it impossible. Only confidential computing with attested key release narrows it (`operator-access.md` option O4), and even that depends on who controls the image.
2. **The search projection while the system runs.** Server-side keyword and vector search need plaintext terms and plaintext vectors inside the database engine. They are protected by volume encryption, database access control and the access model, not by application-level encryption (section 3.2).
3. **Copies outside the server.** Content returned to an AI client or a custom app lives in its conversation history, logs and any model provider cache. An embedding provider the admin configured has seen the text; when the server keeps no sealed embedding copy (REQ-CRYPT-010), it sees the whole corpus again at every projection rebuild (REQ-CRYPT-126). A notice sent by email leaves the recipient's address and the kind and time of the event with the mail relay or provider and in the mailbox (REQ-CRYPT-112). Erasure cannot reach any of these.
4. **Physical remnants on live storage.** Deleted database rows and freed blocks can remain on the live disk (dead tuples, unvacuumed pages, SSD remapping) until overwritten. Volume encryption covers them; crypto-shredding covers them only where the data was encrypted under a key that is then destroyed.
5. **Personal data about a person inside shared content** (REQ-SEC-045). Crypto-shredding removes what was encrypted under the person's key; it does not find their name in an org item.
6. **Timing, size and access-pattern side channels.** Ciphertext length reveals approximate content length; the item store reveals item counts, scope IDs, item-to-item source links and timestamps to CA3. The class M position of each declared citation (REQ-CRYPT-013) reveals how many outside citations a version has and where they sit in its declared order.
7. **Past exposure after a change of key ownership.** Switching from a provider-managed key to bring your own key protects keys at rest from the switch onward. It does not undo anything an operator could have copied before the switch (`operator-access.md` REQ-CRYPT-108).
8. **A database writer who changes access data.** The AAD binding (REQ-CRYPT-022, 122, 127) detects moved ciphertext and the column changes those requirements name: for a data key wrapped under a person key, the writer, the scope, the status class (`private` or `pending`) and the target scope; for a data key wrapped under the shared key, the scope. It does not detect a change to other class M access data, and the server then grants access through its ordinary access checks. A database writer (CA4) can change grants, scope-to-group mappings, built-in group memberships, the status of a shared-wrapped version among `published`, `superseded` and `withheld`, the status of a private-scope version between `private` and a superseded private draft, and the clear public part of a signing key. For example, setting a `withheld` version back to `published` shows it to the scope's readers again. The shared statuses are not bound: such a change exposes a version only within the scope it was published to, and binding them would add a keyring write to every supersede, withhold and restore, and to every cascade (`spec/open-issues.md` OI-21, option C, not adopted). A wrap made for an earlier state of the same version can also be replayed: proposing, withdrawing and returning to `private` wrap the same data key again under the same person wrapping subkey, so a database writer who kept that wrap, or takes it from a keyring backup, and puts it back with the matching row values opens the version in that earlier state (for example `pending` with its earlier target scope, shown to that scope's stewards). The audience is one the writer once chose for that exact content, and the replay ends once the person key is replaced (REQ-CRYPT-045) and every keyring backup older than the replacement has expired (REQ-CRYPT-061). Mitigations, none of them complete: separate database roles for the application and for administration, row-level access policies, and the audit log (REQ-CRYPT-071), which records each lifecycle change the server makes, so that a status with no matching audit record points at a change made outside the server; the server does not compare the two on read.
9. **Read log remnants in volume snapshots.** The read log is not encrypted at the application level (REQ-CRYPT-118). Expiry by whole storage units keeps expired entries out of the live storage files and out of a physical copy made with the database's own backup tool, but not out of a volume or block-level snapshot: the database recycles old write-ahead log segment files by renaming them without erasing them (in Postgres, `wal_recycle` is on by default and at least `min_wal_size` of segments is kept), and dropped storage units leave freed blocks. On a small install such a snapshot can hold read log entries days or weeks older than the observation window. Anyone who holds the snapshot can read them; volume encryption (section 3.3) protects only against a party without the volume key.

## 2. Storage model

### 2.1 Four stores

**REQ-CRYPT-010.** A conforming server MUST keep persistent data in four logically separate stores: the item store, the keyring, the search projection and the read log store (REQ-CRYPT-118).

| Store | Holds | Encryption | Backed up |
|---|---|---|---|
| **Item store** (sealed) | Items and versions, titles, content, declared sources, per-version observed sources (REQ-CRYPT-016), sealed embedding copies where the server keeps them (OPTIONAL: a server MAY keep none and re-embed from the decrypted content when it rebuilds the projection), provenance, audit log, read audit (REQ-CRYPT-073), person records, scope definitions, grants | Application-level AEAD for every class S field (section 2.2); plaintext only for class M fields | Yes, long retention allowed |
| **Keyring** | Wrapped org key record, wrapped person keys, wrapped item data keys, read audit period keys, directory lookup index, key lifecycle log, erasure log | Every key wrapped (section 4); lookup index is a keyed MAC | Yes, separately, kept no longer than the erasure bound (REQ-CRYPT-061) |
| **Search projection** | Plaintext keyword index terms and plaintext vectors for live, non-erased items | Volume encryption only | **Never**. Rebuilt from the item store and keyring |
| **Read log store** | The read log of server-observed reads (REQ-CRYPT-016 item 1) | Volume encryption only | Not in any logical dump or backup the server makes or documents; physical copies as REQ-CRYPT-118 item 2 states |

The read log cannot be rebuilt from the other three stores, which is why it has its own store and its own rules (REQ-CRYPT-118).

**REQ-CRYPT-011.** The keyring MUST be stored so that it can be backed up, restored and deleted independently of the item store. Item-store backups, snapshots, replicas and write-ahead-log archives MUST NOT contain the keyring.

**REQ-CRYPT-012.** The search projection MUST be excluded from every backup, snapshot, write-ahead-log archive and logical dump. It MUST be fully rebuildable from the item store and keyring. After a restore or crash that empties the projection, search MUST return an explicit "search unavailable" error until the rebuild completes, never a silently partial result set. That error MUST NOT depend on whether any particular item exists.

Informative (Postgres, the reference storage): the item store, the keyring and the projection can be two or three Postgres databases (REQ-CRYPT-118 covers the read log store). For the projection, `UNLOGGED` tables are excluded from WAL and from `pg_basebackup` (which keeps only the init fork), but `pg_dump` includes their data unless run with `--no-unlogged-table-data`. Physical backups and WAL archiving are per cluster, so an install that uses point-in-time recovery MUST put the keyring in a separate cluster (or a separate key-value store) to meet REQ-CRYPT-011. A `docker compose` install that uses logical dumps can keep all three databases in one cluster.

**REQ-CRYPT-126.** Projection rebuild. Rebuilding the search projection (REQ-CRYPT-012) needs the plaintext of every live version, with no request and so no access decision. As the only exception to REQ-CRYPT-001, the server MAY decrypt item versions for a rebuild without an access decision, and only through a path that:
1. is separate from every path that serves a request, and hands plaintext only to the indexer that writes the projection and, where the server keeps no sealed embedding copy, to the embedding service the server uses for writes, on the same terms (REQ-CRYPT-081); never to a tool result, a page, a log or any other output;
2. records nothing in the read log and nothing in the read audit;
3. skips every version whose data key is absent (REQ-CRYPT-058);
4. records the start and the end of each rebuild in the key lifecycle log, with counts and no version IDs;
5. skips a version whose data key or content fails to open, records the failed unwrap (REQ-CRYPT-044) and raises an integrity alert (REQ-CRYPT-002); such a version counts for item 6 as reported, not as indexed;
6. does not mark the projection ready, and so does not end the "search unavailable" state of REQ-CRYPT-012, until it has checked that every version eligible for search is either indexed or reported under item 5, against a count of eligible versions taken independently of the path the rebuild reads through (for example through another database role).
The rebuild path SHOULD run with storage credentials that can read item versions and write the projection, and nothing else (in particular not the read log). A server that keeps no sealed embedding copy re-embeds every eligible version at every rebuild.

**REQ-CRYPT-118.** Read log store. The read log (REQ-CRYPT-016 item 1, REQ-SEC-057 item 1) MUST be kept logically separate from the item store, the keyring and the search projection, under these rules:
1. It MUST survive a crash or an unclean shutdown of the server or of the database without losing any entry whose write was reported complete. A write is reported complete only once it is durable: the server MUST NOT use asynchronous commit, or any other setting that acknowledges a read log write before it is durable. A server MUST NOT keep the read log only in memory, or in storage that crash recovery empties.
2. It MUST NOT be contained in any logical dump or backup that the server makes or that its documentation tells the operator to make. A physical copy made with the database's own physical backup tool (for the reference server, `pg_basebackup`), which leaves out the write-ahead log files present before the copy, MAY hold entries no older than the observation window plus one hour at the time of the copy (the expiry delay item 3 allows). A volume or block-level snapshot of the storage that holds the read log is not bound by this item: it can also hold recycled write-ahead log files and freed blocks with older entries (section 1.3 item 9). Operators SHOULD either keep such snapshots no longer than the observation window or take them only of volumes that do not hold the read log. An install that archives the write-ahead log of the storage that holds the read log MUST either keep that archive no longer than the observation window, or keep the read log in storage that is not archived. A restore MUST delete every read log entry it brings back before the server serves a request, so that the read log is empty after every restore.
3. Each entry holds only a person handle, a version ID, the recorded scope of that version (its scope at the time of the read, or for a `pending` version of another writer its target scope, REQ-SEC-052) and the time of the read (class P, REQ-CRYPT-013). The laundering check (REQ-SEC-035) MUST use only entries within the observation window. In this item the observation window is the window in force (REQ-SEC-072 item 3), so a lowered window does not expire entries early. Expiry MUST remove an entry from the storage files, not only from query results: the server MUST remove expired entries by dropping or emptying whole storage units that hold only entries older than the window (for example time partitions of at most one hour), or by another means that leaves no expired entry in the storage files, and MUST do so within one hour of an entry passing the window. A row deletion alone does not meet this item. The server MUST delete a person's entries on their erasure (REQ-CRYPT-053).

Informative (Postgres): an `UNLOGGED` table does not meet item 1, because crash recovery truncates it; a logged table does, with `synchronous_commit` left on for its writes. A row `DELETE` does not meet item 3: the tuple stays in its page until `VACUUM`, which makes the space reusable without overwriting it, and the first change to a page after a checkpoint writes a full-page image, dead tuples included, to the write-ahead log that a physical base backup copies. The reference server keeps the read log in a logged table in its own schema of the item-store database, range-partitioned by read time into hourly partitions, and expires it with `DROP TABLE` or `TRUNCATE` of each partition older than the window (both unlink the old files). Erasure (REQ-CRYPT-053 step 4) deletes rows, and their remnants leave with their partition. In a test build, partition routing and the purge use the injected clock. Its documented dump command excludes that schema, as it excludes the search projection's schema (`pg_dump --exclude-schema`). An install that keeps a long write-ahead-log archive for point-in-time recovery puts the read log in a cluster that is not archived, as for the keyring (REQ-CRYPT-011). Because a restore empties the read log, the server pauses writes for one window after it (REQ-SEC-071); the read log marker that REQ-SEC-071 item 4 compares is a random value, class M, kept in this store and in the item store.

### 2.2 Data classes

**REQ-CRYPT-013.** Every persisted field MUST be assigned one of these classes, and the server's schema documentation MUST list the class of each field:

- **Class S (sealed):** encrypted with an item data key, a person subkey or a read audit period key (section 4). Item title, content, every version, chunk text, sealed embedding vectors, declared outside-document citations (URLs and titles), the sensitivity label a version carries (a name from the deployment's configured label set, or free text if a server allows it; the configured label set itself is deployment configuration, not item data), scope display names and descriptions, the name of any directory group the server stores (REQ-CRYPT-124), person record (directory subject identifiers, display name, email, UPN, and in built-in directory mode the account record of REQ-CRYPT-111), read audit records, notification payloads queued for delivery.
- **Class M (metadata, plaintext in the item store):** needed for access decisions, filtering and joins: random item, version, scope and person-handle IDs, status, scope ID, writer handle (`provenance.writer`), agent ID, timestamps, trust level, agent-written flag, brain-item source IDs (declared and observed), the position of each declared citation in the declared order (REQ-PROV-005), `supersedes`, `pseudonymised` flag, key IDs and format versions.
- **Class P (projection plaintext):** keyword index terms and vectors, in the search projection only, and read log entries, in the read log store only (REQ-CRYPT-118).
- **Class X (never persisted):** access and refresh token values, authorization codes, session identifiers and email confirmation secrets (only their SHA-256 hashes are stored, REQ-CRYPT-117), search query text, request bodies, decrypted keys outside the keyring's wrapped form.

**REQ-CRYPT-014.** Embeddings MUST be treated as content (class S in the item store, class P in the projection). Published research shows text can be largely reconstructed from its embedding (Morris et al., "Text Embeddings Reveal (Almost) As Much As Text", EMNLP 2023).

**REQ-CRYPT-015.** Scope IDs, item IDs and person handles MUST be random (at least 122 random bits, for example UUIDv4) and MUST NOT encode names, titles or directory identifiers, because they are class M and visible to CA3.

**REQ-CRYPT-016.** Server-observed reads are kept in two different places with different lifetimes, and an implementation MUST NOT merge them:
1. The **read log** (which items were returned to which person handle, and when) is the input to the laundering check of REQ-SEC-035. It lives only in the read log store (REQ-CRYPT-118), MUST be deleted as each entry passes the observation window (8 hours by default, removed from storage as REQ-CRYPT-118 item 3 states), is not in any logical dump or backup the server makes or documents (physical copies as REQ-CRYPT-118 item 2 states), and MUST be deleted for a person on erasure.
2. The **observed sources of a version** (`provenance.observed_sources`, REQ-PROV-007) are copied from the read log when the version is written. They are class M item metadata in the item store, persist for the life of the version, are backed up with the item store, and are what the erasure cascade of REQ-ERA-011 follows.

The source chain of a version (REQ-SEC-059) is class M item metadata on the same terms as its observed sources: it holds only random version and scope IDs, is needed in plaintext for the removed-source walk, is deleted with its version from the live item store, and, like all class M metadata, is not removed from item-store backups by crypto-shredding.

Informative: after a restore the read log is empty, so reads in the last window before the restore are not observed for versions written right after it. The write pause of REQ-SEC-071 closes that gap: no version is written until the read log again covers a whole window. A restore the server cannot detect (a volume snapshot of both stores, restored outside the documented procedure) stays residual risk R10 in `threat-model.md`. A crash does not empty the read log (REQ-CRYPT-118 item 1). The per-version copy is unaffected.

## 3. Encryption at rest

### 3.1 Primitives

**REQ-CRYPT-020.** Only these primitives are used, from vetted libraries:

| Purpose | Primitive | Reference |
|---|---|---|
| Field and key encryption | AES-256-GCM, 96-bit random nonce, 128-bit tag | NIST SP 800-38D |
| Subkey derivation | HKDF-SHA-256 | RFC 5869 |
| Blind lookup index, audit chain MAC | HMAC-SHA-256 | RFC 2104 |
| Escrow and backup sealing to a public key | HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; or `age` (X25519, ChaCha20-Poly1305) for files | RFC 9180; age-encryption.org/v1 |
| Brain token signing | ES256 or EdDSA (Ed25519) | RFC 7518, RFC 8037 |
| Random values | the operating system CSPRNG | |

No other cipher, mode or construction MAY be used. Unauthenticated modes (CBC, CTR, ECB without a MAC) MUST NOT be used for any data the server writes.

**REQ-CRYPT-021.** Every ciphertext MUST carry a header with a format version, an algorithm identifier and the ID and version of the key that protects it, so that algorithms and keys can rotate without ambiguity. A reader MUST reject any unknown format version or algorithm identifier (REQ-CRYPT-002).

**REQ-CRYPT-022.** Every AEAD operation MUST bind associated data (AAD) built as an unambiguous, length-prefixed encoding of: format version, org ID, record type, record ID, field name, item version (where applicable) and key ID. Wrapped item data keys MUST additionally bind the wrapping context, in the layout of REQ-CRYPT-127: for a key wrapped under a person key, the writer handle, the scope ID, the status class and the target scope ID; for a key wrapped under the shared key, the scope ID. The **status class** of a version in a private scope is `pending` for a `pending` version, and `private` for a `private` version or a superseded private draft. The target scope ID is the ID of a `pending` version's target scope, and empty for status class `private`. Effect: a database writer (CA4) who copies a ciphertext into another row, another item, another version or another org, or who changes the writer, scope, status class or target scope column of an item whose data key is wrapped under a person key, or the scope column of an item whose data key is wrapped under the shared key, causes an authentication failure on read, and REQ-CRYPT-002 denies, unless the keyring holds, or the database writer puts back, a wrap of the same data key made for the changed values. Section 1.3 item 8 lists the changes this binding does not detect.

**REQ-CRYPT-121.** Encodings. `lp(x)` is the length of `x` in bytes as a 4-byte unsigned big-endian integer, followed by `x`. Text is encoded as UTF-8 and integers (versions, epochs, days) as unsigned decimal ASCII without leading zeros.
1. Every HKDF `info` in this document is the concatenation of `lp` of each of its parts in the order written, label first. The diagram notation `"witan/v1/shared" || org ID || e` therefore means `lp("witan/v1/shared") || lp(org ID) || lp(e)`.
2. Every HKDF derivation in this document uses an empty salt and a 32-byte output. RFC 5869 section 3.1 allows an empty salt; every input key here is already a uniformly random 256-bit key.
3. The AAD of REQ-CRYPT-022 MUST be the concatenation of `lp` of each bound value, starting with a fixed label for the format (for example `witan/v1/aad`) and the record type, followed by the values that record type binds, in an order fixed per record type. Two different sets of bound values MUST NOT give the same AAD bytes.

**REQ-CRYPT-122.** AAD comes from the authoritative row. When it opens an item version's data key and content, the server MUST take every value it binds in the AAD (org ID, version ID, scope ID, writer handle, status class, target scope ID, data key ID) from the item-store row that the access decision for that read used. It MUST choose the wrapping kind from that row's status and scope: the writer's person wrapping subkey for a version in a private scope (`private`, `pending`, or a superseded private draft), the shared key for a version in a group or org scope (`published`, `superseded` or `withheld`); the type of the scope comes from the server's own scope records. Any other combination of status and scope type (for example `published` in a private scope, or `pending` in a group scope) MUST be treated as an integrity failure (REQ-CRYPT-002). The keyring record of the wrapped key supplies only the wrapped bytes and the person key version or shared key epoch, each of which is itself bound in the AAD. The server MUST NOT take a scope, writer, status, target scope or wrapping kind from the keyring record. The keyring MAY hold more than one wrap of a data key while a transition is under way (REQ-CRYPT-032). Each wrap MUST carry, next to its wrapped bytes, the values its AAD binds. The server MAY use them only to select the wrap whose values equal the row's, and still builds the AAD from the row, so a value a database writer changed in the keyring selects a wrap that then fails to open. The only other use of these values is the restore step of REQ-CRYPT-062. Effect: a database writer (CA4) who changes an item row's writer, scope, status class or target scope (for a person-wrapped data key), its scope (for a shared-wrapped data key) or its status across the two wrapping kinds, and also changes the keyring record to match, causes an authentication failure, and REQ-CRYPT-002 applies (TC-CRYPT-006), unless the keyring holds, or the database writer puts back, a wrap of the same data key made for the changed values (section 1.3 item 8). A status change among the shared statuses, a change between `private` and a superseded private draft, and the other changes listed in section 1.3 item 8, are not detected.

**REQ-CRYPT-127.** AAD layouts of wrapped item data keys. The record type in the AAD of a wrapped item data key (REQ-CRYPT-121 item 3) MUST name the wrapping kind and include a layout number, which fixes the list and order of the values the AAD binds (for example `item_dek_wrap_person/2` and `item_dek_wrap_shared/2`), and each stored wrap MUST carry its layout number. The server MUST accept only the layouts in a set fixed in its code. It MUST treat a stored layout number outside that set as an unknown format (REQ-CRYPT-021, REQ-CRYPT-002), and MUST NOT let a stored value select a layout its code does not accept. This version defines layout 2, which every server MUST write and which is the only layout it accepts:

| Wrapping kind | Values bound after those REQ-CRYPT-022 binds for every AEAD operation, in this order |
|---|---|
| Person wrap | writer handle, scope ID, status class, target scope ID (empty for status class `private`) |
| Shared wrap | scope ID |

Layout 1, used by an earlier draft of this document, is never accepted. When a later version of this document defines a new layout, a server that holds wraps of a layout it will no longer accept MUST rewrap each of them, with one unwrap and one wrap and no content re-encryption, and once that rewrap is complete MUST remove the old layout from its accepted set, so that a keyring row written back from before the rewrap no longer opens. This protects against wraps of an old layout, not against a wrap of an earlier state of the same version in the current layout (section 1.3 item 8).

**REQ-CRYPT-023.** A key used with random 96-bit nonces MUST NOT be used for more than 2^32 encryptions (SP 800-38D section 8.3). Data keys encrypt only one item version's fields, so they stay far below this. Wrapping keys (person wrapping subkeys, shared key epochs, read audit period keys) MUST carry a use counter in the keyring and MUST be rotated before 2^31 uses.

Informative: AES-GCM is not key-committing. Partitioning-oracle attacks need the attacker to choose or influence keys; here every key comes from the keyring through an authenticated unwrap, and the key ID is bound in the AAD, so the condition does not arise. Revisit if a future version lets clients supply keys.

### 3.2 What is encrypted, and with which key

| Data | Store | Protection | Key |
|---|---|---|---|
| Private and pending item content, title, versions, sealed embeddings | Item store | AEAD per field, or one sealed record per version (REQ-CRYPT-125) | Item data key, wrapped under the **writer's person wrapping subkey** |
| Published, superseded and withheld item content, title, sealed embeddings | Item store | AEAD per field, or one sealed record per version (REQ-CRYPT-125) | Item data key, wrapped under the **org shared key** (current epoch) |
| Scope display names and descriptions; the name of any directory group the server stores | Item store | AEAD per field | **Scope metadata key** (derived, REQ-CRYPT-124) |
| Provenance | Item store | Class M handles and IDs, including observed sources (REQ-CRYPT-016); human-readable identity resolved from the person record at read time | Person record subkey (person record) |
| Person record | Item store | AEAD | Person record subkey |
| Audit log | Item store | Class M fields plus a sealed detail field; hash chain (REQ-CRYPT-071) | Audit seal subkey of the record's epoch for the detail field, audit MAC subkey for the chain (derived, REQ-CRYPT-071) |
| Read audit (REQ-CRYPT-073) | Item store | AEAD per record | Read audit period key (random, in the keyring, REQ-CRYPT-074) |
| Directory lookup (`tid`+`oid` or `iss`+`sub` to person handle) | Keyring | HMAC blind index; the handle is the only value | Lookup key (derived) |
| Read log (REQ-CRYPT-016) | Read log store (REQ-CRYPT-118) | Volume only; entries expire at the end of the observation window in force (8 hours by default, at most 24, REQ-SEC-072) | n/a |
| Brain token signing private key, where held in the keyring | Keyring | AEAD | **Signing-key wrapping key** (derived, REQ-CRYPT-123) |
| Public part of a retired brain token signing key whose private part is destroyed, where held in the keyring | Keyring | Clear, with an HMAC-SHA-256 integrity tag (REQ-CRYPT-123 item 5) | **Signing public-key MAC key** (derived) |
| Keyword index, vector index | Search projection | Volume only | n/a |
| Sessions, refresh token hashes, authorization codes | Item store | SHA-256 hashes of token values; session metadata class M | n/a |
| Email confirmation records (REQ-CRYPT-117) | Item store | SHA-256 hash of the secret; person handle, address version and expiry class M; no address | n/a |
| Pagination tokens (REQ-AUTHZ-038) | Not stored | AEAD-sealed, AAD binds request context and query hash | Pagination key (derived, rotated daily) |
| Backups | Backup media | Whole-set AEAD in addition to field encryption (section 7) | Backup recipient key |

Informative: the lifecycle transitions of `spec/write-approval.md` rewrap the data key, without re-encrypting content, when they change a value its AAD binds (REQ-CRYPT-032): publication moves it from the person wrap to the shared wrap, and proposing, withdrawing and rejection rewrap it under the same person wrapping subkey with the new status class and target scope. Superseding, a private draft becoming a superseded private draft, withholding, rollback to withheld and restoring a withheld item keep the existing wrapping, because none of them changes a bound value. Delete removes the data key (REQ-CRYPT-054), so a deleted item cannot be restored by any path (REQ-CRYPT-058).

**REQ-CRYPT-125.** One sealed record per version. A server MAY seal all class S fields of one item version (title, content, label and external citations) together as one record, with one nonce and one AEAD operation under the version's data key. Such a record counts as one field, named `body`, for REQ-CRYPT-021 and REQ-CRYPT-022, and meets "AEAD per field" in the table above. It reveals only the total length of the fields it holds, not the length of each.

**REQ-CRYPT-024.** Item store content in class S MUST be encrypted before it leaves the application process. Database-level transparent encryption (for example the pg_tde extension) or volume encryption alone does not satisfy this requirement, because a database reader (CA3) sees plaintext through them.

**REQ-CRYPT-025.** Pagination tokens, approval and confirmation links, and any other opaque value the server hands to a client MUST be AEAD-sealed (not only signed) when they carry any item ID, query, offset or scope, so that decoding them yields nothing (TC-LEAK CANARY assertion). A link that carries only a random server-side lookup value satisfies this requirement.

### 3.3 Volume encryption

**REQ-CRYPT-026.** Every volume that holds the item store, the keyring, the search projection, the read log store, logs or temporary files SHOULD be encrypted at the block or filesystem layer (for example LUKS/dm-crypt, or the hosting provider's disk encryption). Deployments we operate MUST do so. The volume key MUST NOT be stored on the volume it protects.

**REQ-CRYPT-027.** Swap MUST be disabled or encrypted on hosts running the application or the database. Core dumps and heap snapshots of the application MUST be disabled in production, and debugger or inspector ports (for Node, `--inspect`) MUST NOT be enabled, because each is a way to read keys out of memory.

## 4. Key hierarchy

### 4.1 Keys

```
Local key file secret (local provider only, REQ-CRYPT-119)
 ├─ Local KEK                       HKDF(file secret, info = "witan/v1/local-kek")
 └─ Local KEK ID                    first 16 bytes of HKDF(file secret, info = "witan/v1/local-kek-id")
KEK (key encryption key)            held by the key provider; never leaves it when the provider is external;
                                    for `local`, the KEK is the Local KEK above
 └─ Org key (256-bit random)        stored only wrapped by the KEK, in the keyring; used only as an HKDF key
     ├─ Key-check value key         HKDF(org key, info = "witan/v1/kcv"); computes only the KCV (REQ-CRYPT-033)
     ├─ Person key-wrapping key      HKDF(org key, info = "witan/v1/person-kw" || org ID || org key version)
     │    └─ Person key (random, one per user)    wrapped by the person key-wrapping key, in the keyring
     │         ├─ Person wrapping subkey          HKDF(person key, info = "witan/v1/person-wrap")
     │         └─ Person record subkey            HKDF(person key, info = "witan/v1/person-record")
     ├─ Shared key, epoch e         HKDF(org key, info = "witan/v1/shared" || org ID || e)
     ├─ Lookup key                  HKDF(org key, info = "witan/v1/lookup" || org ID || org key version)
     ├─ Audit key, epoch e          HKDF(org key, info = "witan/v1/audit" || org ID || e); only derives
     │    ├─ Audit MAC subkey        HKDF(audit key e, info = "witan/v1/audit-mac")
     │    └─ Audit seal subkey       HKDF(audit key e, info = "witan/v1/audit-seal")
     ├─ Audit archive wrapping key  HKDF(org key, info = "witan/v1/audit-archive-kw" || org ID || org key version);
     │                              wraps audit keys of earlier epochs in the keyring (REQ-CRYPT-042)
     ├─ Pagination key, day d       HKDF(org key, info = "witan/v1/page" || org ID || d)
     ├─ Scope metadata key          HKDF(org key, info = "witan/v1/scope-meta" || org ID || org key version)
     ├─ Signing public-key MAC key  HKDF(org key, info = "witan/v1/signing-pub" || org ID || org key version);
     │                              computes only the tag of a retired signing public key (REQ-CRYPT-123 item 5)
     └─ Signing-key wrapping key    HKDF(org key, info = "witan/v1/signing-kw" || org ID || org key version)
 Read audit period key (random, one per period)   wrapped by the shared key, in the keyring
 Item data key (random, one per item version)
     wrapped by the writer's person wrapping subkey while in a private scope (private, pending,
     or a superseded private draft), wrapped by the shared key once published
 Separate roots: brain token signing key (its private part sealed under the signing-key wrapping key
     when held in the keyring, REQ-CRYPT-123), directory app credential, backup recipient key,
     recovery escrow key
```

Every `info` above is encoded as REQ-CRYPT-121 states, with an empty salt.

Every key has one purpose (NIST SP 800-57 Part 1 Rev. 5, section 5.2): the org key only derives subkeys; each subkey either wraps keys, encrypts data or computes MACs, never two of these.

**REQ-CRYPT-030.** All data keys, person keys, read audit period keys and the org key MUST be generated from the operating system CSPRNG with 256 bits of entropy. Person keys, read audit period keys and item data keys MUST NOT be derived from any other key or identifier, so that destroying them is final.

**REQ-CRYPT-031.** Keys MUST NOT be stored next to the data they protect: the org key exists at rest only wrapped by the KEK; person keys, period keys and item data keys exist at rest only wrapped, and only in the keyring; the KEK is never in the item store, keyring, projection or any backup of them.

**REQ-CRYPT-032.** Rewrapping on transitions. A change of state never re-encrypts a version's content. When it changes a value that the AAD of the version's wrapped data key binds (REQ-CRYPT-022, 127), the server wraps the data key again with the AAD of the new state, as follows.
1. On publication (T3, approval page, REQ-SEC-030), the server MUST wrap the version's data key under the current shared key epoch, binding the scope it is published to, and remove the wrap under the writer's person wrapping subkey.
2. On proposing (T14), withdrawing (T15) and every return of a `pending` version to `private` (T4, whatever its trigger), the server MUST wrap the data key again under the same person wrapping subkey, binding the new status class and target scope ID, and remove the old wrap. A version created as `pending` (T2) is wrapped with status class `pending` from the start. A private version that becomes a superseded private draft (T6) keeps its wrap, because its status class stays `private`.
3. The item store and the keyring may be separate databases, so the server MUST order each such transition as follows: add the new wrap to the keyring, then commit the new state in the item store, then remove the old wrap. Between the first and the last step the keyring holds both wraps (REQ-CRYPT-122). A read MUST use the wrap that matches the item row, selected and checked with values taken from that row (REQ-CRYPT-122); if no wrap matches, the data key is missing (REQ-AUTHZ-043). A failure at any point therefore leaves the version readable in the state the item store holds.
4. At startup and at least every hour, the server MUST resolve every wrap that matches no committed state of its version, and MUST remove it once the item store shows that the transition committed or definitely rolled back; while the outcome is unknown it keeps the wrap. A wrap left by an earlier state is therefore not kept longer than needed, which limits the replay of section 1.3 item 8 to copies taken outside the server. The server MUST run this sweep only while the key service is serving (REQ-CRYPT-034, 120), the org record of the item store matches the org of the verified org key record, and no write pause of REQ-SEC-071 is in force, and MUST check all three at the start of every pass; otherwise it MUST skip the pass and log that it did. At startup the server MUST NOT run the first pass before it has made the check of REQ-SEC-071 item 4, so that a pause that this startup starts is in force when the pass checks for one. A wrap whose data key no item row holds counts as a rolled-back write only under these conditions, and never in bulk: in one pass the server MUST remove at most a bounded number of such wraps, set by the implementation and documented (the reference server uses 50). If a pass finds more, it MUST remove none of them, MUST still resolve the other wraps, and MUST raise a content-free integrity alert with the count (REQ-CRYPT-002). Many wraps without an item row point at a wrong, empty or restored item store, which is for the operator or the restore procedure (REQ-CRYPT-062) to resolve, not for the sweep.

Informative: item 4 protects the wraps of versions missing from the item store only while a write pause is in force. A hand load of an older item store into a deployment whose read log store is intact starts no pause, because both read log markers still match (REQ-SEC-071 item 4), and once a pause ends the sweep resumes. In both cases, up to the bound of item 4 per pass, wraps of versions newer than the loaded item store are removed for good. This stays within the residual of REQ-SEC-071; the pause is the operator's only window to undo a wrong restore.

**REQ-CRYPT-033.** The org key record in the keyring MUST include a key-check value (HMAC-SHA-256 under an HKDF subkey of the org key with info `"witan/v1/kcv"`, over a fixed label and the org ID). After unwrap, the server MUST verify it before use; a mismatch is a fatal startup error. This binds the KEK-wrapped blob to the org even when the provider's wrap operation accepts no AAD.

**REQ-CRYPT-034.** The server holds the unwrapped org key in memory only, as an opaque key object, never as a string, never logged. It MUST unwrap again through the key provider at least every 15 minutes, matching the 15-minute membership refresh of the access model. If the provider is unreachable or refuses, the server MAY keep serving with the cached org key until 15 minutes after the last successful unwrap, and MUST then deny every request that needs decryption. A step of the wall clock MUST NOT extend this bound: the server MUST measure the age of the last successful unwrap on a monotonic clock as well, and MUST treat the cached org key as expired when either the monotonic age exceeds 15 minutes or the wall-clock age is negative or exceeds 15 minutes. The server MUST also measure the 15-minute interval between unwraps on the monotonic clock, and SHOULD attempt an unwrap at once when it finds the cached org key expired by either test. A customer who revokes a KEK they hold therefore cuts off the running service within about 15 minutes, and an outage of the key provider beyond 15 minutes is an outage of the brain.

**REQ-CRYPT-123.** Brain token signing key at rest (REQ-SEC-007, REQ-CRYPT-031).
1. Where the signing key is held in the keyring rather than in a key provider (REQ-CRYPT-113), its private part MUST exist at rest only in the keyring, sealed with AES-256-GCM under the signing-key wrapping key of the current org key version, with AAD that binds at least the org ID, the key ID, the signing algorithm and the org key version. Its public part MAY be stored in the clear. No signing private key material MAY exist in the item store, the search projection or the read log store in any form.
2. The server SHOULD destroy the private part of a signing key when the key is retired (REQ-SEC-065 item 2), and keep only its public part for as long as REQ-SEC-007 keeps it in the JWK Set.
3. A signing private key that has existed at rest in any other form (for example in plaintext, as an earlier release of a server stored it) MUST be treated as exposed. Before the authorization server signs any further access token, the server MUST destroy that private key, remove its key from the JWK Set, generate a new signing key under item 1, publish it (REQ-SEC-065 item 1) and record both steps in the key lifecycle log (REQ-CRYPT-072). It MUST NOT seal the exposed key and keep using it. Every access token signed with the exposed key is then rejected (REQ-SEC-001), and clients refresh or sign in again.
4. When the org key rotates (REQ-CRYPT-042), the server MUST rotate a signing key held in the keyring (REQ-SEC-067 item 2) instead of rewrapping it, and MUST destroy every signing private part sealed under the old org key before it destroys the old org key.
5. Before it publishes a public signing key held in the keyring (REQ-SEC-007) or verifies any token against it, the server MUST authenticate that public key. While the key's private part exists, the server MUST derive the public key from the private part opened under item 1 and compare it with the stored public part. For a key whose private part has been destroyed (item 2), the server MUST check the key's integrity tag, compared in constant time. The tag is HMAC-SHA-256 under the signing public-key MAC key (section 4.1) of the org key version the record names, over `lp` (REQ-CRYPT-121) of each of: the label `"witan/v1/signing-pub-tag"`, the org ID, the key ID, the signing algorithm, the JWK thumbprint of the public key (RFC 7638, with SHA-256, as its 32 bytes) and that org key version. A public key that fails this check, or has neither an openable private part nor a valid tag, MUST NOT be published and MUST NOT verify any token; the server MUST raise a content-free integrity alert (REQ-CRYPT-002). Write access to the keyring alone therefore never lets anyone mint tokens this brain accepts.
   - Writing the tag. The server MUST compute the tag over the thumbprint of the public key derived from the opened private part, never from the stored public part, and MUST store it before it destroys the private part (in the same keyring transaction, or the tag first). If the derived and the stored public parts differ, it MUST NOT write a tag and MUST raise the alert above. It MUST use the MAC key of the current org key version, and during an org key rotation that of the new org key; REQ-CRYPT-042 re-tags every retired key whose tag is under the old org key before the old org key is destroyed.
   - No tag for a compromised key. The server MUST NOT write a tag for a key that is exposed (item 3) or revoked on suspicion of compromise (REQ-SEC-065 item 3), and MUST delete any tag such a key has, in the same keyring transaction that destroys its private part or, where the private part was destroyed earlier, that records the revocation.

Informative: item 3 does not reach copies made before the key was destroyed (older backups, archived write-ahead log). Once the key has left the JWK Set it verifies nothing at this brain, so such a copy cannot be used against it: the exposed key was never sealed under item 1 and has no tag (item 5), so no keyring record can make it verify again.

Informative: item 5 authenticates a public key, not the state of its record. An attacker who holds a revoked signing private key (the reason it was revoked), holds an earlier sealed copy of its record, or an earlier copy of its tag, under the same org key version (from a backup or an archived write-ahead log) and can write the keyring can put that copy back: it opens or its tag checks, and the key verifies again. An org key rotation (REQ-CRYPT-042) after a signing key compromise closes this, because sealed copies and tags under the old org key no longer open or check once it is destroyed.

**REQ-CRYPT-124.** Scope metadata key. Scope display names and descriptions, and the name of any directory group the server stores (class S, REQ-CRYPT-013), MUST be sealed under the scope metadata key of the current org key version, with AAD that binds at least the org ID, the record type, the scope or group ID and the field name. When the org key rotates (REQ-CRYPT-042), the server MUST re-seal them under the new scope metadata key before it destroys the old org key. The fixed name of every private scope (REQ-ITEM-014) is not stored and needs no key. Where the server checks a scope or group name against other names (for uniqueness, or for the reserved name of REQ-ITEM-014), it MUST do so on the plaintext in memory, by opening and comparing the sealed names, or through a keyed MAC under the lookup key with its own purpose label (as REQ-CRYPT-111 item 2 does for account names); it MUST NOT keep a plaintext index of names or a uniqueness constraint on a plaintext name column.

### 4.2 Key provider interface

**REQ-CRYPT-035.** The server MUST access the KEK only through a key provider interface with these operations:

| Operation | Input | Output |
|---|---|---|
| `wrap` | KEK reference, plaintext key (32 bytes), context (org ID, purpose) | wrapped blob, KEK version used |
| `unwrap` | KEK reference, KEK version, wrapped blob, context | plaintext key, or a failure |
| `describe` | KEK reference | provider type, key ownership mode (REQ-CRYPT-039), KEK versions available, whether the provider binds context, whether keys are non-exportable |
| `health` | | reachable or not |
| `sign` | signing key reference, key version, signing input of a brain token (JWS signing input, or its SHA-256 digest where the provider signs digests) | signature, key version used, or a failure |
| `public-key` | signing key reference | public key of each version as a JWK, with its key ID and whether the provider reports the version enabled or disabled |
| `rotate-signing-key` | signing key reference | new key version and its public key |

The interface wraps keys and, where the brain token signing key is held in the provider, signs brain tokens; it never sees item data. `sign`, `public-key` and `rotate-signing-key` are REQUIRED only of a provider that holds the signing key (REQ-CRYPT-113); with the `local` provider the signing key is held in the keyring, sealed under the signing-key wrapping key (REQ-CRYPT-123). Providers SHOULD bind the context as AAD or encryption context where they support it. Every `wrap` and `unwrap` of this interface (operations on the KEK, not the in-process wrapping and opening of item data keys, which REQ-CRYPT-044 covers) MUST be logged by the brain (key lifecycle log, REQ-CRYPT-072) with time, KEK reference and version, purpose and the triggering event (startup, periodic refresh, rotation, mode switch), and SHOULD be logged by the provider itself. Every `rotate-signing-key` MUST be logged in the key lifecycle log in the same way. Every `sign` MUST be attributable to the token issuance it served: the audit record of that issuance MUST carry the signing key ID and the token's `jti`, and that record is the brain's log entry for the call (REQ-CRYPT-103).

**REQ-CRYPT-113.** Provider-held signing key. When the brain token signing key is held in a key provider:
1. The brain's identity at the provider MUST hold only `sign`, `public-key` and `rotate-signing-key` on its own signing key, in addition to REQ-CRYPT-091 where that applies. It MUST NOT be able to export, back up, delete, purge, import, enable or disable a signing key or version, or change its configuration or policy. In Azure Key Vault this is a custom role with only the data actions `Microsoft.KeyVault/vaults/keys/read`, `Microsoft.KeyVault/vaults/keys/sign/action` and `Microsoft.KeyVault/vaults/keys/rotate/action`, assigned on the signing key alone. The signing key MUST be a different key from the KEK.
2. When a version is revoked on suspicion of compromise (REQ-SEC-065 item 3, REQ-SEC-067 item 3), the server MUST stop calling `sign` with that version at once and MUST remove it from the JWK Set at once. The revocation takes effect through these two steps; it MUST NOT wait for the disable step of item 3.
3. The **key holder** MUST then disable the revoked version in the provider, or delete the signing key where the provider can only disable whole keys and every other version is also revoked or retired. The key holder is the party that administers the provider: the organisation in self-managed mode, the customer in bring-your-own-key mode, and us in provider-managed mode, under `operator-access.md` REQ-CRYPT-116.
4. Until `public-key` reports the revoked version disabled or absent, the admin page MUST show the disable as outstanding, naming the key ID and the key holder, and the server MUST check `public-key` at least every 15 minutes. The server MUST record the confirmed disable in the key lifecycle log.
5. Before it publishes a provider-held public signing key (REQ-SEC-007) or verifies any token against it, the server MUST take that public key from the provider's `public-key` operation. It MAY hold the result in memory, but MUST NOT take a public signing key from a copy in the keyring, the item store or any other database. This is the provider-held counterpart of REQ-CRYPT-123 item 5.

Informative: the disable step is defence in depth. Once the version is out of the JWK Set, the MCP endpoint rejects every token it signs, so a party that still holds the brain's provider credential gains nothing at this brain by signing with it. The disable matters against any other relying party that cached the set, and against a later restore that would otherwise find the version usable (REQ-CRYPT-115).

**REQ-CRYPT-036.** A conforming server MUST ship a **local provider** that needs no external service, and SHOULD ship at least one external provider. The reference server targets:

| Provider | KEK lives in | Operations used | Notes |
|---|---|---|---|
| `local` | A key file holding 32 random bytes in the text form of REQ-CRYPT-119, mounted read-only from outside every data volume (for example a Docker secret, mode 0400) | AES-256-GCM wrap in process, under the local KEK derived from the file (REQ-CRYPT-119) | Default for `docker compose`. Protects volume copies and backups stored elsewhere; does not protect against a host compromise, because KEK and data sit on one host. Not allowed in deployments we operate (REQ-CRYPT-090). |
| `vault-transit` | HashiCorp Vault or OpenBao transit engine, key type `aes256-gcm96`, created with `exportable` and `allow_plaintext_backup` false | `encrypt`/`decrypt` with `associated_data`, `rewrap` | Cloud independent; the audit device logs every call. Both flags can be switched on later by anyone with write access to the key's `config` path and then never switched off, so that path MUST be denied to the brain and to every standing human identity (REQ-CRYPT-102). Default for the provider-managed mode. |
| `azure-keyvault` | Azure Key Vault (RSA 3072 or 4096, HSM-backed in Premium) or Managed HSM (AES-256) | `wrapKey`/`unwrapKey` (RSA-OAEP-256, or A256KW/AES-GCM on Managed HSM) | The brain's identity holds only the built-in role "Key Vault Crypto Service Encryption User" (role ID `e147488a-f6f5-4113-8e2d-b22465e65bf6`, "Read metadata of keys and perform wrap/unwrap operations"; vaults using the Azure RBAC permission model only), never delete, purge or export. Authenticate with a certificate or workload identity federation, not a client secret. Diagnostic logs (AuditEvent) go to the key owner's log workspace. |
| `aws-kms`, `gcp-kms`, `pkcs11` | AWS KMS, Google Cloud KMS, an HSM | Encrypt/Decrypt with encryption context; PKCS#11 wrap | Optional, community. |

**REQ-CRYPT-119.** Local key file. With the `local` provider:
1. The key file MUST hold exactly one line: the ASCII text `witan-local-kek-v1`, one space, and the base64url encoding without padding (RFC 4648 section 5) of 32 bytes from the operating system CSPRNG, which is 43 characters; a single line feed MAY follow. These 32 bytes are the **file secret**. The server MUST reject a file with any other content, including an encoding that does not give the same 43 characters when the decoded bytes are encoded again (a character outside the base64url alphabet, or non-zero unused bits in the last character).
2. The server MUST derive from the file secret, with HKDF-SHA-256 (REQ-CRYPT-121): the **local KEK**, with info `"witan/v1/local-kek"`, used only to wrap and unwrap org keys; and the **local KEK ID**, the first 16 bytes of the output with info `"witan/v1/local-kek-id"`, written as text with the prefix `lk_`. The KEK ID is recorded in the org key record and in the key lifecycle log, and names the KEK without revealing it. The file secret itself MUST NOT be used as a key. The text form of the KEK ID after the prefix is left to the implementation, but a server MUST NOT change it while an org key record holds a KEK ID, because the record's KEK ID is compared at every start (REQ-CRYPT-120 item 2).
3. The server MUST read the key file only from a path set in its configuration, and MUST NOT accept the file secret or the local KEK through an environment variable, a command-line argument or any store of REQ-CRYPT-010. The file MUST be outside every data volume and every backup set of those stores (REQ-CRYPT-063).
4. The server MUST refuse to start if the path, after following every symbolic link, is not a regular file, or if that file is writable by any user other than its owner. It SHOULD log a warning if the file is readable by users other than its owner.
5. A setup or init step MAY create the key file, but only when no file exists at the configured path and the keyring holds no org key. If it cannot establish that the keyring holds no org key (for example because the database is unreachable), it MUST NOT create the file. Nothing MAY overwrite, replace or regenerate an existing key file.
6. An error message about the key file MUST name the path and the check that failed, and MUST NOT contain any byte of the file.

Informative: a text form survives being copied into a password manager or printed in a recovery kit, which raw bytes do not. Deriving the KEK and the KEK ID through separate HKDF labels keeps one purpose per key: the ID never touches the wrapping key. The reference server writes the KEK ID as `lk_` followed by the 16 bytes in RFC 4648 base32, lowercase, without padding (26 characters). Item 5 means that after the key file is lost (for example deleted by `git clean -x`, since the secrets folder is not tracked), no init step makes a new file that unlocks nothing and might be backed up as if it were the real one. Kubernetes secret volumes are chains of symbolic links, which is why item 4 follows them. Docker Desktop on Windows shows a file bind-mounted from a Windows folder as mode 0777 and `chmod` does not change that, so item 4 refuses such a key file. The refusal stays on every platform (`spec/open-issues.md` OI-22): the reference server's refusal message and its quickstart tell Windows users to keep the deployment folder inside the WSL file system, where the file mode can be set.

**REQ-CRYPT-120.** Startup checks. Before it serves any request, the server MUST check its key state as below, and MUST NOT serve any request while a check fails: it exits, or opens no listener, or answers every route with an error that carries no item data. Each failure message MUST name the check that failed and MUST NOT contain key material.
1. With the `local` provider: when the keyring holds an org key and the key file is missing, unreadable or fails REQ-CRYPT-119, the server MUST refuse.
2. With the `local` provider: when the KEK ID derived from the key file differs from the KEK ID in the org key record, the server MUST refuse without attempting an unwrap.
3. With any provider: when the unwrap of the org key fails or its key-check value does not verify (REQ-CRYPT-033), the server MUST refuse and MUST record the failed unwrap in the key lifecycle log (REQ-CRYPT-044).
4. With any provider: when the keyring holds no org key, the server MAY create one only if the item store holds no sealed data and the keyring holds no other key. Otherwise it MUST refuse, because the keyring is lost or the server is pointed at the wrong one. The server MUST NOT create a new org key while sealed data or any other key exists. The check of the item store MUST see the whole item store, not a view filtered by row-level access policies or by any request context.
5. When it creates an org key, the server MUST record the creation in the key lifecycle log and SHOULD show the reminder of REQ-CRYPT-063 to keep a separate backup of the key file or provider reference.
6. With any provider: the server MUST compute the key-check value (REQ-CRYPT-033) with the deployment's own org ID, taken from the item store, and MUST refuse when the org key record names another org. A keyring and a matching key file copied from another deployment therefore fail this check, and the server accepts no write under that deployment's org key.
7. The server MUST repeat the checks of items 1 to 3 and 6 at every periodic unwrap (REQ-CRYPT-034). A key file that changed while the server runs MUST NOT be adopted: a failed check is treated as an unreachable provider under REQ-CRYPT-034 and recorded as a failed unwrap (REQ-CRYPT-044).

**REQ-CRYPT-037.** No external key provider is REQUIRED by the protocol or by a self-hosted reference server. Choosing one MUST NOT change any protocol behaviour or conformance result except the TC-CRYPT cases that name a provider capability.

**REQ-CRYPT-039.** Every deployment has exactly one **key ownership mode**, recorded in the org key record and reported by `describe` and on the admin page:
- **self-managed:** the organisation runs the server and holds the KEK itself (any provider, including `local`);
- **provider-managed:** in a deployment we operate, the KEK lives in a key service we run for that customer alone (`operator-access.md` section 5);
- **bring your own key:** in a deployment we operate, the KEK lives in the customer's own key service.
The key hierarchy below the KEK is identical in all three modes, so a deployment can move between them by rewrapping the org key alone (REQ-CRYPT-107).

Informative, TypeScript/Node examples (the reference server's language): `node:crypto` (`createCipheriv('aes-256-gcm')` with `setAAD` and an explicit 16-byte `authTagLength`, `hkdfSync('sha256', ...)`, `createHmac`, `randomBytes`, `createSecretKey` for key objects, `timingSafeEqual`); `@hpke/core` for HPKE; `age-encryption` (typage) or the `age` CLI for backup files; `@azure/keyvault-keys` (`CryptographyClient.wrapKey`/`unwrapKey`) with `@azure/identity`; Vault and OpenBao transit over their HTTP API; `@aws-sdk/client-kms`. Do not use `crypto.createCipher` (deprecated, no IV), `crypto-js`, or any hand-written mode. Node cannot guarantee that key bytes are wiped from memory; key objects reduce copies but do not remove the risk in section 1.3 item 1.

### 4.3 Recovery escrow

**REQ-CRYPT-038.** At org creation and after every org key rotation, the server MUST seal the org key to a recovery public key held offline (HPKE, REQ-CRYPT-020) and store the sealed blob with the backups. The recovery private key is held by the KEK holder's organisation: the customer in self-managed and bring-your-own-key mode, us in provider-managed mode (`operator-access.md` REQ-CRYPT-104). The server never holds the recovery private key. Escrow recovers shared knowledge and the ability to read item-store backups if the KEK is lost; it does not recover person keys (they stay shreddable) and so does not recover private items whose keyring entries are lost.

## 5. Rotation and key lifecycle

**REQ-CRYPT-040.** Cryptoperiods follow NIST SP 800-57 Part 1 Rev. 5, section 5.3.6, Table 1 (row numbers in brackets):

| Key | Table 1 type | NIST suggestion | Required here |
|---|---|---|---|
| KEK, symmetric (Vault or OpenBao transit, Managed HSM) | [7] symmetric key-wrapping key | originator-usage period (OUP) up to 2 years; recipient-usage period up to OUP plus 3 years | new KEK version at least every 2 years; old versions only unwrap until the rewrap of REQ-CRYPT-041 completes |
| KEK, RSA (Azure Key Vault) | [10] private key-transport key, [11] public key-transport key | private up to 2 years; public 1 to 2 years | new KEK version at least every 2 years |
| Org key | [9] symmetric master key / key-derivation key | about 1 year | rotated at least every 12 months and on suspicion of compromise |
| Person key-wrapping key, audit archive wrapping key, shared key epoch | [7] symmetric key-wrapping key | OUP up to 2 years | change with every org key rotation (at least yearly) |
| Person keys | [7] symmetric key-wrapping key (via the wrapping subkey) | OUP up to 2 years | replaced at least every 2 years (REQ-CRYPT-045) |
| Audit key, lookup key, signing public-key MAC key | [3] symmetric authentication key | OUP up to 2 years; recipient-usage period up to OUP plus 3 years | change with every org key rotation (REQ-CRYPT-042); old audit epoch keys are archived and only verify and open (REQ-CRYPT-042) |
| Item data keys | [6] symmetric data-encryption key | OUP up to 2 years; recipient-usage period up to OUP plus 3 years | used for encryption only at version creation; re-encrypted after 5 years (REQ-CRYPT-046) |
| Read audit period keys | [6] symmetric data-encryption key | OUP up to 2 years | one per calendar week; destroyed at the end of retention (REQ-CRYPT-074) |
| Pagination key | [3] symmetric authentication key | OUP up to 2 years | daily |
| Brain token signing key | [1] private signature key | 1 to 3 years | at most 90 days, previous public key kept until every token it signed has expired |
| Backup recipient key, recovery escrow key (X25519) | [13] private static key-agreement key | 1 to 2 years | new key at least every 2 years; an old private key is kept offline only while backups or escrow blobs sealed to it are retained |

**REQ-CRYPT-041.** KEK rotation MUST be done by rewrapping the org key under the new KEK version (one `unwrap` and one `wrap`, or the provider's `rewrap`). The old KEK version MAY be disabled once the rewrap is confirmed and every item-store backup that the escrow does not cover has been checked to be restorable.

**REQ-CRYPT-042.** Org key rotation MUST: create a new org key; rewrap every person key under the new person key-wrapping key; start a new shared key epoch and a new audit key epoch; recompute the lookup index under the new lookup key from the person records; rewrap every published item data key and read audit period key in the background; rotate a signing key held in the keyring (REQ-CRYPT-123 item 4); re-tag retired signing public keys as stated below; re-seal scope metadata and directory group names (REQ-CRYPT-124); recompute the built-in lookup entries (REQ-CRYPT-111 item 4); archive the audit keys of earlier epochs as stated below; re-seal the escrow (REQ-CRYPT-038); and destroy the old org key only once no keyring entry and no sealed value in the item store depends on it. Until the rewrap completes, both org keys are held. Erased persons have no person record, so they gain no lookup entry.

Audit keys of earlier epochs. Before it destroys the old org key, the server MUST derive the audit key of every epoch whose records the audit log still holds (REQ-CRYPT-071) and store it in the keyring, wrapped under the audit archive wrapping key of the new org key (HKDF info `"witan/v1/audit-archive-kw"`, org ID, org key version; REQ-CRYPT-121). The AAD of that wrap MUST bind at least the org ID, the audit epoch and the org key version of the archive wrapping key (REQ-CRYPT-022), so that two archived audit keys swapped in the keyring fail to open. An archived audit key MUST be used only to verify the chain and to open detail fields of its own epoch, never to seal or MAC a new record, and MUST be destroyed with the last record of its epoch. Audit keys already archived are rewrapped at the next rotation like every other keyring entry. Audit records are not re-sealed: a new ciphertext would change every chain MAC from that record on, including chain heads already exported (REQ-CRYPT-071).

Retired signing public keys. After the signing key rotation of REQ-CRYPT-123 item 4 and before it destroys the old org key, the server MUST re-tag every retired signing public key held in the keyring whose tag is under the old org key: it MUST check that tag under the old org key and, only if it is valid, write a new tag under the new org key (REQ-CRYPT-123 item 5). A key whose tag fails the check MUST NOT be re-tagged; it is then neither published nor used to verify, and the server raises the integrity alert of REQ-CRYPT-123 item 5. Without this step a retired key would leave the JWK Set when the old org key is destroyed, before every token it signed has expired (REQ-SEC-007).

**REQ-CRYPT-043.** Rotation alone does not answer a compromise of decrypted data keys (an attacker who read process memory). After such a compromise the server MUST also re-encrypt the affected items under new data keys. The admin page SHOULD offer this as a separate action.

**REQ-CRYPT-044.** Every key creation, rotation, rewrap, destruction, mode switch and failed unwrap MUST be recorded in the key lifecycle log (REQ-CRYPT-072).

The creation of an item data key is recorded by its own keyring record, which carries its creation time; it needs no separate entry in the key lifecycle log. Opening or wrapping an item data key while serving a read or a write MUST NOT be recorded in the key lifecycle log, which is not backed by the sealing and retention rules of the read audit (REQ-CRYPT-073, 074) and would otherwise become a plaintext record of who read what. A failed unwrap of any key, including an item data key, MUST be recorded, with the key ID and no item content. A failed unwrap on a read path MUST be recorded without the reader's person handle or agent, because the key lifecycle log is not purged and would otherwise become a partial record of who read what; the server SHOULD aggregate such failures into one entry per key ID and hour with a count, so that one tampered row read many times does not add an entry per read.

**REQ-CRYPT-045.** The server MUST replace each person key at least every 2 years: generate a new person key, rewrap the data keys of every version in the person's private scope (`private`, `pending` and superseded private drafts) under its wrapping subkey, with the same writer, scope, status class and target scope (only the person key version changes), rewrapping only wraps that match the committed state of their version and removing the others once resolved (REQ-CRYPT-032 item 4), re-encrypt the person record, and delete the old person key in one keyring transaction. A person key replacement and a wrap under that person's key MUST NOT interleave: the server either serialises them per person, or refuses a wrap under a person key version that is no longer current, and the transition is retried.

**REQ-CRYPT-114.** Revocation record. Each revocation of a brain token signing key MUST be recorded in the key lifecycle log (REQ-CRYPT-072) and the audit log (REQ-SEC-067 item 1) with: the revoked key ID, whether it was the current signing key, the key ID of the key that replaced it where the action rotated, the time, the actor (admin handle, or "local operator" with the OS user), the reason, and how the private part was dealt with (destroyed in the keyring, or provider-held with the disable outstanding or confirmed, REQ-CRYPT-113). The server MUST NOT rely on this record surviving a restore: a restore can roll it back with the keyring and the item store, and REQ-CRYPT-115 is what keeps a revoked key out after a restore. The server SHOULD include the revoked key ID in the admin notice of REQ-SEC-067 item 1, so that a copy exists outside the deployment.

**REQ-CRYPT-046.** The server SHOULD re-encrypt, in the background, every item version whose data key is older than 5 years (Table 1 row 6: up to 2 years of encryption use plus 3 years of decryption use) under a new data key, keeping the wrapping context unchanged. Versions are immutable, so the plaintext does not change.

## 6. Crypto-shredding and erasure

`spec/erasure.md` sets the semantics; `access-model.md` section 6.6 sets the access requirements. This section makes erasure reach backups and makes it hold even when a restore procedure is not followed.

### 6.1 Person handles as pseudonyms

**REQ-CRYPT-050.** Every user principal MUST be represented in the item store by a random **person handle** (REQ-CRYPT-015), assigned when the account is first seen. Provenance (including `provenance.writer`), history, audit records, the read log, the read audit, steward assignments, sessions and grants MUST refer to the handle, never to the directory subject identifier, email, UPN or name. These attributes MUST exist only in the person record, sealed under the person record subkey, and in the keyring's lookup index as a keyed MAC.

**REQ-CRYPT-051.** The handle is the pseudonym required by REQ-SEC-043 and REQ-SEC-046, from the first sign-in. Erasure rewrites no record: it destroys the person record, person key and lookup entry, so the display name is no longer resolvable and results show the same handle with `pseudonymised: true` (`spec/erasure.md`). The handle was random, it is the same in every record (so rollback by writer still works, TC-POIS-023), and once the person key and lookup entry are destroyed no mapping to the former identity exists in the live system. Pre-erasure backups still hold the sealed person record, which becomes unreadable once every keyring backup holding the person key has expired (REQ-CRYPT-061).

**REQ-CRYPT-052.** On sign-in, the server MUST find the person handle through the lookup index (HMAC-SHA-256 under the lookup key over a length-prefixed encoding of the directory issuer and immutable subject, per REQ-PRIN-003). If no entry exists, a new handle and person key are created. A person who signs in again after erasure therefore gets a new handle and nothing of their former private scope.

**REQ-CRYPT-111.** Built-in account record. In built-in directory mode:
1. The **built-in account record** (the account name, the email address if the account has one (REQ-PRIN-023), the display name if the account has one (REQ-PRIN-026), the password hash with its parameters and salt, and every authenticator: TOTP secrets, WebAuthn credential IDs and public keys, and the hashes of any recovery codes) is part of the person record. It MUST be sealed under the person record subkey (REQ-CRYPT-013, class S) and MUST NOT exist in the item store, the keyring or the search projection in any other form. A plaintext table of account names, email addresses or password hashes does not satisfy this requirement.
2. The server finds an account at sign-in through **built-in lookup entries** in the keyring's lookup index: HMAC-SHA-256 under the lookup key over a length-prefixed encoding of a purpose label (`"witan/v1/builtin-name"` with the account name after the same normalisation the server applies at sign-in, or `"witan/v1/builtin-cred"` with a WebAuthn credential ID), mapping to the person handle only. The server then unwraps the person key, opens the record and checks the password or authenticator. An email address MUST NOT have a lookup entry (REQ-PRIN-023: it never identifies an account). A change of account name or authenticator MUST replace the matching entry in the same keyring transaction that re-seals the record.
3. Failure counters (REQ-SEC-062) are class M keyed by person handle; counters for unknown account names MUST be keyed by the HMAC of item 2, never by the name, and MUST expire with the counting window.
4. Org key rotation (REQ-CRYPT-042) recomputes the built-in lookup entries from the account records, and person key replacement (REQ-CRYPT-045) re-seals the account record with the rest of the person record.

**REQ-CRYPT-117.** Email confirmation and email change records (REQ-PRIN-024). In built-in directory mode:
1. An unconfirmed address, its confirmation state and an address version counter are part of the built-in account record (REQ-CRYPT-111 item 1), sealed under the person record subkey. A previous address the server still needs for the change notice of REQ-PRIN-024 item 2 MAY be kept in the record or in a sealed notification payload (REQ-CRYPT-112) until that notice is sent, and MUST then be deleted.
2. The confirmation secret is class X (REQ-CRYPT-013). The server MUST store only its SHA-256 hash, in a confirmation record that holds the hash, the person handle, the address version it was issued for and the expiry, and MUST NOT store the address in it. The record MUST be deleted when the link is used, when it expires, and when the address version changes; the link confirms the address only if the record's address version equals the version in the account record. A link MUST carry only the secret (REQ-CRYPT-025), never the address or the person handle, and the secret MUST NOT be logged (REQ-CRYPT-070).
3. An audit record of a set, change, removal or confirmation (REQ-PRIN-024 item 2) MUST NOT carry the old or the new address, or any hash of either, in its class M fields or in its sealed detail field: the audit key does not follow the person key, so an address there would survive erasure. The record identifies the account by person handle.
4. The confirmation message and the change notice of REQ-PRIN-024 item 2 are outbound notices under REQ-CRYPT-112. The masked new address in the change notice MUST be the only address in its body (never the full new address, and never the previous address the notice is sent to), MUST be derived in memory at send time from the sealed account record or held only in a notification payload sealed under class S, and MUST NOT be logged or stored in an audit record (item 3).
5. Erasure (REQ-CRYPT-053) deletes the person's confirmation records in step 2.
6. The confirmation page of REQ-PRIN-024 item 3 MUST send `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, MUST NOT load resources from another origin, and MUST carry the secret to the POST only in the request body, so that the secret does not leave through a `Referer` header or a cache. The GET that shows the page MUST NOT change, delete or extend the confirmation record. The page MAY show the address being confirmed and MUST NOT show anything else from the account record.

Informative: the link itself is a GET, so the secret appears in the URL a reverse proxy or mail scanner may log; the operator's proxy logs are outside REQ-CRYPT-070, which is why the link works only once, expires and is used up only by the POST. The hash needs no salt or slow function, because a 128-bit random secret cannot be guessed from its hash. Item 3 means an admin investigating a redirect (AB46) sees in the audit log who changed which account and when, not which address was set; the holder and the previous address learn of it through the notices.

Informative: a database reader (CA3) or a holder of item-store backups (CA2) therefore cannot list accounts, collect email addresses or take password hashes for offline guessing without also holding the keyring and the KEK. A party with both still can, until the erasure bound for an erased person, as for every other part of the person record.

### 6.2 What an erasure does

**REQ-CRYPT-053.** A personal-data erasure of a user MUST, in this order:
1. Revoke their sessions (REQ-SEC-043).
2. In the keyring, in one transaction: delete every item data key wrapped under their person wrapping subkey, delete their person key, delete their lookup index entry, and append an erasure log entry (handle, time, acting admin handle, counts; no identity).
3. Delete their private and pending items, every version, chunk and sealed embedding, from the item store (REQ-SEC-042), and their read audit records.
4. Delete their index entries from the search projection and their entries from the read log store (REQ-CRYPT-118).
5. Report completion, stating the date by which backups no longer hold the person key (REQ-CRYPT-061).

In built-in directory mode, step 2 also deletes every built-in lookup entry and email confirmation record of the account (REQ-CRYPT-111 item 2, REQ-CRYPT-117 item 2), and step 3 also deletes their person record, which includes the built-in account record and every credential in it (REQ-CRYPT-111 item 1). After step 2 the account can no longer sign in, and in pre-erasure backups the account record is unreadable once the person key has left every keyring backup (REQ-CRYPT-061).

Step 2 comes before step 3 so that a failure part-way leaves the person's data unreadable rather than readable.

**REQ-CRYPT-054.** Deleting any single item version MUST delete its data key from the keyring, that is every wrap of it, including any left by an unfinished transition (REQ-CRYPT-032), in the same operation that marks it erased, before the delete is reported complete. Every deletion is therefore a crypto-shred: an item-store backup restored with a later keyring cannot decrypt it, even if the erasure log replay of REQ-CRYPT-062 is skipped.

**REQ-CRYPT-055.** Items the erased person wrote that were already published stay readable (REQ-SEC-044): their data keys are wrapped under the shared key, not the person key. Their provenance shows the handle with `pseudonymised: true`; the person's name is no longer resolvable. Their observed sources (REQ-CRYPT-016) stay as item metadata and refer to item IDs only.

**REQ-CRYPT-056.** The keyring MUST be vacuumed or compacted after an erasure (for Postgres, `VACUUM` on the keyring tables, and `VACUUM FULL` at least weekly) so that deleted key rows do not stay in live pages longer than needed. Section 1.3 item 4 still applies to the physical medium.

**REQ-CRYPT-058.** No operation MAY restore an erased version. Restore (from `withheld`) and rollback act only on versions whose data key is present; a version whose data key is absent MUST be treated as erased everywhere, including on the admin page.

### 6.3 What crypto-shredding cannot reach (must be stated to the data subject and the customer)

**REQ-CRYPT-057.** The erasure confirmation shown to the admin, and the server's documentation, MUST state at least:
- shared items the person wrote stay, and personal data inside their content is not removed (REQ-SEC-045);
- copies held by AI clients and model providers (conversation history, client logs, provider caches, an admin-configured embedding provider) are outside the server's reach;
- notices already sent by email (REQ-SEC-062 item 4, REQ-PRIN-023) are outside the server's reach: the mail relay or mail provider and its logs, any sent-mail copy, and the delivered messages in the recipient's mailbox keep the email address, the time and the kind of event; under REQ-CRYPT-112 they carry no item content;
- the erasure bound in force (in days) and the resulting calendar date: backups hold the person's key until that date, after which the person's private data in every backup is unreadable;
- before that date, a party holding both a keyring backup from before the erasure and the KEK (or the escrow key) could read it; in provider-managed mode that party includes us.

## 7. Backups

**REQ-CRYPT-060.** Item-store backups and keyring backups MUST each be encrypted as a whole with an AEAD scheme under a backup key that is not the KEK, not the org key and not stored with the backup. Sealing to a public recipient key (`age` or HPKE) is RECOMMENDED, so that the backup job can write backups it cannot read. If a backup tool's own encryption is not authenticated (for example a CBC mode), its output MUST be additionally sealed with `age` or equivalent.

**REQ-CRYPT-061.** Keyring backups MUST be retained for no longer than the configured **erasure bound**. Keyring backups MUST be taken at least as often as item-store backups. After the bound, no backup holds a destroyed person key, item data key or read audit period key. Item-store backups MAY be kept longer, because without the keyring they hold only ciphertext and class M metadata. The bound is set as follows:
1. The default is 30 days. Any deployment MAY set it lower.
2. In a deployment we operate (provider-managed or bring-your-own-key mode, REQ-CRYPT-039), 30 days is a hard cap: the bound MUST NOT exceed 30 days, and no customer request or contract term raises it.
3. In a self-managed deployment, the admin MAY raise the bound to at most 90 days. The server MUST refuse to start, or MUST reject the configuration change, if the configured bound exceeds 90 days, or exceeds 30 days in a deployment we operate.
4. The server MUST show the bound in force on the admin page and MUST record every change of the bound (old value, new value, acting admin handle, time) in the key lifecycle log (REQ-CRYPT-072).
5. A decrease applies at once to every retained keyring backup. An increase applies only to keyring backups taken after the change, so no backup is kept past the date already given in an earlier erasure confirmation (REQ-CRYPT-057).
6. When a deployment changes to a mode with a lower cap (for example a self-managed deployment that we start to operate), every keyring backup older than the new bound MUST be destroyed before the change takes effect.

**REQ-CRYPT-062.** A restore MUST restore the keyring from a backup no older than the item-store backup, MUST replay the erasure log (REQ-SEC-042), and MUST rebuild the search projection only from items whose data key is present, MUST empty the read log (REQ-CRYPT-118 item 2), MUST start the write pause of REQ-SEC-071 in the same step, and MUST apply REQ-CRYPT-115 to the brain token signing keys. Rows for which the keyring holds no wrap of the data key at all MUST be treated as erased and purged. A row whose data key has wraps, none of which matches the restored row (the version changed state between the item-store backup and the keyring backup), MUST NOT be purged for that reason. Before the server serves a request, the restore MUST, for each such row:
1. open one wrap of the data key, building its AAD from the values recorded with that wrap (REQ-CRYPT-122), which the AEAD authenticates; it accepts the wrap only if its version ID and data key ID, and for a person wrap its writer handle, equal the row's;
2. wrap the data key under the person wrapping subkey of the row's writer with status class `private` in that writer's private scope, and remove every other wrap of it;
3. set the version to `private` in its writer's private scope, as a system return recorded in the audit log and shown only to the writer, like REQ-WRT-041.
This is the only use of the values recorded with a wrap beyond selecting it, and it can only narrow who sees the version, to its writer. A shared wrap does not bind the writer, so for it the writer comes from the restored row; a database writer who changes that row gains nothing beyond the access data changes of section 1.3 item 8. A version whose writer has been erased, or none of whose wraps opens, is purged as erased.

**REQ-CRYPT-115.** Signing keys after a restore (REQ-SEC-065 item 4). As part of every restore of the deployment from a backup, before the authorization server signs any access token, the server MUST:
1. destroy every brain token signing private key held in the restored keyring, and stop using every provider-held signing key version that was in use before the restore or is named in the restored keyring;
2. generate one new signing key (with a provider-held key, through `rotate-signing-key`), publish it as the only key in the JWK Set (REQ-SEC-065 item 1) and sign every new access token with it;
3. record in the key lifecycle log the restore, the new key ID and every pre-restore key ID it destroyed or stopped using;
4. for provider-held versions, show the pre-restore versions on the admin page as to be disabled by the key holder (REQ-CRYPT-113 item 3). The key holder SHOULD disable them, and MUST disable any of them that was revoked before the restore.
The server MUST NOT read a revocation record (REQ-CRYPT-114) to decide which restored signing key may stay: after a restore, none stays.

**REQ-CRYPT-063.** The KEK (or its provider reference), the backup private key and the recovery escrow private key MUST be kept apart from the backups they unlock. For the `local` provider, the KEK file MUST be backed up separately from the data, and the install SHOULD print a one-time recovery kit at first run.

Informative: the erasure bound is a data-loss trade-off. If every keyring backup within the bound is lost, private items are lost (escrow, REQ-CRYPT-038, recovers shared items). This is the cost of making erasure real in backups. A longer bound lowers that risk and lengthens, by the same amount, the time during which a party holding an old keyring backup and the KEK (or the escrow key) can still read an erased person's private data (CA2+). A self-managed organisation that raises the bound above 30 days takes that trade-off on itself and should check it against the response period its own regulator applies. Customers in a regulated setting should have their data protection officer confirm that "unreadable in every backup within N days", with N the bound in force, meets their policy.

## 8. Logs, telemetry and the audit log

**REQ-CRYPT-070.** Application logs, database server logs, traces, metrics and error reports MUST NOT contain item content, titles, sealed field plaintext, search query text, embedding vectors, token values, keys, or directory identifiers, emails or names. They MAY contain random IDs and person handles. For Postgres this means at least: `log_statement = none`, no `log_min_duration_statement` with parameters, `log_parameter_max_length = 0`, `log_parameter_max_length_on_error = 0`, and parameterised queries only, because a logged failing statement with inline literals would carry content. OpenTelemetry spans MUST NOT record request or response bodies or query text as attributes.

**REQ-CRYPT-112.** Outbound notices. A notice the server sends outside the brain (for example a sign-in or re-enable notice by email, REQ-SEC-062 item 4) MUST NOT carry item content, item titles, scope names, search terms or the names of other people. It MAY carry the kind of event, its time, the account name of the recipient, the acting party's role (for example "an admin" or "the local operator"), the masked new address of an email change notice (REQ-CRYPT-117 item 4) and a link to the brain that carries no item ID or scope (REQ-CRYPT-025). The server MUST decrypt the recipient's email address from the person record only to send the notice, MUST NOT store it outside the person record or a notification payload sealed under class S (REQ-CRYPT-013), and MUST NOT log it (REQ-CRYPT-070); configuration of the mail client library that logs recipients or message bodies MUST be off. The context words of REQ-SEC-064 (account name, local part of the email address) MUST be derived in memory from the person record when a password is set, and MUST NOT be stored or logged.

**REQ-CRYPT-071.** The audit log MUST be append-only and tamper-evident: each record carries an HMAC-SHA-256 under the audit MAC subkey of its epoch over the record and the previous record's MAC. The server MUST derive two subkeys from each audit epoch key with HKDF (REQ-CRYPT-121): the **audit MAC subkey** (info `"witan/v1/audit-mac"`), used only for the chain, and the **audit seal subkey** (info `"witan/v1/audit-seal"`), used only to seal detail fields. It MUST NOT use the audit epoch key itself for any MAC or encryption. The server MUST verify the chain on demand from the admin page and SHOULD export chain heads periodically to a store the operator cannot rewrite (for example the customer's log workspace). Audit records carry no content (REQ-SEC-047); any free-text detail is sealed.

**REQ-CRYPT-072.** A key lifecycle log (in the keyring) MUST record every event in REQ-CRYPT-035 and REQ-CRYPT-044. It carries key IDs, versions, purposes and actors (handles), never key material.

**REQ-CRYPT-073.** The server MUST keep a content-free read audit: per request, the request context (user handle, agent ID, session ID), time, and the IDs of items whose data was decrypted. This makes every data key use attributable to a request. Records MUST be deleted from the live item store 90 days after they were written. It does not detect decryption by code that bypasses the request path (section 1.3 item 1).

**REQ-CRYPT-074.** Read audit records are personal data about reading habits and the item store is backed up for longer than 90 days, so each record MUST be sealed under the read audit period key of its calendar week. The server MUST destroy a period key once every record sealed under it has passed the 90-day retention. With REQ-CRYPT-061, no backup can yield a read audit record more than 90 days plus the erasure bound after it was written.

## 9. Transport

**REQ-CRYPT-080.** Every client-facing endpoint (MCP endpoint, authorization server, approval and admin pages, metadata documents) MUST be served over TLS 1.2 or 1.3 with AEAD cipher suites only, SHOULD prefer TLS 1.3, and MUST send HSTS. Plain HTTP MAY only redirect and MUST NOT serve any data.

**REQ-CRYPT-081.** Every connection from the application to the database, the key provider, the embedding service, the directory (Microsoft Graph) and the backup target MUST use TLS with certificate and host name verification (for Postgres, `sslmode=verify-full`), except a connection over a Unix socket or loopback inside one host or one container network namespace. A `docker compose` install MAY use the private compose network without TLS for the database and the local embedding service, and MUST document that this trusts the host. Deployments we operate MUST use TLS on every hop.

**REQ-CRYPT-082.** Credentials for the key provider and the directory MUST NOT be passed as environment variables in deployments we operate; they come from mounted secrets, workload identity or certificates.

## 10. Secrets inventory (informative)

| Secret | Purpose | Lives in | Rotation |
|---|---|---|---|
| KEK | Wraps the org key | Key provider (or derived from the local key file, REQ-CRYPT-119); per mode, REQ-CRYPT-039 | at most 2 years |
| Local key file | Holds the file secret the local KEK and KEK ID are derived from | A mounted file outside every data volume, backed up separately (REQ-CRYPT-063) | with the KEK |
| Org key | Derives subkeys | Keyring, wrapped | at most 12 months, on suspicion |
| Person keys | Wrap a person's private item keys and seal the person record (through subkeys) | Keyring, wrapped | at most 2 years, on compromise |
| Item data keys | Encrypt one item version | Keyring, wrapped | Re-encrypted after 5 years |
| Read audit period keys | Seal one week of read audit | Keyring, wrapped | Destroyed after retention |
| Brain token signing key | Signs 15-minute access tokens | Key provider (sign operation) or keyring, sealed under the signing-key wrapping key (REQ-CRYPT-123) | at most 90 days, and with every org key rotation |
| Approval and admin session secret, CSRF key | Page sessions | Derived from org key or keyring, wrapped | at most 90 days |
| Directory app credential | Sign-in and Graph | Key provider or mounted secret; certificate preferred over client secret | Per tenant policy, at most 1 year |
| Backup recipient key | Seals backups | Private part offline; public part in config | at most 2 years |
| Recovery escrow key | Recovers org key | Offline, held by the KEK holder's organisation (REQ-CRYPT-038) | at most 2 years, on custodian change |

## 11. Traceability

| Area | Requirements | Cases |
|---|---|---|
| What is encrypted, transit | REQ-CRYPT-010 to 027, 070 to 082, 112, 118, 121, 124 to 126 | TC-CRYPT-001 to 003, 011, 014, 015, 017, 023 |
| Key hierarchy, rotation, provider interface | REQ-CRYPT-030 to 046, 113, 114, 119, 120, 123 | TC-CRYPT-006, 008 to 010, 016, 024, 026, 027, 031 |
| Crypto-shredding | REQ-CRYPT-050 to 063, 111, 115 | TC-CRYPT-004, 005, 012, 022, 025, 029 |
| Operator access and key ownership modes | `operator-access.md` REQ-CRYPT-090 to 097, 100 to 110, 116 | TC-CRYPT-009, 018 to 021 |
| Integrity | REQ-CRYPT-002, 022, 032, 071, 122, 127 | TC-CRYPT-006, 007, 013, 028, 030 |

v0.1 release gate: TC-CRYPT-004, 005, 006, 011 and 012 (`open-questions.md` C7).

## Sources

- NIST SP 800-38D, Recommendation for Block Cipher Modes of Operation: GCM and GMAC, section 8.3 (2^32 limit with random IVs). https://csrc.nist.gov/pubs/sp/800/38/d/final
- NIST SP 800-57 Part 1 Rev. 5 (May 2020), Recommendation for Key Management: Part 1, General. Section 5.2 (one key, one purpose), section 5.3.6 and Table 1 "Suggested cryptoperiods for key types", rows 1, 3, 6, 7, 9, 10, 11 and 13 as cited in REQ-CRYPT-040 (checked against the published PDF, pages 45 and 46). https://doi.org/10.6028/NIST.SP.800-57pt1r5
- RFC 5869 HKDF (section 3.1 on the optional salt); RFC 9180 HPKE; RFC 2104 HMAC; RFC 8446 TLS 1.3; RFC 4648 base64url (section 5).
- OWASP Cryptographic Storage Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- PostgreSQL, Streaming Replication Protocol, BASE_BACKUP (unlogged relations excluded except the init fork). https://www.postgresql.org/docs/current/protocol-replication.html
- PostgreSQL, pg_basebackup (whole cluster only). https://www.postgresql.org/docs/current/app-pgbasebackup.html
- Percona pg_tde (TDE as an extension, not in core). https://www.percona.com/blog/the-pg_tde-extension-is-now-ready-for-production/
- HashiCorp Vault transit secrets engine API: `associated_data`, `rewrap`, `deletion_allowed`, and `exportable` / `allow_plaintext_backup` ("Once set, this cannot be disabled"), settable through `POST /transit/keys/:name/config`. https://developer.hashicorp.com/vault/api-docs/secret/transit
- Microsoft Learn, "Grant permission to applications to access an Azure key vault using Azure RBAC", built-in role table: Key Vault Crypto Service Encryption User, ID e147488a-f6f5-4113-8e2d-b22465e65bf6 (page dated 2026-06-16). https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide
- Microsoft Learn, "Azure permissions for Security", Microsoft.KeyVault data actions `vaults/keys/read` ("read properties and public material of a key"), `vaults/keys/sign/action`, `vaults/keys/rotate/action` ("Creates a new version of an existing key") and `vaults/keys/update/action` (page dated 2026-07-01). https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/security
- Azure Key Vault soft-delete and purge protection (7 to 90 day retention). https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview
- Morris et al., Text Embeddings Reveal (Almost) As Much As Text, EMNLP 2023. https://arxiv.org/abs/2310.06816
