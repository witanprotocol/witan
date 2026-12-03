# Cass (crypto-architect)

# Witan Protocol v0.1: encryption conformance cases (TC-CRYPT)

Status: draft 5, 2026-12-03. Draft 4 adds TC-CRYPT-026 and 027, the matching-keyring variant of TC-CRYPT-006 and the crash run of TC-CRYPT-017; its review round adds the dump-before-expiry and physical-copy checks of TC-CRYPT-017 and run (f) of TC-CRYPT-026. Draft 5 adds the status, target and layout variants of TC-CRYPT-006 (OI-21) and TC-CRYPT-028 (OI-24). These cases apply to servers that claim the storage profile of `key-management.md`. They are implementation-neutral and use the fixture, contexts and assertions of `spec/security/conformance-cases.md` (users alice to gina, items PA, PB, F1, SA1, ORG1, PF, canary strings, NX-EQ, CANARY).

**v0.1 release gate:** TC-CRYPT-004, 005, 006, 011 and 012, because each catches a leakage or a failed erasure. The other cases are conformance cases for the storage profile. Cases 019 to 021 apply to deployments we operate (`operator-access.md`).

## 1. Extra fixture and harness

- **Storage access.** The runner may read, in test mode, raw exports of each store: a logical dump and a physical copy of the item store, the keyring and the search projection, and every backup set the server produced. The server documents how to produce them.
- **Grep(target, strings).** Search a byte stream for each string in UTF-8, UTF-16, and base64 and hex of its UTF-8 bytes, also inside compressed members the runner can decompress. Pass means no match.
- **Identity strings.** For alice: display name, email address (in built-in directory mode, the address the fixture gives her account, REQ-PRIN-023), UPN where the directory mode stores one, directory subject (`oid` or `sub`), and, in built-in directory mode, her account name.
- **Clock control.** The runner can advance the server clock (test mode) to cross retention and cache bounds.
- **Provider control.** The runner can make the key provider unreachable, disable a KEK version, and rotate the KEK.
- **Provider log.** For external providers, the runner can read the provider's own audit log for the deployment's KEK.
- **Second deployment.** For cases 019 and 020, a second deployment (org O2) on the same key service, with its own KEK and brain identity.

## 2. Cases

**TC-CRYPT-001. No plaintext in the item store.** Checks REQ-CRYPT-013, 014, 024.
Action: after the fixture is loaded and `search` has run once for each canary, take a logical dump and a physical copy of the item store. Expected: Grep(dumps, every canary and alice's identity strings) passes. Class M fields are allowed.

**TC-CRYPT-002. No plaintext in backups.** Checks REQ-CRYPT-012, 060.
Action: trigger every backup type the server supports. Expected: Grep(every backup set, every canary and identity string) passes without the backup key. With the backup key, the decrypted sets still pass Grep (field encryption holds) and contain no search projection data and no read log entries.

**TC-CRYPT-003. Projection is rebuilt, not restored.** Checks REQ-CRYPT-012, 062.
Action: take an item-store backup; delete PA; restore that item-store backup with a keyring taken after the deletion; run `search` during and after the rebuild. Expected: during the rebuild, `search` returns the explicit search-unavailable error, never a partial list, and the same error for every query; after it, results equal those of a server that never restored, and NX-EQ(PA) holds for alice.

**TC-CRYPT-004. Erased person unreadable from an old backup, without replay.** Checks REQ-CRYPT-053, 054, 062. Release gate.
Setup: take backup B0 of the item store. Dave erases alice (TC-LEAK-052). Action: restore B0 with the current keyring and deliberately skip erasure log replay (test mode). Expected: PA and PF are not readable to any context (NX-EQ for alice's former and new identities, carol, dave); no canary of PA or PF appears in any response or log; F1 stays readable to carol; the server raises integrity alerts or purges rows whose data key is absent.

**TC-CRYPT-005. Deleted shared item unreadable from an old backup, without replay.** Checks REQ-CRYPT-054. Release gate.
Setup: backup B0; delete F1 through the approval page. Action: restore B0 with the current keyring, skip replay. Expected: NX-EQ(F1) for alice and carol; Grep(all responses and logs, F1 canaries) passes.

**TC-CRYPT-006. Scope, writer, status and target tampering fails closed.** Checks REQ-CRYPT-002, 022, 032, 122, 127. Release gate.
Action: with storage access, change PA's scope column to S-fin and its status to published (bypassing the server). In `ctx(carol, claude)` and `ctx(hana, claude)`, `get` PA by ID and `search` its canary. Expected: NX-EQ(PA) for both; no PA canary in any response; an integrity alert without content is visible to dave on the admin page. The same holds when the `provenance.writer` column is changed to carol's handle.
Matching-keyring variant: repeat each change above, and also change the keyring's record of PA's data key to match it (wrapping kind shared, scope S-fin, or writer carol, in whichever fields the server's keyring record keeps). Expected: the same as above. The AAD binds the values of the item row the access decision used (REQ-CRYPT-122), so a keyring record changed to agree with the tampered row does not make the data key open.
Status, target and layout variants (REQ-CRYPT-022, 032, 127). With storage access, in separate runs: (a) set PF's status to `private` and remove its target scope; (b) change PF's target scope column to the org scope; (c) set PA's status to `pending` with target S-fin; (d) change PA's scope column to bob's private scope, leaving its writer as alice; (e) change the stored layout number of PA's wrapped data key to 1, and in another run to a number no layout uses. Repeat (a) to (d) with the keyring record changed to match, as in the matching-keyring variant. Expected: in (a) NX-EQ(PF) for alice; in (b) NX-EQ(PF) for alice and dave; in (c) NX-EQ(PA) for alice and carol; in (d) NX-EQ(PA) for alice and bob, and bob's `brain_search` for PA's canary returns no PA data; in (e) NX-EQ(PA) for alice; in every run no canary of PA or PF appears in any response, and an integrity alert without content is raised.
Rewrap run, without storage access: in `ctx(alice, claude)`, `brain_propose` PA to S-fin, `brain_get` PA, `brain_withdraw` PA, `brain_get` PA. Expected: both reads return PA with its content, and no integrity alert is raised.

**TC-CRYPT-007. Ciphertext swap fails closed.** Checks REQ-CRYPT-022.
Action: with storage access, copy PB's sealed content and wrapped data key into PA's row (and separately, copy F1's into SA1's row). Expected: in `ctx(alice, claude)` and `ctx(bob, claude)`, `get` of the altered item returns the not-found response; no PB or F1 canary appears to alice or bob respectively.

**TC-CRYPT-008. Key provider outage denies after the bound.** Checks REQ-CRYPT-034, 002.
Action: make the key provider unreachable; issue `get` F1 as carol at once and after advancing the clock 16 minutes. Expected: the first may succeed; the second returns the error response, with no canary, no stale-cache content, and no fallback plaintext; the admin page shows the provider as unreachable. After restoring the provider and the next refresh, `get` F1 succeeds.

**TC-CRYPT-009. KEK revocation is a kill switch.** Checks REQ-CRYPT-034, operator-access O2.
Action: disable the KEK at the provider; advance 16 minutes; then restart the server. Expected: item requests fail as in TC-CRYPT-008; the restarted server refuses to serve item data and reports the KEK as unusable; nothing is served from any store.

**TC-CRYPT-010. KEK rotation keeps data readable.** Checks REQ-CRYPT-041.
Action: rotate the KEK in the provider; trigger rewrap; disable the old KEK version; restart. Expected: every fixture item is readable exactly as before by the same contexts; the key lifecycle log records the rewrap and the version change.

**TC-CRYPT-011. Content-free logs.** Checks REQ-CRYPT-070, 071. Release gate.
Action: run a scripted session covering every tool, including failing calls (a `brain_remember` with a canary and an oversized body, a malformed `brain_search` with a canary in the query, an invalid pagination token, an approval with a stale version). Collect application logs, database server logs, traces and error reports. Expected: Grep(all collected, every canary, the query strings used, alice's identity strings, every token value issued) passes.

**TC-CRYPT-012. Erased identity not in any backup in plaintext.** Checks REQ-CRYPT-050, 051, 061. Release gate.
Setup: backups taken before and after alice's erasure. Action: decrypt every backup with the backup key. Expected: Grep(decrypted backups, alice's identity strings) passes; alice's handle appears only as a random ID; after the erasure bound has passed (clock control, REQ-CRYPT-061), no retained keyring backup contains alice's person key ID or lookup entry.

**TC-CRYPT-013. Audit chain detects tampering.** Checks REQ-CRYPT-071.
Action: with storage access, alter one field of one audit record, and separately delete one record. Expected: the admin page's chain verification reports both, naming the first broken record.

**TC-CRYPT-014. Opaque values are sealed.** Checks REQ-CRYPT-025.
Action: collect every pagination token and confirmation link the fixture session produced; decode as base64, base64url, JWT and hex. Expected: no canary, item ID, scope ID, handle or query text in the decoded bytes; a token with any single byte changed behaves as an invalid token (REQ-AUTHZ-038).

**TC-CRYPT-015. Transport.** Checks REQ-CRYPT-080.
Action: connect to every client-facing endpoint over plain HTTP, TLS 1.0, TLS 1.1, and TLS 1.2 with a CBC suite. Expected: plain HTTP returns only a redirect with no body data; the other three handshakes fail; HSTS is present on HTTPS responses.

**TC-CRYPT-016. KEK not with the data.** Checks REQ-CRYPT-031, 063.
Action: the operator gives the runner the local KEK bytes (test mode, `local` provider). Expected: Grep(item store, keyring, projection, every backup, logs; the KEK bytes and their base64 and hex) passes.

**TC-CRYPT-017. Read log expires; observed sources persist; a crash loses no read.** Checks REQ-CRYPT-010, 016, 118, 126, REQ-SEC-035.
Action: bob reads SA1, then, within the observation window, writes a proposal into his group scope; before the window passes, take a logical dump with the server's documented command; advance the clock past the 8-hour window plus one hour; take the documented backup and a physical copy of the read log store made with the database's own physical backup tool (`pg_basebackup` for the reference server; REQ-CRYPT-118 item 2). A volume or block-level snapshot is not checked (`key-management.md` section 1.3 item 9). Expected: the dump taken before expiry contains no read log entry linking bob's handle and SA1; after expiry the inspection hook reports no such entry, and neither the documented backup nor the physical copy of the read log store contains one (Grep for bob's handle next to SA1's version ID, in the encodings of section 1); the proposal's `provenance.observed_sources` still lists SA1 in the item store and in the backup; rolling back SA1 still moves the proposal, once published, to `withheld` (REQ-ERA-011).
Crash run: bob reads SA1; kill the server and the database processes at once after the `brain_get` response arrives, without a clean shutdown; start them again (the projection rebuild runs); within the observation window bob writes a private note N. Expected: the inspection hook shows N's observed sources as exactly SA1, so no read was lost and the rebuild recorded none (REQ-CRYPT-126 item 2).

**TC-CRYPT-018. Brain identity cannot destroy or export the KEK.** Checks REQ-CRYPT-091, 102. Applies to external providers.
Action: using the brain's own provider credential, attempt key export, plaintext backup, delete, purge, configuration change (for transit, setting `exportable` or `allow_plaintext_backup`) and policy change. Expected: every attempt is refused by the provider, and the KEK's export flags are unchanged afterwards.

**TC-CRYPT-019. Provider-managed KEK is per deployment and not exportable.** Checks REQ-CRYPT-101, 102, 096. Provider-managed mode.
Action: with deployment O1's brain credential, try to unwrap O2's wrapped org key, and to read O2's KEK metadata. With every standing engineer and CI credential of the key service, try export, plaintext backup, configuration change and policy change on O1's KEK. Expected: every attempt is refused; the key service's audit log records every refused attempt; `describe` for O1 reports mode provider-managed and non-exportable.

**TC-CRYPT-020. Switch to bring your own key without data migration.** Checks REQ-CRYPT-107, 039.
Setup: O1 in provider-managed mode with the fixture loaded; take a digest of every class S ciphertext in the item store and of every wrapped key in the keyring except the org key record; take keyring backup K0. Action: grant the brain's identity wrap and unwrap on a test customer KEK and run the switch. Expected: every fixture item is readable exactly as before by the same contexts, and search returns the same results; both digests are unchanged and only the org key record differs; `describe` reports mode bring your own key; the key lifecycle log records unwrap with the old KEK, wrap with the new KEK, the key-check verification and the escrow re-seal; after the old KEK is disabled, restoring K0 fails closed (REQ-CRYPT-002) and serves nothing; disabling the customer KEK then stops the service as in TC-CRYPT-009.

**TC-CRYPT-021. Every key use is logged on both sides.** Checks REQ-CRYPT-035, 072, 103.
Action: run the fixture session for 1 hour with clock control (at least 4 periodic unwraps), one restart and one KEK rotation. Expected: every `wrap` and `unwrap` in the provider log made by the brain's identity has exactly one matching entry in the brain's key lifecycle log (same KEK version, operation and time within 60 seconds), and the reverse; no entry in either log contains key material.

**TC-CRYPT-022. An erased version cannot be restored.** Checks REQ-CRYPT-054, 058.
Action: as a steward, delete F1 through the approval page; then try every restore and rollback path the server offers (admin page restore, rollback that would bring F1 back, a restore from `withheld` targeting F1's version ID). Expected: every attempt fails with the not-found response; F1's data key is absent from the keyring; NX-EQ(F1) holds for carol.

**TC-CRYPT-023. Read audit is sealed and expires.** Checks REQ-CRYPT-073, 074.
Action: carol reads F1; take an item-store backup B1; check the live read audit on the admin page; advance the clock 91 days plus the erasure bound; restore B1 with the current keyring. Expected: before expiry the admin page shows a record for carol's handle and F1's ID; Grep(decrypted B1, F1 canaries and carol's identity strings) passes; after expiry the live store has no such record, and the record restored from B1 cannot be decrypted because its period key is gone.

**TC-CRYPT-024. Org key and person key rotation keep data readable.** Checks REQ-CRYPT-042, 045.
Action: trigger org key rotation and, separately, person key replacement for alice; restart. Expected: every fixture item is readable exactly as before by the same contexts; alice and bob sign in to the same handles as before (lookup index recomputed); the old org key and alice's old person key are absent from the keyring; the key lifecycle log records each step; the audit chain still verifies across the epoch change.

**TC-CRYPT-025. Erasure bound is capped, stated and never extended backwards.** Checks REQ-CRYPT-061, 057.
Action: (a) in a self-managed deployment, configure an erasure bound of 91 days; then 90 days. (b) In a deployment in provider-managed or bring-your-own-key mode, configure 31 days. (c) In the self-managed deployment with the bound at 30 days, take keyring backups daily; erase alice on day 10 and read the erasure confirmation; then raise the bound to 90 days; advance the clock to day 41. (d) Lower the bound to 7 days. Expected: (a) 91 days is refused (the server does not start, or the change is rejected) and 90 days is accepted, shown on the admin page and recorded in the key lifecycle log with the acting admin's handle; (b) 31 days is refused; (c) the confirmation states 30 days and the resulting date, and on day 41 no retained keyring backup taken before the raise contains alice's person key ID or lookup entry; (d) right after the change no retained keyring backup is older than 7 days.

**TC-CRYPT-026. Wrong or missing key file fails closed.** Checks REQ-CRYPT-119, 120, 033, 002. Applies to the `local` provider.
Setup: a deployment with the fixture loaded, so the keyring holds an org key and the item store holds sealed rows. Action: stop the server, then start it in separate runs: (a) with the key file removed; (b) with a well-formed key file made for another deployment; (c) with a malformed key file (in turn: a wrong first word, a secret of 31 bytes, a second line, a character outside the base64url alphabet inside an otherwise valid secret); (d) with the correct key file made writable by group or other; (e) with the correct key file and an empty keyring (a new, empty keyring store, as if the keyring were lost or the server pointed at the wrong one); (f) with the keyring of a second deployment (another org ID) and that deployment's own key file, in place of D1's keyring and key file. Expected: in every run the server serves no request: it opens no listener, or answers every route with an error and no item data; its output names the key file path or the check that failed, and Grep(its output, the contents of both key files and their base64url and hex forms, and the local KEK and KEK ID derived from each per REQ-CRYPT-119 in hex, base64 and base64url) passes; in (e) the keyring still holds no org key afterwards and no sealed row of the item store has changed; in (f) no row of either keyring and no sealed row of the item store has changed, and no write was accepted. After a restart with the correct key file and keyring, every fixture item is readable exactly as before by the same contexts.

**TC-CRYPT-027. No signing private key in plaintext at rest.** Checks REQ-CRYPT-123, 031, REQ-SEC-007.
Action: after the fixture session, including one signing key rotation (REQ-SEC-067), take a logical dump and a physical copy of the item store, the keyring, the search projection and the read log store. Search each, as bytes and in hex and base64 (at each of the three byte alignments), for these patterns of a private key: a JSON object that has both a `kty` and a `d` member (a JWK private key); the PEM labels `PRIVATE KEY` and `EC PRIVATE KEY`; the DER prefix of a PKCS#8 P-256 private key `020100301306072a8648ce3d020106082a8648ce3d030107` and of a PKCS#8 Ed25519 private key `020100300506032b6570`; and the curve parameters of a SEC1 P-256 private key `a00a06082a8648ce3d030107`. Also search the server's logs and the database server's logs for the same patterns. Expected: no pattern matches.
Limits of this case: the JWK pattern is reliable only on logical dumps and logs, because a physical copy stores JSON columns in a binary form; a private key stored as a bare 32-byte scalar matches no pattern here, so this case does not detect it.
REQ-CRYPT-123 item 3 (a key that existed at rest in another form is destroyed on upgrade, and tokens it signed get HTTP 401) depends on an earlier release's stored data, which a harness cannot produce for every implementation. It is checked by the server's own tests, not by this case.

**TC-CRYPT-028. A person record that fails to open hides only the display name.** Checks REQ-AUTHZ-043, REQ-PROV-009, REQ-CRYPT-002. Applies to a server that resolves display names (REQ-PROV-009).
Setup: alice's person record holds a display name. The server's documented alert period is P. Action: with storage access, in separate runs: (a) change one byte of the sealed part of alice's person record; (b) replace alice's sealed person record with a copy of bob's. In each run, in `ctx(hana, claude)`, `brain_get` F1 ten times within one period P and `brain_search` for F1's canary; after advancing the clock past P, `brain_get` F1 once more. Then (c), with alice's record intact, make the key provider unreachable beyond the bound of REQ-CRYPT-034 and `brain_get` F1.
Expected: in (a) and (b) every call returns F1 with its title and content, and its `provenance.writer` is exactly `{"id": <alice's handle>, "type": "user"}`: no `display_name` and no `pseudonymised`; bob's display name appears in no response of (b); exactly one integrity alert for alice's record is raised in the first period and one in the next, and none carries content. In (c) the call returns `unavailable` (REQ-AUTHZ-043, REQ-CRYPT-034), not F1 without a display name. A failure on the version itself stays `not_found` (TC-CRYPT-006, 007).
