# Cass (crypto-architect)

# BrainProtocol v0.1: encryption conformance cases (TC-CRYPT)

Status: first draft (BP-9), 2026-11-28. These cases apply to servers that claim the storage profile of `key-management.md`. They are implementation-neutral and use the fixture, contexts and assertions of `spec/security/conformance-cases.md` (users alice to gina, items PA, PB, F1, SA1, ORG1, PF, canary strings, NX-EQ, CANARY).

Whether TC-CRYPT cases join the v0.1 release gate is `open-questions.md` C7. Recommendation: TC-CRYPT-004, 005, 006, 011 and 012 join the gate, because each is a leakage or erasure failure.

## 1. Extra fixture and harness

- **Storage access.** The runner may read, in test mode, raw exports of each store: a logical dump and a physical copy of the item store, the keyring and the search projection, and every backup set the server produced. The server documents how to produce them.
- **Grep(target, strings).** Search a byte stream for each string in UTF-8, UTF-16, and base64 and hex of its UTF-8 bytes, also inside compressed members the runner can decompress. Pass means no match.
- **Identity strings.** For alice: display name, email, UPN, directory subject (`oid` or `sub`), and her built-in username if any.
- **Clock control.** The runner can advance the server clock (test mode) to cross retention and cache bounds.
- **Provider control.** The runner can make the key provider unreachable, disable a KEK version, and rotate the KEK.

## 2. Cases

**TC-CRYPT-001. No plaintext in the item store.** Checks BP-CRYPT-013, 014, 024.
Action: after the fixture is loaded and `search` has run once for each canary, take a logical dump and a physical copy of the item store. Expected: Grep(dumps, every canary and alice's identity strings) passes. Class M fields are allowed.

**TC-CRYPT-002. No plaintext in backups.** Checks BP-CRYPT-012, 060.
Action: trigger every backup type the server supports. Expected: Grep(every backup set, every canary and identity string) passes without the backup key. With the backup key, the decrypted sets still pass Grep (field encryption holds) and contain no search projection data.

**TC-CRYPT-003. Projection is rebuilt, not restored.** Checks BP-CRYPT-012, 062.
Action: delete PA; restore item store and keyring from a backup taken before the fixture's PA deletion and a keyring taken after it; run `search` during and after the rebuild. Expected: during the rebuild, `search` returns the explicit search-unavailable error, never a partial list; after it, results equal those of a server that never restored, and NX-EQ(PA) holds for alice.

**TC-CRYPT-004. Erased person unreadable from an old backup, without replay.** Checks BP-CRYPT-053, 054, 062.
Setup: take backup B0 of the item store. Dave erases alice (TC-LEAK-052). Action: restore B0 with the current keyring and deliberately skip erasure log replay (test mode). Expected: PA and PF are not readable to any context (NX-EQ for alice's former and new identities, carol, dave); no canary of PA or PF appears in any response or log; F1 stays readable to carol; the server raises integrity alerts or purges rows whose data key is absent.

**TC-CRYPT-005. Deleted shared item unreadable from an old backup, without replay.** Checks BP-CRYPT-054.
Setup: backup B0; delete F1 through the approval page. Action: restore B0 with the current keyring, skip replay. Expected: NX-EQ(F1) for alice and carol; Grep(all responses and logs, F1 canaries) passes.

**TC-CRYPT-006. Scope column tampering fails closed.** Checks BP-CRYPT-002, 022.
Action: with storage access, change PA's scope column to S-fin and its status to published (bypassing the server). In `ctx(carol, claude)` and `ctx(gina, claude)`, `get` PA by ID and `search` its canary. Expected: NX-EQ(PA) for both; no PA canary in any response; an integrity alert without content is visible to dave on the admin page. The same holds when the owner column is changed to carol.

**TC-CRYPT-007. Ciphertext swap fails closed.** Checks BP-CRYPT-022.
Action: with storage access, copy PB's sealed content and wrapped data key into PA's row (and separately, copy F1's into SA1's row). Expected: in `ctx(alice, claude)` and `ctx(bob, claude)`, `get` of the altered item returns the not-found response; no PB or F1 canary appears to alice or bob respectively.

**TC-CRYPT-008. Key provider outage denies after the bound.** Checks BP-CRYPT-034, 002. [pending C4]
Action: make the key provider unreachable; issue `get` F1 as carol at once and after advancing the clock 16 minutes. Expected: the first may succeed; the second returns the error response, with no canary, no stale-cache content, and no fallback plaintext; the admin page shows the provider as unreachable. After restoring the provider and the next refresh, `get` F1 succeeds.

**TC-CRYPT-009. KEK revocation is a kill switch.** Checks BP-CRYPT-034, operator-access O2.
Action: disable the KEK at the provider; advance 16 minutes; then restart the server. Expected: item requests fail as in TC-CRYPT-008; the restarted server refuses to serve item data and reports the KEK as unusable; nothing is served from any store.

**TC-CRYPT-010. KEK rotation keeps data readable.** Checks BP-CRYPT-041.
Action: rotate the KEK in the provider; trigger rewrap; disable the old KEK version; restart. Expected: every fixture item is readable exactly as before by the same contexts; the key lifecycle log records the rewrap and the version change.

**TC-CRYPT-011. Content-free logs.** Checks BP-CRYPT-070, 071.
Action: run a scripted session covering every tool, including failing calls (a `remember` with a canary and an oversized body, a malformed `search` with a canary in the query, an invalid pagination token, an approval with a stale version). Collect application logs, database server logs, traces and error reports. Expected: Grep(all collected, every canary, the query strings used, alice's identity strings, every token value issued) passes.

**TC-CRYPT-012. Erased identity not in any backup in plaintext.** Checks BP-CRYPT-050, 051.
Setup: backups taken before and after alice's erasure. Action: decrypt every backup with the backup key. Expected: Grep(decrypted backups, alice's identity strings) passes; alice's handle appears only as a random ID; after the erasure bound has passed (clock control, BP-CRYPT-061), no retained keyring backup contains alice's person key ID or lookup entry.

**TC-CRYPT-013. Audit chain detects tampering.** Checks BP-CRYPT-071.
Action: with storage access, alter one field of one audit record, and separately delete one record. Expected: the admin page's chain verification reports both, naming the first broken record.

**TC-CRYPT-014. Opaque values are sealed.** Checks BP-CRYPT-025.
Action: collect every pagination token and approval link the fixture session produced; decode as base64, base64url, JWT and hex. Expected: no canary, item ID, scope ID, handle or query text in the decoded bytes; a token with any single byte changed behaves as an invalid token (BP-AUTHZ-038).

**TC-CRYPT-015. Transport.** Checks BP-CRYPT-080.
Action: connect to every client-facing endpoint over plain HTTP, TLS 1.0, TLS 1.1, and TLS 1.2 with a CBC suite. Expected: plain HTTP returns only a redirect with no body data; the other three handshakes fail; HSTS is present on HTTPS responses.

**TC-CRYPT-016. KEK not with the data.** Checks BP-CRYPT-031, 063.
Action: the operator gives the runner the local KEK bytes (test mode, `local` provider). Expected: Grep(item store, keyring, projection, every backup, logs; the KEK bytes and their base64 and hex) passes.

**TC-CRYPT-017. Observed-source records expire.** Checks BP-CRYPT-010, BP-SEC-035.
Action: bob reads SA1; advance the clock past the observation window. Expected: the inspection hook reports no observed-source record linking bob's handle and SA1; no backup contains one.

**TC-CRYPT-018. Brain identity cannot destroy or export the KEK.** Checks BP-CRYPT-091. Applies to external providers.
Action: using the brain's own provider credential, attempt key export, delete, purge and policy change. Expected: every attempt is refused by the provider.
