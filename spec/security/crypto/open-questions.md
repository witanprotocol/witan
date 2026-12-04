# Cass (crypto-architect)

# Witan Protocol v0.1: encryption design questions

Status: draft 3, 2026-11-28. Informative. Resolved questions keep their number and record the ruling. Open questions are ordered by importance.

## Resolved

| # | Question | Ruling | Where applied |
|---|---|---|---|
| C1 | Operator access for deployments we operate | Resolved 2026-11-28: the KEK is either provided and managed by us (the simple default) or brought by the customer; bring your own key is offered but never blocks onboarding. Rationale: a customer-held key must not be a barrier to starting, and both modes log every key use and allow no standing human access to data. | `operator-access.md` sections 3 to 5, REQ-CRYPT-039, 090 to 109 |
| C2 | Erasure bound (keyring backup retention) | Resolved 2026-11-28: keyring backups kept at most 30 days. Rationale: erasure then reaches every backup within 30 days, a common response period; a customer's data protection officer confirms it meets their policy. Refined by C10. | REQ-CRYPT-061 |
| C3 | Three stores, search projection never backed up | Resolved 2026-11-28: accepted; the projection is rebuilt after a restore. Rationale: plaintext index terms of erased items never reach a backup. | REQ-CRYPT-010 to 012 |
| C4 | Key provider outage | Resolved 2026-11-28: all reads are denied 15 minutes after the key provider becomes unreachable. Rationale: a revoked key takes effect within the same bound as group removal, and uncertain state denies. | REQ-CRYPT-034, TC-CRYPT-008 |
| C5 | Recovery escrow | Resolved 2026-11-28: the org key is also sealed to an offline recovery key, held by the customer with bring your own key and by us with a provided key. Rationale: losing the KEK must not lose all shared knowledge, while person keys stay shreddable. | REQ-CRYPT-038, 104 |
| C6 | Read audit | Resolved 2026-11-28: a content-free read audit (item IDs decrypted per request) is kept 90 days. Rationale: every data key use becomes attributable to a request without storing content. | REQ-CRYPT-073, 074, TC-CRYPT-023 |
| C7 | TC-CRYPT cases in the release gate | Resolved 2026-11-28: TC-CRYPT-004, 005, 006, 011 and 012 join the v0.1 release gate. Rationale: each catches a leakage or a failed erasure. Extended 2026-12-04 (BP-27, ruled by the coordinator under the project owner's delegation): TC-CRYPT-013 with all its runs and `spec/audit-log.md` TC-AUD-001 join the gate. Rationale: the factor notices, the system reject of REQ-WRT-041 and section 1.3 items 8 and 10 of `key-management.md` count on the audit log as their only evidence, and a broken chain or an effect without its record goes unnoticed in normal use. | `conformance-cases.md`, `spec/audit-log.md` |
| C8 | Break-glass in provider-managed mode: notify or approve | Resolved 2026-11-28: notify the customer by default; approval per event is offered at onboarding. Break-glass sessions last at most 4 hours; a provider-managed KEK is disabled within 4 hours of a written request; key service logs are kept 12 months. Rationale: we can act in an incident without waiting, the customer sees every session, and a customer who wants a veto can have one. | REQ-CRYPT-097, 103, 105, 095 |
| C9 | How our key service is unsealed | Resolved 2026-11-28: auto-unseal through an HSM or cloud key management service in our own account, recovery shares with a threshold of 2 held by different named people, at least 3 nodes. Rationale: restarts stay unattended so a key service restart is not a brain outage, the quorum still guards root tokens, and the cloud dependency is our key service's only, never the product's. | REQ-CRYPT-101 items 3 to 6, 104 |
| C10 | Erasure bound: one cap for all, or only where we operate | Resolved 2026-11-28: 30 days is a hard cap in deployments we operate; self-managed deployments default to 30 days and may raise it to 90. Rationale: our customers get one firm promise, while a self-hoster with its own backup policy can trade erasure speed for lower risk of losing private items, and every erasure confirmation states the bound in force. | REQ-CRYPT-061, 057, TC-CRYPT-025 |
| C11 | Disabling a provider-managed KEK on request: SHOULD or MUST | Resolved 2026-11-28: MUST; we disable the KEK within 4 hours of the customer's written request. Rationale: it is our own commitment, and in provider-managed mode the customer has no other way to stop the service. | REQ-CRYPT-105 |
| (K1) | How pseudonyms are made | Resolved 2026-11-28: one random person handle from day one; erasure rewrites no record. Rationale: a new pseudonym at erasure adds nothing, because item IDs and old backups already link the records. | REQ-CRYPT-050, 051 |

## Open

- **C12. Audit export with opened details in a deployment we operate.** Deferred to the hosted profile; it does not block version 0.1. Proposal (security model owner, BP-27 review): in a deployment operated by a provider, the export of `spec/audit-log.md` REQ-AUD-050 opens details only on an explicit option, and each such export appends an `audit.export` record (`provider_staff`, the `seq` range, `request_ref`), so that the customer's audit log shows it. Until then, REQ-AUD-050 makes running the export in a deployment we operate a break-glass session (`operator-access.md` REQ-CRYPT-092, REQ-CRYPT-097).

## Corrections made in draft 2 after checking primary sources (for the record)

- **Org key cryptoperiod shortened from 2 years to 12 months.** The org key is a key-derivation key; NIST SP 800-57 Part 1 Rev. 5, Table 1 row 9 ("Symmetric Master Key/Key Derivation Key") suggests about 1 year. The first draft cited 2 years from a secondary summary.
- **One purpose per key.** The first draft used the org key both to derive subkeys and to wrap person keys, and the person key both to wrap item keys and to encrypt the person record (SP 800-57 Part 1 Rev. 5 section 5.2 asks for one purpose per key). Each now uses HKDF subkeys; destroying the person key still destroys both subkeys.
- **Item data keys re-encrypted after 5 years** (REQ-CRYPT-046), following Table 1 row 6 (up to 2 years of encryption use plus 3 years of decryption use).
- **Azure role name confirmed:** "Key Vault Crypto Service Encryption User", ID e147488a-f6f5-4113-8e2d-b22465e65bf6, "Read metadata of keys and perform wrap/unwrap operations" (Microsoft Learn, Azure Key Vault RBAC guide).
- **Vault transit export flags** can be switched on later through the key's `config` path and never off again, so REQ-CRYPT-102 denies that path to every standing identity.
