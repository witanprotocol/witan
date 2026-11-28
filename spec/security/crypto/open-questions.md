# Cass (crypto-architect)

# Witan Protocol v0.1: encryption design questions

Status: draft 2, 2026-11-28. Informative. Resolved questions keep their number and record the ruling. Open questions are ordered by importance.

## Resolved

| # | Question | Ruling | Where applied |
|---|---|---|---|
| C1 | Operator access for deployments we operate | Resolved 2026-11-28: the KEK is either provided and managed by us (the simple default) or brought by the customer; bring your own key is offered but never blocks onboarding. Rationale: a customer-held key must not be a barrier to starting, and both modes log every key use and allow no standing human access to data. | `operator-access.md` sections 3 to 5, REQ-CRYPT-039, 090 to 109 |
| C2 | Erasure bound (keyring backup retention) | Resolved 2026-11-28: keyring backups kept at most 30 days. Rationale: erasure then reaches every backup within 30 days, a common response period; a customer's data protection officer confirms it meets their policy. | REQ-CRYPT-061 |
| C3 | Three stores, search projection never backed up | Resolved 2026-11-28: accepted; the projection is rebuilt after a restore. Rationale: plaintext index terms of erased items never reach a backup. | REQ-CRYPT-010 to 012 |
| C4 | Key provider outage | Resolved 2026-11-28: all reads are denied 15 minutes after the key provider becomes unreachable. Rationale: a revoked key takes effect within the same bound as group removal, and uncertain state denies. | REQ-CRYPT-034, TC-CRYPT-008 |
| C5 | Recovery escrow | Resolved 2026-11-28: the org key is also sealed to an offline recovery key, held by the customer with bring your own key and by us with a provided key. Rationale: losing the KEK must not lose all shared knowledge, while person keys stay shreddable. | REQ-CRYPT-038, 104 |
| C6 | Read audit | Resolved 2026-11-28: a content-free read audit (item IDs decrypted per request) is kept 90 days. Rationale: every data key use becomes attributable to a request without storing content. | REQ-CRYPT-073, 074, TC-CRYPT-023 |
| C7 | TC-CRYPT cases in the release gate | Resolved 2026-11-28: TC-CRYPT-004, 005, 006, 011 and 012 join the v0.1 release gate. Rationale: each catches a leakage or a failed erasure. | `conformance-cases.md` |
| (K1) | How pseudonyms are made | Resolved 2026-11-28: one random person handle from day one; erasure rewrites no record. Rationale: a new pseudonym at erasure adds nothing, because item IDs and old backups already link the records. | REQ-CRYPT-050, 051 |

## Open

### C8. Break-glass in provider-managed mode: notify or approve

In bring-your-own-key mode the customer approves each break-glass session (REQ-CRYPT-097 item 4). In provider-managed mode the draft says we notify the customer before the session, or within 24 hours during an ongoing incident.

| Option | Effect |
|---|---|
| **Notify (draft)** | We can act in an incident without waiting for the customer. The customer learns of every session, but cannot stop one in advance. |
| Approve per event | Same guarantee as bring your own key. A customer who cannot be reached delays incident response. |
| Customer chooses at onboarding | Most flexible; two procedures to run and test. |

**Recommendation:** notify by default, with approval per event available on request at onboarding. Also confirm the default numbers in the draft: break-glass sessions at most 4 hours (REQ-CRYPT-097), disabling a provider-managed KEK within 4 hours of a written request (REQ-CRYPT-105), and key service logs kept at least 12 months (REQ-CRYPT-103).

### C9. How our key service is unsealed

REQ-CRYPT-101 requires our key service (Vault or OpenBao) to need a quorum of at least 2 people to open its seal or to create a root token.

| Option | Security | Cost |
|---|---|---|
| Shamir unseal shares only | No dependency on any other service; the strongest separation. | Every key service restart needs 2 people online before any brain can unwrap; with the 15-minute bound (REQ-CRYPT-034), a key service restart becomes a brain outage until they are. |
| **Auto-unseal through an HSM or a cloud key management service in our own account, with recovery shares (threshold 2) for root token generation** | Restarts are unattended; the quorum still guards export, configuration and root tokens. Adds trust in the HSM or cloud provider for the unseal key. | Low. A cloud dependency for our key service only, never for the product (the brain still talks only to Vault or OpenBao). |

**Recommendation:** auto-unseal with recovery shares, run highly available (at least 3 nodes), so the product stays cloud independent while our operations stay practical.

### C10. Is 30 days a cap for every deployment, or only for those we operate?

The 30-day bound was resolved on 2026-11-28 (C2 above). The draft makes 30 days a cap for every conforming server (REQ-CRYPT-061). A self-hosting organisation with its own backup policy may want longer keyring backups to lower the risk of losing private items.

**Recommendation:** keep 30 days as the cap for deployments we operate and as the default everywhere; let a self-managed deployment raise it up to 90 days, with the erasure confirmation (REQ-CRYPT-057) stating the configured bound. If the user prefers one rule for all, keep the draft.

## Corrections made in this draft after checking primary sources (for the record)

- **Org key cryptoperiod shortened from 2 years to 12 months.** The org key is a key-derivation key; NIST SP 800-57 Part 1 Rev. 5, Table 1 row 9 ("Symmetric Master Key/Key Derivation Key") suggests about 1 year. The first draft cited 2 years from a secondary summary.
- **One purpose per key.** The first draft used the org key both to derive subkeys and to wrap person keys, and the person key both to wrap item keys and to encrypt the person record (SP 800-57 Part 1 Rev. 5 section 5.2 asks for one purpose per key). Each now uses HKDF subkeys; destroying the person key still destroys both subkeys.
- **Item data keys re-encrypted after 5 years** (REQ-CRYPT-046), following Table 1 row 6 (up to 2 years of encryption use plus 3 years of decryption use).
- **Azure role name confirmed:** "Key Vault Crypto Service Encryption User", ID e147488a-f6f5-4113-8e2d-b22465e65bf6, "Read metadata of keys and perform wrap/unwrap operations" (Microsoft Learn, Azure Key Vault RBAC guide).
- **Vault transit export flags** can be switched on later through the key's `config` path and never off again, so REQ-CRYPT-102 denies that path to every standing identity.
