# Cass (crypto-architect)

# BrainProtocol v0.1: encryption design questions

Status: first draft (BP-9), 2026-11-28. Informative. None is ruled yet. Requirements tagged **[pending Cn]** follow the recommendation here. Order is by importance.

## C1. Operator access at the design partner

Options O1 to O6 are in `operator-access.md` section 2.
**Recommendation:** O2 plus O3: KEK in the design partner's own Azure Key Vault, brain limited to wrap and unwrap, no standing access, break-glass with their approval. Offer O6 (their infrastructure, we operate) if they want the backups and hosts too. Fallback O1 plus O3 with written disclosure. Needs the design partner's agreement and one key plus one role assignment on their side.

## C2. Erasure bound (keyring backup retention)

| Bound | Effect |
|---|---|
| 7 days | Erasure reaches backups fast. A keyring problem found after a week means private items are lost. |
| **30 days** | Fits a one-month response period for erasure requests. Reasonable recovery window. |
| 90 days | Safer recovery; erased data stays recoverable by a key holder for three months. |

**Recommendation:** 30 days default, configurable down, never above 90. Confirm with the design partner's data protection officer that "unreadable in every backup within 30 days" meets their policy.

## C3. Three-store layout with a search projection that is never backed up

**Recommendation:** accept (BP-CRYPT-010 to 012). Cost: a restore needs a rebuild before search works (re-embedding is not needed, because sealed embeddings are kept; only the index is rebuilt). Alternative: back up the projection under the same backup key; simpler restores, but plaintext index terms of erased private items then live in backups until the backups expire, and crypto-shredding does not reach them.

## C4. Key provider outage

| Option | Effect |
|---|---|
| **Deny after 15 minutes** | Customer revocation takes effect within 15 minutes; a vault outage is a brain outage after 15 minutes. |
| Serve until restart | Survives vault outages; revocation only bites at the next restart, which the operator controls. Weakens O2. |
| Deny at once | Strictest; any blip is an outage. |

**Recommendation:** deny after 15 minutes (BP-CRYPT-034), matching decision #14.

## C5. Recovery escrow

**Recommendation:** yes. Seal the org key to an offline recovery public key the customer holds (BP-CRYPT-038). Without it, losing or purging the KEK loses all data. Escrow does not cover person keys, so erasure stays effective. Alternative: no escrow, if the customer wants the KEK to be the only way in.

## C6. Read audit

**Recommendation:** keep a content-free per-request record of which item IDs were decrypted for which request context (BP-CRYPT-073), retained 90 days. It makes key use attributable and helps detect misuse through the normal request path. Cost: write volume; it is itself personal data about reading habits, so it is keyed by handle, excluded from projection, and deleted on erasure. Alternative: log only key lifecycle events and writes.

## C7. TC-CRYPT cases in the release gate

**Recommendation:** TC-CRYPT-004, 005, 006, 011 and 012 join the v0.1 release gate (decision #12), because each catches a leakage or a failed erasure. The rest are conformance cases for the storage profile, not gate cases.
