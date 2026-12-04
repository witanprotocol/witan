# Cass (crypto-architect)

# Witan Protocol v0.1: operator access and key ownership

Status: draft 4, 2026-11-30. Draft 3 applied the break-glass and key service rulings (`open-questions.md` C8 and C9). Draft 4 adds the disable of a revoked provider-held signing key (REQ-CRYPT-116) and the residual risk when no customer contact answers a key-compromise report. Revised 2026-12-04 (slice 2b): REQ-CRYPT-110 states that we never bind an authenticator. Sections 1 to 3 informative; sections 4 and 5 normative for deployments we operate. Requirement IDs `REQ-CRYPT-nnn` continue `key-management.md`.

## 1. The question

When we operate a customer's deployment, "can the operator read the data?" is a v0.1 question. The operator is us and whoever hosts our infrastructure (actor T9 in `threat-model.md`). Two constraints are fixed: server-side keyword and vector search must work, and stock MCP clients must work unchanged. Both mean the server must see plaintext while it serves a request. No option below makes a running, operator-controlled server unable to read data; they differ in how much an operator can do silently, offline, or after the customer says stop.

## 2. Options

| | Option | What the operator can still do | Search and stock clients | Cost and operations | Cloud independence |
|---|---|---|---|---|---|
| O1 | **Provider-managed key.** KEK in a key service we run for this customer alone, non-exportable, separate from the brain's hosts (section 5). | Read live data through the running process. Offline (disks, dumps, backups), only by also using our key service, which needs a two-person break-glass that is logged and disclosed to the customer. The customer cannot revoke the key on their own; they rely on us and on the contract. | Unaffected | Lowest. One key service we run for all customers, one key per customer. | Yes |
| O2 | **Bring your own key.** KEK in the customer's own key service (for example Azure Key Vault in their tenant, or their Vault or OpenBao). The brain's identity may only read key metadata, wrap and unwrap. | Read live data through the running process (memory, debugger, modified image). Cannot read disks, dumps or backups without the customer's key service. Every unwrap appears in the customer's log. The customer can disable the key and stop the service within about 15 minutes (REQ-CRYPT-034). | Unaffected | Low. Customer creates a key and one role assignment; we federate an identity. A few unwrap calls per hour. An outage of the customer's key service takes the brain down after 15 minutes. | Yes: the provider interface is pluggable and the key service is the customer's choice, not a dependency of the server. |
| O3 | **Operating controls**, added to O1 or O2. No standing human access to production data stores or containers; break-glass only by two named engineers, time-boxed, logged, disclosed to the customer (and approved by them under O2); signed images with a deployment log the customer can read; content-free logs (REQ-CRYPT-070). | As O1 or O2, but every path to live data needs an action the customer sees: a deployment or a break-glass session. A determined insider can still hide changes in a signed release. | Unaffected | Moderate: process, tooling for just-in-time access, release discipline. | Yes |
| O4 | **Confidential computing with attested key release.** Brain and database run in AMD SEV-SNP or Intel TDX confidential VMs or confidential containers; the KEK is released only to a guest whose attestation matches measurements the customer approved (Azure Key Vault Secure Key Release with Microsoft Azure Attestation, or a cloud-neutral key broker such as Confidential Containers Trustee). | Host and hypervisor access no longer reveal memory. The operator still builds the image: unless the customer reviews and approves each measurement, a backdoored release is attested like a good one. Side-channel research on SEV and TDX is active. | Unaffected in principle; the local embedding model runs inside the guest on CPU. | High: confidential VM sizes cost more, attestation and measurement pinning for every release, debugging without shell access, database in the enclave too. | Partly. SEV-SNP and TDX exist across major clouds, but key release services are cloud-specific (Azure SKR only trusts Azure Attestation); the neutral broker path is less mature. |
| O5 | **End-to-end encryption.** Clients encrypt; the server never holds keys. | Nothing from content, but the server cannot index. | **Breaks both constraints.** Server-side search is impossible without searchable or homomorphic schemes that are not vetted for this use; stock MCP clients cannot hold keys or decrypt; content still reaches the model provider in plaintext. | High, and needs custom clients. | Yes |
| O6 | **Customer-owned infrastructure, we operate.** Containers run in the customer's own cloud subscription or data centre; we have delegated, revocable admin access. Combine with O2 and O3. | As O2 with O3, but the customer also owns the hosts, disks, backups and network, and can see or cut our access at the infrastructure layer. | Unaffected | Moderate: per-customer infrastructure, access through their tenant. | Yes |

## 3. Recommendation

**Deployments we operate, v0.1: O1 with O3 by default; O2 with O3 on request.** A provider-managed key is the simple default and never blocks onboarding; a customer who wants to hold the key brings their own, at onboarding or later, without data migration (REQ-CRYPT-107). Both modes log every key use and allow no standing human access to data. We state plainly in both modes that while the service runs, we could read data if we chose to, and that the controls make doing so visible, not impossible. The difference the customer buys with their own key: disks, dumps and backups in our custody are unreadable without their key service, every key release is in their own log, and they can stop the service on their own by disabling the key.

If a customer wants to own the infrastructure as well, offer O6 with O2 and O3. It is the only option that also gives them the backups and hosts.

**Later multi-tenant hosted service:** per-tenant org keys (already in the hierarchy, REQ-PRIN-001), a provider-managed KEK per tenant by default (O1 with O3 at the platform level), bring your own key per tenant as an enterprise option (O2), separate search projections per tenant (no shared index), and O4 evaluated as a premium tier once attested key release works through a cloud-neutral broker. O5 is not offered for the brain; a narrow client-side-encrypted item type could be considered later for a custom app, outside search.

Things a customer should know about O2 with Azure Key Vault:
- Disabling the key stops the brain within about 15 minutes; deleting it is a soft delete that stays recoverable for the vault's retention period (7 to 90 days) and, with purge protection, cannot be purged before then. A soft-deleted KEK is still the kill switch, because the brain cannot use it.
- If the key is purged and the customer has lost the recovery escrow key (REQ-CRYPT-038), all data is lost. That is the intended effect of a customer-side shred, and should be a deliberate act.
- An outage of their key service beyond 15 minutes is a brain outage (REQ-CRYPT-034).

## 4. Requirements for deployments we operate (both modes)

**REQ-CRYPT-090.** A deployment we operate MUST use an external key provider (not `local`), in provider-managed mode (section 5.1) or bring-your-own-key mode (section 5.2).

**REQ-CRYPT-091.** The brain's identity at the key provider MUST be limited to key metadata read, wrap and unwrap of its own deployment's KEK, and, where the brain token signing key is held in the provider, to the signing key operations of `key-management.md` REQ-CRYPT-113 item 1 on its own signing key. It MUST NOT be able to export, back up, delete, purge, change the configuration or policy of, or create keys. In Azure Key Vault this is the built-in role "Key Vault Crypto Service Encryption User" assigned on the key or the vault.

**REQ-CRYPT-092.** No engineer MAY have standing interactive access to the production item store, keyring, projection, application containers or their volumes, or administrative access to the KEK. Access MUST be through the break-glass procedure of REQ-CRYPT-097.

**REQ-CRYPT-093.** Production images MUST be built by CI from a tagged commit, signed, and verified at deploy time. The deployment log (who, when, which image digest) MUST be available to the customer.

**REQ-CRYPT-094.** The admin role inside the brain gives no read access to items (REQ-PRIN-018). Operator support tasks MUST be possible without reading item content; any task that needs content MUST go through the customer's own admin or a break-glass session under REQ-CRYPT-097.

**REQ-CRYPT-095.** Before the deployment holds any customer data, the customer MUST be told in writing: the key ownership mode (REQ-CRYPT-039) and which option of section 2 applies, using its "what the operator can still do" column; who holds the KEK and who holds the recovery escrow key; the break-glass procedure, including whether the customer approves or is only notified; the erasure bound (REQ-CRYPT-061); how to switch mode (REQ-CRYPT-107); and what happens to keys at the end of the contract (REQ-CRYPT-109). The customer MUST be told again in writing before any change to these.

**REQ-CRYPT-096.** A multi-tenant deployment MUST use a separate org key and a separate KEK per tenant, MUST bind the org ID in every AAD (REQ-CRYPT-022), and MUST NOT share a search projection index structure between tenants.

**REQ-CRYPT-097.** Break-glass (both modes). Any session that gives a person access to production data stores, application containers or their volumes, or to KEK administration, MUST:
1. be requested by one named engineer and approved by a different named engineer (two-person rule);
2. be time-boxed to at most 4 hours and expire automatically;
3. be recorded (who, when, why, which systems, session log) in a log the requester and approver cannot rewrite;
4. be disclosed to the customer in writing with the reason, as follows:
   - in bring-your-own-key and O6 deployments, approved by the customer per event before it starts;
   - in provider-managed deployments, by default notified to the customer before it starts, or within 24 hours of its start when an ongoing incident leaves no time. We MUST offer the customer, at onboarding, approval per event instead of notification; a customer who chooses it gets the same rule as bring your own key. The customer's choice MUST be recorded in the written disclosure of REQ-CRYPT-095, and MAY be changed later in writing;
   - in every mode, whatever the customer chose above, a session in which we set or change an account's password, bind or remove an authenticator, change an account's contact or recovery address, roles or group membership, create a user, or issue a session, device token or access token, approved by the customer in writing per event before it starts (REQ-CRYPT-110). Notification after the fact is too late for an account takeover.

Informative: under approval per event, a customer who cannot be reached delays every break-glass session. Incident actions that need no access to data, keys or containers (for example stopping the brain or cutting its network access) stay available without approval. Under notification, the customer learns of every session but cannot stop one in advance; the log of item 3, the key service log (REQ-CRYPT-103) and the 4-hour limit of item 2 are what bound it.

**REQ-CRYPT-110.** In a deployment we operate, re-enabling password sign-in for an account (REQ-SEC-062 item 4) MUST be done only on a request from a customer contact named in the written disclosure of REQ-CRYPT-095 and verified outside the brain, MUST NOT be started by us without such a request, and MUST use a tool that can do nothing but clear the disable for the named account. It MUST NOT be done through a shell or exec session on the brain's hosts, containers or volumes; such a session is break-glass (REQ-CRYPT-097). The tool MUST record each use, with the engineer's identity and the request reference, in our operations log and in the org's audit log. Any action by us that sets or changes an account's password, removes an authenticator (binding one is never allowed, REQ-SEC-076 item 1), changes an account's contact or recovery address, roles or group membership, creates a user, or issues a session, device token or access token MUST have the customer's written approval per event before it starts, in every key ownership mode.

Informative: clearing the disable touches no item, key, keyring or KEK, so the tool of REQ-CRYPT-110 is not break-glass and needs no entry under REQ-CRYPT-103. It runs on an authenticated operator channel (for example a signed CI job or an internal endpoint on a management network), never on the brain's public listener. Hosted onboarding should steer each org towards a second admin and a passkey on every admin, so that this tool is rarely needed.

**REQ-CRYPT-116.** Disabling a revoked signing key in provider-managed mode. Where the brain token signing key is held in our key service, we are the key holder of `key-management.md` REQ-CRYPT-113 item 3. Under REQ-SEC-067 item 1, we MUST NOT revoke, rotate or disable a signing key or version on our own initiative. We MUST disable a version only when:
1. the customer's admin has revoked it on the admin page; the revocation record (REQ-CRYPT-114) in the org's audit log is then the customer's request for this one version; or
2. a customer contact named in the written disclosure of REQ-CRYPT-095 has approved it in writing for this event, before the disable starts.
We MUST complete the disable within 4 hours of the revocation or approval. It MUST be done with a tool that can do nothing but disable the named version of that deployment's signing key, never through a shell or exec session on our key service or the brain's hosts (such a session is break-glass, REQ-CRYPT-097). The tool MUST record each use, with the engineer's identity and the revocation or approval reference, in our operations log and in the org's audit log; that record is the match REQ-CRYPT-103 requires. A disable touches no item, KEK, org key or keyring entry, so it is not a break-glass session.

Informative, residual risk when no customer contact answers. Suppose we find evidence on our side that a signing key of a provider-managed deployment is compromised (for example a leaked brain provider credential, or our own monitoring of the key service log). REQ-SEC-067 item 1 leaves the revocation to the customer: their admin revokes, or a named contact approves our revocation per event. If none of them can be reached, tokens forged with the compromised key keep verifying at the MCP endpoint until a contact answers or an admin acts, for as long as that takes. The 15-minute token lifetime (REQ-SEC-008) does not bound this, because the attacker can mint new tokens. Incident actions that touch no data, key or container (for example stopping the brain or cutting its network access, REQ-CRYPT-097 informative) stay available without approval and stop the forged tokens being used, at the cost of a full outage for the customer. Two ways to narrow this window within the ruling, for the user to weigh later, not requirements of this draft: the written disclosure of REQ-CRYPT-095 names at least two contacts and an urgent approval channel; and hosted onboarding prompts each org's admin to revoke at once when we report a suspected compromise.

## 5. Key ownership modes

### 5.1 Provider-managed key

**REQ-CRYPT-100.** Provider-managed is the default mode for deployments we operate. Bring your own key MUST be offered and MUST NOT be a precondition for onboarding.

**REQ-CRYPT-101.** Where our KEK lives. In provider-managed mode the KEK MUST live in a key service we run (the reference setup is Vault or OpenBao transit with key type `aes256-gcm96`; an HSM through PKCS#11 is also acceptable) that:
1. runs on hosts, under cloud accounts and with administrative credentials separate from those that run the brain, its stores and its backups, so that no single compromised host, account or credential gives both the KEK and the data;
2. holds one KEK per customer deployment, never shared between customers, and limits each brain identity by policy to its own KEK;
3. is auto-unsealed through an HSM or a cloud key management service in an account we own, separate from the accounts of item 1, and is initialised with recovery key shares with a threshold of at least 2, held by different named people. The recovery quorum MUST be required for generating a root token (REQ-CRYPT-102) and for rekeying the recovery shares;
4. protects the unseal key: it MUST be non-exportable, usable only by the identities of the key service nodes, logged on every use by the HSM or cloud service, and protected against deletion (deletion locked for every standing identity, and where the service offers a waiting period before deletion, the longest one offered);
5. keeps its storage snapshots and backups out of reach of every identity that can use the unseal key, and the unseal key out of reach of every identity that can read those snapshots;
6. runs highly available with at least 3 voting nodes, an odd number, in separate failure domains, so that the restart or loss of one node does not stop wrap and unwrap.
Where an HSM holds the KEK directly, items 3 to 5 apply to the HSM's own administration instead: changes to keys or policy need at least 2 named people, and its backups are kept apart from whoever can activate them.
The product stays cloud independent: the auto-unseal service is a dependency of our key service only, never of the brain, which talks only to Vault or OpenBao (or the HSM) through the provider interface (REQ-CRYPT-035).

Informative, what auto-unseal changes. Restarts are unattended, so a key service restart does not become a brain outage under the 15-minute bound of REQ-CRYPT-034. The price is trust: anyone who can use the unseal key and also holds a copy of the key service's storage can decrypt that copy offline, outside every policy and outside the recovery quorum, and so obtain every customer KEK. Items 4 and 5 exist to keep those two apart; the quorum of item 3 guards root tokens and recovery rekeys, not routine unsealing. Recovery shares cannot unseal the service if the unseal key is unavailable, and if the unseal key is destroyed the key service cannot be recovered even from its backups (HashiCorp Vault seal documentation). Losing it would therefore make every provider-managed KEK unusable; the per-deployment recovery escrow (REQ-CRYPT-104) is what then recovers each org key, which is why it is held offline and separately. HashiCorp recommends 5 nodes for a standard production deployment of integrated storage; 3 nodes tolerate the loss of one.

**REQ-CRYPT-102.** No export. The KEK MUST be created non-exportable (for Vault or OpenBao transit: `exportable` and `allow_plaintext_backup` false; for an HSM: non-extractable). Because transit allows both flags to be switched on later through the key's `config` path and never switched off again, no identity (the brain, CI, or any engineer) MAY hold standing permission on the KEK's `config`, `export`, `backup`, `delete` or policy paths. The initial root token MUST be revoked after setup; any such operation MUST need a new root token generated with the quorum of REQ-CRYPT-101 item 3, which is itself a break-glass event (REQ-CRYPT-097).

**REQ-CRYPT-103.** Logged use. The key service MUST log every operation on the customer's KEK (time, operation, KEK version, calling identity, request ID, success or failure) through an audit device, MUST fail closed if no audit device can write, and MUST ship the log to append-only storage that no single engineer can rewrite, retained at least 12 months. The customer MUST be able to read the log for their KEK, through continuous delivery to their own log workspace or an export at least monthly. Every operation by the brain's identity MUST match an entry in the brain's key lifecycle log (REQ-CRYPT-072), or for a `sign` call, a token issuance audit record (REQ-CRYPT-035). Every operation by any other identity MUST match a break-glass record (REQ-CRYPT-097) or a disable record of REQ-CRYPT-116; an unmatched entry is a security incident and MUST be reported to the customer.

**REQ-CRYPT-104.** Escrow. In provider-managed mode the recovery escrow private key (REQ-CRYPT-038) MUST be held offline by us under two-person control (for example split into shares with a threshold of 2 held by different named custodians), never on networked infrastructure, and MUST NOT be held by a single person who also holds a recovery share of REQ-CRYPT-101 item 3, or who can use the unseal key of REQ-CRYPT-101 item 4.

**REQ-CRYPT-105.** In provider-managed mode the customer MUST be able to ask in writing for their KEK to be disabled, and we MUST disable it within 4 hours of the request. Informative: this is a contractual kill switch, not a technical one; only bring your own key gives the customer a switch that does not depend on us.

### 5.2 Bring your own key

**REQ-CRYPT-106.** In bring-your-own-key mode the KEK MUST live in a key service the customer controls, and the brain's identity MUST hold only the permissions of REQ-CRYPT-091. The customer SHOULD enable purge protection (or the provider's equivalent) and SHOULD route the key service's audit log to their own workspace. The recovery escrow key is the customer's (REQ-CRYPT-038).

### 5.3 Switching mode without data migration

**REQ-CRYPT-107.** A deployment MUST be able to switch from provider-managed to bring your own key without migrating or re-encrypting data. The switch MUST:
1. after the customer grants the brain's identity wrap and unwrap on their KEK, unwrap the org key with our KEK and wrap it with theirs, verify the key-check value (REQ-CRYPT-033) through a fresh unwrap with their KEK, and replace the org key record in one keyring transaction;
2. leave the item store, every wrapped person key, item data key and period key, and the search projection unchanged;
3. re-seal the escrow to the customer's recovery public key, then destroy the escrow blobs sealed to our recovery key and our recovery private key for this deployment;
4. disable our KEK at once, and destroy it after a restore with the customer's KEK has been tested, and no later than the erasure bound (REQ-CRYPT-061), after which no keyring backup wrapped under our KEK is retained;
5. record each step in the key lifecycle log and confirm completion, with dates, to the customer in writing.
The reverse switch, from bring your own key to provider-managed, follows the same steps in the other direction and MUST have the customer's written consent.

**REQ-CRYPT-108.** The switch protects keys at rest from the moment our KEK and escrow are destroyed. It does not undo what an operator could have copied before: anyone who copied the org key or data keys while we held the KEK could still read data from item-store backups. The written confirmation of REQ-CRYPT-107 MUST say so, and MUST offer two optional follow-ups: org key rotation (REQ-CRYPT-042), which closes the path through the old org key but not through copied item data keys; and full re-encryption of every item version under new data keys (REQ-CRYPT-043), which closes both and runs in the background without downtime.

### 5.4 End of contract

**REQ-CRYPT-109.** At the end of a contract, after any data export the customer asked for, the KEK MUST be destroyed (by us in provider-managed mode; we MUST ask the customer to destroy or revoke theirs in bring-your-own-key mode and remove the brain's role assignment), and every escrow blob and recovery key we hold for the deployment MUST be destroyed. From then on every retained backup holds only ciphertext and class M metadata. We MUST confirm the destruction to the customer in writing with dates.

### 5.5 What is verified where

Conformance cases TC-CRYPT-018 to 021 test what a running system shows (non-exportable keys, per-deployment isolation, mode switch without migration, matching key-use logs). The two-person rule, notification, disclosure and end-of-contract destruction are operating procedures; they are verified by an operations review against REQ-CRYPT-092, 095, 097, 101 items 3 to 6, 104, 109, 110 and 116, not by the conformance suite. The 30-day cap on the erasure bound in deployments we operate (REQ-CRYPT-061 item 2) is tested by TC-CRYPT-025.

## Sources

- Microsoft Learn, Azure Key Vault RBAC built-in roles (Key Vault Crypto Service Encryption User, ID e147488a-f6f5-4113-8e2d-b22465e65bf6: "Read metadata of keys and perform wrap/unwrap operations"). https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide
- Azure Key Vault soft-delete and purge protection. https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview
- Secure Key Release with Azure Key Vault and Azure Confidential Computing. https://learn.microsoft.com/azure/confidential-computing/concept-skr-attestation
- SKR flow for SEV-SNP confidential VMs. https://learn.microsoft.com/en-us/azure/confidential-computing/skr-flow-confidential-vm-sev-snp
- Confidential Containers Trustee (key broker and attestation). https://github.com/confidential-containers/trustee
- AWS KMS concepts (envelope encryption, encryption context). https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html
- HashiCorp Vault transit secrets engine API (`exportable` and `allow_plaintext_backup`: "Once set, this cannot be disabled"; `POST /transit/keys/:name/config`). https://developer.hashicorp.com/vault/api-docs/secret/transit
- HashiCorp Vault, `operator generate-root` (new root token by combining a quorum of share holders). https://developer.hashicorp.com/vault/docs/commands/operator/generate-root
- HashiCorp Vault, Seal/Unseal concepts: auto-unseal, "Recovery keys cannot decrypt the root key", recovery keys are not sufficient to unseal if auto-unseal is not working, recovery keys authorise `generate-root` and rekey, and a permanently deleted seal key means "the Vault cluster cannot be recovered, even from backups". https://developer.hashicorp.com/vault/docs/concepts/seal
- HashiCorp Vault, Integrated storage (Raft): quorum and failure tolerance table (3 servers tolerate 1 failure), odd node count, at least 5 servers recommended for standard production. https://developer.hashicorp.com/vault/docs/internals/integrated-storage
