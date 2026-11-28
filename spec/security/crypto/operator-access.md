# Cass (crypto-architect)

# BrainProtocol v0.1: operator access

Status: first draft (BP-9), 2026-11-28. Sections 1 and 2 informative; section 4 normative for deployments we operate. Recommendation not yet ruled (`open-questions.md` C1).

## 1. The question

We operate the design partner's single-tenant deployment (decision #20). "Can the operator read the data?" is therefore a v0.1 question. The operator here is us and whoever hosts our infrastructure. Two constraints are fixed: server-side keyword and vector search must work, and stock MCP clients (Claude, ChatGPT) must work unchanged. Both mean the server must see plaintext while it serves a request. No option below makes a running, operator-controlled server unable to read data; they differ in how much an operator can do silently, offline, or after the customer says stop.

## 2. Options

| | Option | What the operator can still do | Search and stock clients | Cost and operations | Cloud independence |
|---|---|---|---|---|---|
| O1 | **Operator-held keys.** KEK in our Vault/OpenBao or a local file. | Everything, live and offline, including from backups. Only contract and process stop us. | Unaffected | Lowest. One key service we run. | Yes |
| O2 | **Customer-held KEK, audited unwrap.** KEK in the customer's own key service (for the design partner, Azure Key Vault in their tenant; or their Vault). The brain's identity may only get, wrap and unwrap. | Read live data through the running process (memory, debugger, modified image). Cannot read disks, dumps or backups without the customer's vault. Every unwrap appears in the customer's vault log. The customer can disable the key and stop the service within about 15 minutes (BP-CRYPT-034). | Unaffected | Low. Customer creates a key and one role assignment; we federate an identity. A few unwrap calls per hour. Outage of the customer's vault takes the brain down after 15 minutes. | Yes: the provider interface is pluggable and the vault is the customer's choice, not a dependency of the server. |
| O3 | **O2 plus operating controls.** No standing human access to production data stores or containers; break-glass access only with the customer's per-event approval, time-boxed and logged to the customer; signed images with a deployment log the customer can read; content-free logs (BP-CRYPT-070); two-person rule for production changes. | As O2, but every path to live data needs an action the customer sees: a deployment or a break-glass session. A determined insider can still hide changes in a signed release. | Unaffected | Moderate: process, tooling for just-in-time access, release discipline. | Yes |
| O4 | **Confidential computing with attested key release.** Brain and database run in AMD SEV-SNP or Intel TDX confidential VMs or confidential containers; the KEK is released only to a guest whose attestation matches measurements the customer approved (Azure Key Vault Secure Key Release with Microsoft Azure Attestation, or a cloud-neutral key broker such as Confidential Containers Trustee). | Host and hypervisor access no longer reveal memory. The operator still builds the image: unless the customer reviews and approves each measurement, a backdoored release is attested like a good one. Side-channel research on SEV and TDX is active. | Unaffected in principle; the local embedding model runs inside the guest on CPU. | High: confidential VM sizes cost more, attestation and measurement pinning for every release, debugging without shell access, database in the enclave too. | Partly. SEV-SNP and TDX exist across major clouds, but key release services are cloud-specific (Azure SKR only trusts Azure Attestation); the neutral broker path is less mature. Conflicts with "no dependency on one cloud's managed services" unless we use the neutral path. |
| O5 | **End-to-end encryption.** Clients encrypt; the server never holds keys. | Nothing from content, but the server cannot index. | **Breaks both constraints.** Server-side search is impossible without searchable or homomorphic schemes that are not vetted for this use; stock MCP clients cannot hold keys or decrypt; content still reaches the model provider in plaintext. | High, and needs custom clients. | Yes |
| O6 | **Customer-owned infrastructure, we operate.** Containers run in the customer's own cloud subscription or data centre; we have delegated, revocable admin access. Combine with O2 and O3. | As O3, but the customer also owns the hosts, disks, backups and network, and can see or cut our access at the infrastructure layer. | Unaffected | Moderate: per-customer infrastructure, access through their tenant. Changes what "we host" means in decision #20. | Yes |

## 3. Recommendation

**Design partner, v0.1: O2 plus O3.** The KEK is an RSA 3072 (or HSM-backed) key in an Azure Key Vault in the design partner's own tenant, with purge protection on. The brain authenticates with workload identity federation or a certificate and holds only the role that allows get, wrap and unwrap. The partner routes the vault's AuditEvent logs to their own workspace. We run with no standing access to data stores and use break-glass only with their approval. This gives them three real properties: disks, dumps and backups in our custody are unreadable without their key; every key release is in their log; and they can stop the service by disabling the key. We state plainly that while the service runs, we could read data if we chose to, and that the controls make doing so visible, not impossible.

If the partner prefers to own the infrastructure as well, offer O6 with O2 and O3. It is the only option that also gives them the backups and hosts.

Fallback if the partner will not hold a key: O1 with O3, with the partner told in writing that we hold the keys.

**Later multi-tenant hosted service:** per-tenant org keys (already in the hierarchy, BP-PRIN-001), a service-held KEK by default (O1 plus O3 at the platform level), customer-held KEK per tenant as an enterprise option (O2), separate search projections per tenant (no shared index), and O4 evaluated as a premium tier once attested key release works through a cloud-neutral broker. O5 is not offered for the brain; a narrow client-side-encrypted item type could be considered later for a custom app, outside search.

Things the partner should know about O2 with Azure Key Vault:
- Disabling the key stops the brain within about 15 minutes; deleting it is a soft delete that stays recoverable for the vault's retention period (7 to 90 days) and, with purge protection, cannot be purged before then. A soft-deleted KEK is still the kill switch, because the brain cannot use it.
- If the key is purged and no recovery escrow exists (BP-CRYPT-038), all data is lost. That is the intended effect of a customer-side shred, and should be a deliberate act.
- A vault outage beyond 15 minutes is a brain outage (decision #11 prefers deny to serving on uncertain state; `open-questions.md` C4).

## 4. Requirements for deployments we operate

**BP-CRYPT-090.** A deployment we operate MUST use an external key provider (not `local`), with the KEK either in the customer's key service (O2) or in a key service we run that no single engineer can export from (O1).

**BP-CRYPT-091.** The brain's identity at the key provider MUST be limited to key metadata read, wrap and unwrap. It MUST NOT be able to export, delete, purge, change the policy of, or create keys.

**BP-CRYPT-092.** No engineer MAY have standing interactive access to the production item store, keyring, projection, application containers or their volumes. Access MUST be just-in-time, time-boxed, recorded, and, under O2 or O6, approved per event by the customer.

**BP-CRYPT-093.** Production images MUST be built by CI from a tagged commit, signed, and verified at deploy time. The deployment log (who, when, which image digest) MUST be available to the customer.

**BP-CRYPT-094.** The admin role inside the brain gives no read access to items (BP-PRIN-018). Operator support tasks MUST be possible without reading item content; any task that needs content MUST go through the customer's own admin or a break-glass session under BP-CRYPT-092.

**BP-CRYPT-095.** The customer MUST be told in writing which of O1 to O6 applies, using the "what the operator can still do" column above, and the erasure bound (BP-CRYPT-061).

**BP-CRYPT-096.** A multi-tenant deployment MUST use a separate org key per tenant, MUST bind the org ID in every AAD (BP-CRYPT-022), and MUST NOT share a search projection index structure between tenants.

## Sources

- Azure Key Vault soft-delete and purge protection. https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview
- Azure Key Vault RBAC built-in roles. https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide
- Secure Key Release with Azure Key Vault and Azure Confidential Computing. https://learn.microsoft.com/azure/confidential-computing/concept-skr-attestation
- SKR flow for SEV-SNP confidential VMs. https://learn.microsoft.com/en-us/azure/confidential-computing/skr-flow-confidential-vm-sev-snp
- Confidential Containers Trustee (key broker and attestation). https://github.com/confidential-containers/trustee
- AWS KMS concepts (envelope encryption, encryption context). https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html
- HashiCorp Vault transit secrets engine. https://developer.hashicorp.com/vault/docs/secrets/transit
