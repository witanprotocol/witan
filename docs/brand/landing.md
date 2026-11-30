# Witan landing page: copy and visual direction

Page: `https://witanprotocol.dev`. Draft 2, 2026-11-28.

This file is structured copy for a designer or builder. Each section gives the copy to use, then notes in *italics* that are not page text. Calls to action are marked `CTA` with their target.

Copy rules this page follows:

- Claude and ChatGPT are named only as clients Witan is designed for. The page never says Witan works with them until the demo has run against both.
- Status is honest. No server, quickstart, demo or runnable test suite exists yet, and the page says so.
- No signup form, no metrics, no logos, no testimonials, no design partner details.
- The no-leakage promise is stated as a design rule and a release gate, never as a guarantee.

---

## 0. Page metadata and navigation

**Page title:** Witan Protocol · the governed company brain

**Meta description:** Witan is a draft open protocol, and a planned self-hosted server, for the knowledge your team teaches its AI tools. Your access rules decide who can find what.

**Section nav:** How it works · Rules · Who it is for · Compare · Status

*The meta description is what search results and link previews show, so it carries the status itself. Never describe the server in the present tense until it exists.*

---

## 1. Hero

**Eyebrow:** Witan Protocol · the governed company brain

**Headline:** One company brain your AI tools share. Nobody sees what they are not allowed to see.

**Subline:** Witan is an open protocol, with a self-hosted server in the works, for the knowledge your team teaches its AI tools. It is designed for AI tools that support MCP, such as Claude and ChatGPT, and for agents you build yourself. Your access rules decide who can find what.

**Status chip (next to the CTAs, always visible):** Design phase. Spec draft v0.1. No server yet.

**CTA 1 (primary):** Read the draft spec
Target: `https://github.com/witanprotocol/witan/tree/main/spec`

**CTA 2 (secondary):** Ask us on GitHub Discussions
Target: `https://github.com/witanprotocol/witan/discussions`. No form.

*Posting in Discussions needs a GitHub account. The label names the destination so nobody expects a form or an email address.*

*When the quickstart exists, CTA 1 becomes "Try it in five minutes" (target: quickstart page) and "Read the spec" moves to CTA 2. Until then, no quickstart button, not even a disabled one.*

*Headline options considered, in order of preference:*

1. *"One company brain your AI tools share. Nobody sees what they are not allowed to see." (Pick. States both halves of the core message: shared and safe.)*
2. *"Teach your AI once. Everyone's AI knows it. Private stays private." (Warmest, best for small business. Kept as the small business section lead.)*
3. *"Company knowledge for every AI tool, under your access rules." (Clear but flat, and "every" overclaims today.)*
4. *"Your AI tools, one company brain, your access rules." (Good closing line. Used in the footer.)*
5. *"Governed company knowledge for AI agents." (Accurate, cold. Fine for the enterprise section, weak as a hero.)*

---

## 2. The problem

**Heading:** Every AI tool remembers on its own. None of them knows your access rules.

**Body:**

Your team uses more than one AI tool. Some use Claude, some use ChatGPT, some use an agent your company built. Each one keeps its own notes. So people explain the same things again and again, and what one tool learns, the others never see.

The obvious fix is to share those notes. But a shared memory that ignores who may see what is worse than none. The sales team should not find finance's supplier rates. A new starter should not stumble on salary notes because an agent saved them somewhere convenient.

What is missing is one place your AI tools can share, that follows your company's rules about who sees what.

---

## 3. How it works

**Heading:** Write, approve, find. And someone outside the team finds nothing.

**Step 1. Write.**
Ben asks his AI tool to remember that new wholesale clients get 30-day payment terms, for the Sales team. The item is saved as private to Ben. He can use it straight away. Nobody else sees it yet.

**Step 2. Approve.**
Ana stewards the Sales team's knowledge: she looks after what the team shares. She opens a small approval page, signs in again, and sees the item with who wrote it, which AI tool wrote it and where it should go. She clicks Approve. No AI tool can do this step for her. An agent asked to approve can only hand back a link.

**Step 3. Find.**
Dev, also in Sales, asks a different AI tool about wholesale payment terms. He gets the item, with its history: written by Ben through one tool, approved by Ana.

**And the colleague outside Sales.**
Chloe works in Finance. She asks the same question and gets nothing. Not a "you are not allowed", not a hidden count, not a title. To her, the item does not exist.

*Keep the gloss in step 2 whenever the panel label says "Steward". A visitor should never meet the word without it.*

*Visual: four small panels in a row (Ben, Ana, Dev, Chloe), the fourth one visibly empty. Use the fictional company "Harbour Lane Studio" from the planned demo. Never use a real company. When the demo exists, replace the panels with a 20-second silent recording of the same four steps.*

---

## 4. Rules

**Heading:** Three rules, written into the protocol

**1. One brain for the AI tools you already use.**
Witan is an MCP server with a plain set of tools any MCP client can call, with sign-in over OAuth and no changes to the client. It is designed for Claude, ChatGPT and your own agents. Agents that know the protocol get richer history and metadata.

**2. Nothing is shared without a human yes.**
What an agent writes is private to the person who asked for it. It becomes shared only when a steward of that team confirms it on a page outside any agent. Agents can propose. They can never approve. Corrections are new versions, so history is never rewritten.

**3. When in doubt, the answer is no.**
Every request is checked twice: what the person may see, and what that AI tool has been allowed to read. If a check fails, errors or is uncertain, access is denied. Results are filtered before anything reaches the model. The spec defines leakage and poisoning test cases, and passing all of them is the release gate.

*Footnote link under rule 3: "Read the threat model and known limits" (target: `spec/security/threat-model.md` on GitHub, URL as above, under `https://github.com/witanprotocol/witan`). The known limits (timing and ranking side channels, no prompt-injection detection inside content) must stay one click away from this promise.*

---

## 5. Who it is for

**Lead (normal body size, directly under the heading):** What the first version is designed to do. None of it is built yet. See [where we are today](#status).

### 5.1 Small businesses

**Lead:** Teach your AI once. Everyone's AI knows it. Private stays private.

- Keep the AI subscriptions you already pay for. No new chat app.
- Built-in users and groups. You do not need an identity provider.
- You host it yourself with one `docker compose up`, so your knowledge stays on your own machine or server.
- Search runs on a local model by default. Item text goes to an AI provider only if you set one up.
- You decide what becomes shared. Your AI tool suggests, a person approves.
- Free and open source.

**Honest line (keep on the page):** The first version needs someone comfortable running Docker. A hosted version may come later. It is not promised.

### 5.2 Enterprise IT and security

**Lead:** Governed company knowledge across AI vendors, on your identity provider, failing closed.

- Sign-in with Entra ID through OIDC. You map the brain's scopes to the Entra groups you choose.
- Group membership is checked live through Microsoft Graph as the brain's 15-minute tokens refresh. Remove someone from a group and their access ends within about 15 minutes. If Graph cannot be reached, access is denied.
- Two principals on every request: the person and the AI tool. An AI tool never sees more than its person. A newly seen AI tool gets the user's private scope only, until an admin grants more.
- Provenance on every item: who wrote it, through which agent, who approved it, when, and which sources it cites.
- Approval needs a fresh sign-in with MFA or a passkey.
- Erasure that follows the data. Deleting an item removes what was derived from it and its search entries. A personal-data erasure removes a person's private items and pseudonymises them in history.
- Items are encrypted at rest with keys held outside the database. You can bring your own key or use one we provide.
- Self-hosted, as containers, with no dependency on one cloud.

**Honest line (keep on the page):** Okta is in the spec but not tested in the first version. SCIM provisioning, token exchange, Purview label mapping and retention policies come later. Sensitivity labels are metadata in the first version, not access rules. Witan has no certifications.

*Every bullet in 5.1 and 5.2 is a spec requirement, not shipped software. The lead under the section heading says so, and links to Status. Do not lift these bullets onto another page without that lead.*

---

## 6. How it compares

**Heading:** Where Witan fits

**Intro:** Memory products remember for an agent. Witan governs what a company's agents may know. Several of the tools below are further along than we are, and some work well next to Witan.

| You might compare it with | What it is | How Witan differs |
|---|---|---|
| Memory built into one AI app (Claude, ChatGPT, Microsoft 365 Copilot) | Each vendor's own memory and company knowledge features | They work inside one vendor's tools and are already set up. Witan is one brain several vendors' tools can share, hosted by you. |
| Enterprise search (for example Glean) | Permission-aware search over your existing documents and apps | It indexes what you already have, with many connectors. Witan holds only knowledge people and agents write and approve. Use both. |
| Agent memory layers (for example Mem0, Zep) | Memory for AI apps and agents, open source or hosted | They are further along in adoption, SDKs and, for some, certifications. Witan is an open protocol anyone can implement, built around team scopes, human approval outside the agent and public leakage tests. |
| Authorisation engines (OpenFGA, Cedar, OPA) | Engines that decide permissions | Not competitors. Witan defines what company knowledge is and how agents may read and write it. An engine like these can sit behind it. |

**Line under the table:** Witan does not connect to SharePoint, Google Drive or Notion, and never copies them. If you want your agents to reach those, use their own MCP servers next to Witan.

*Keep vendor names to categories and well-known examples. No feature claims about competitors beyond what their own pages say. Review this table before launch, because these products change monthly.*

---

## 7. Open source

**Heading:** Open by design, and staying that way

- The spec, schemas, SDKs, reference server and conformance suite are Apache-2.0. Other documentation is CC-BY-4.0.
- Contributions use a Developer Certificate of Origin sign-off. No contributor license agreement.
- Built on existing standards: MCP and its OAuth-based authorization, OpenID AuthZEN, OpenID Connect, W3C PROV and JSON Schema.
- We intend to move the spec to a neutral home once others adopt it.
- We will never relicense the open-source parts.

**CTA:** Read how to contribute
Target: `CONTRIBUTING.md` on GitHub (URL as above, under `https://github.com/witanprotocol/witan`).

*A hosted service and enterprise extras may be offered later under a commercial license. If the page mentions them at all, say "may" and keep it to one line in the footer. Do not mention pricing.*

---

## 8. Status

**Heading:** Where we are today

**Lead:** Witan is in the design phase. The spec is a v0.1 draft, open for review. There is no server to run yet.

**What exists today:**

- The v0.1 draft spec: the item model, scopes, the write and approval flow, the MCP tools, retrieval rules, provenance and erasure.
- The access model, the threat model with its known limits, and the encryption and key design.
- JSON schemas for every tool, with examples checked against them.
- Over a hundred leakage, poisoning and sign-in test cases, written out in the spec. They are not runnable yet.

**What does not exist yet:**

- The reference server.
- The five-minute quickstart and the demo.
- The SDKs.
- The runnable conformance suite.
- Any hosted service.

**What comes next:** the reference server, built in TypeScript against the test cases, section by section. Nothing is called done until every leakage test passes. The first version is being proven with a design partner before release.

**CTA:** Follow the work on GitHub
Target: `https://github.com/witanprotocol/witan`

**Want to know when you can try it?** Watch the repository on GitHub and choose Releases, or follow the Announcements category in GitHub Discussions. We post there when the server is ready to run. No form, no mailing list.

Links: "Watch the repository" to `https://github.com/witanprotocol/witan`; "Announcements" to `https://github.com/witanprotocol/witan/discussions/categories/announcements`.

*The Announcements category is a GitHub default; confirm it exists before the page goes live, and post there on every release.*

*Update this section with every milestone. If the page and the repo disagree, the repo wins and the page is wrong. The design partner line stays exactly this vague: no sector, country, size or logo.*

---

## 9. The name

**Copy (one or two lines, near the footer or in the open-source section):**

A witan was the council of wise people who advised Anglo-Saxon kings. Witan gives your AI tools counsel only from knowledge your company has approved.

*Optional third line for Dutch and German readers: "The word shares a root with the Dutch* weten *and German* wissen*: to know." Pronunciation: WIT-un.*

---

## 10. Footer

**Closing line:** Your AI tools. One company brain. Your access rules.

**Columns:**

- **Protocol:** Spec · Schemas · Threat model · Known limits · Open issues
- **Project:** GitHub · Contributing · Licensing (target: `docs/licensing.md` on GitHub)
- **Contact:** GitHub Discussions (same target as hero CTA 2) · Announcements (same target as in Status)

**Small print:**
Witan Protocol is an open specification. Spec, schemas and code Apache-2.0. Other documentation CC-BY-4.0. Copyright 2026 The Witan Authors.

*Add a security disclosure link once `SECURITY.md` exists. Add a governance link once `GOVERNANCE.md` exists. Do not link to files that do not exist.*

---

## 11. Page not found (404)

**Heading:** This page does not exist.

**Line:** It may have moved. Go to the [Witan Protocol home page](/) or [read the draft spec](https://github.com/witanprotocol/witan/tree/main/spec).

*Do not echo the product's denial language here ("nothing is shared", "not allowed"). A visitor from a broken link must not read it as an access denial.*

---

## 12. Visual direction

**Tone.** Calm, plain and institutional, like a well-run public body, not a startup. The page should feel trustworthy before it feels clever. No brains, robots, glowing networks or neon gradients. The strongest image on the page is the empty panel in step 4: someone asking and getting nothing.

**The mark: the council.** A W drawn as three figures standing shoulder to shoulder, arms linked. The two outer heads are round: people. The middle head is a four-pointed star: an AI agent, seated in the council under the same rules as the people beside it. It is Witan's story in one shape: people and agents share one company brain, and the people stay in charge. The master file is `site/favicon.svg` (the mark on a bench-green tile); the inline version in `site/index.html` follows the theme.

- One colour is allowed (ink, or white on bench green); the star may then take the same colour.
- In colour, the people are ink (or white on green) and the star is gold.
- Do not put the mark in a circle (it reads as WordPress) or inside nested arches. No crown or other royal imagery: the story is counsel, not kings.

**Motion.** Only the star moves: a short twinkle (grow, quarter turn, settle) that means "the agent is working". Use it on page load (three times, then still), on hover over the brand, and as a loading or thinking indicator in product UI. The people never move. Respect reduced-motion settings: no animation at all.

**Colour: bench green.** The witan is often called the forerunner of parliament, and the House of Commons sits on green benches. Witan's colour is the bench the council sits on.

| Role | Light | Dark | Use |
|---|---|---|---|
| Bench green (field) | `#1f4d3a` | `#1f4d3a` | Header band, social cards, README banner, favicon tile |
| On green | `#f1f3ef` | `#f1f3ef` | Text and mark on the field |
| Star gold | `#b7790a` on paper, `#f2b23a` on green | `#f2b23a` | The agent's star, the hero's emphasis line |
| Paper | `#f6f7f4` | `#0f1a15` | Reading background (cool, never cream) |
| Ink | `#16231d` | `#e4ebe6` | Reading text |
| Approved | `#1f6a4c` | `#8fd1ad` | Links and "approved" states |

The brand colour is used as a big field, not as a small accent: that is what keeps Witan from looking like a generic AI site. Avoid red for "denied": denial is the system working, not an error. Status chips always carry text (and an icon where there is room), never colour alone.

**Type feel.** A sturdy humanist serif for headlines, to carry the "council" idea and set Witan apart from the usual AI sans. A clean, open sans for body text. A monospace for commands and tool names. Generous line height, short line lengths, few weights. The faces are Newsreader (headlines and wordmark), Public Sans (body) and IBM Plex Mono (code), all under the SIL Open Font License and self-hosted in `site/fonts/`.

*Before public launch, search trademark registers and app stores for marks similar to the council W.*

---

## 13. Notes for the builder

- The page must render fully without JavaScript. No trackers or analytics until the user decides on them.
- Click every link before each release. Remove any element whose target does not exist.
- Any change to claims on this page is checked against the spec, with a security review for anything about access, identity, provenance or erasure.
