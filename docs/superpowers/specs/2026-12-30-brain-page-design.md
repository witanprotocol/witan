<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright 2026 The Witan Authors -->
# The Brain page: design

Status: approved by the owner, 2026-12-30.

## Why

People approve what their AI tools write, but nobody can see on the web what the brain knows. After a note is published, no page shows it: not to its writer, not to the person who approved it. People cannot check what was saved in their name, find a mistake, or share a note without an AI tool.

## Goals

- Every person sees, on the web, every note they are allowed to read, where it is shared, and what waits for them.
- A person can ask to share a private note, and take that request back.
- Approving is quick and has no dead ends.
- The pages use plain words, work on a phone, and look like one product.

## Not in this step

- Moving a note that is already shared. That is step 2, with its own rules.
- Writing or editing notes on the web, deleting notes, and giving a reason with a request or a refusal.
- Showing anyone more than they may already read. Admins do not read private notes.

It fails if someone learns from these pages that something exists which they may not see, or if approving becomes a click without reading.

## Approaches considered

| Approach | For | Against |
|---|---|---|
| **1. New pages in the present server (chosen)** | Same sign-in, access checks and page protections as today; no script needed; one container | Fewer live effects than an app |
| 2. A separate web app on an API | Richer interface | A second way to read notes that must be secured, and more to install |
| 3. Only extend Approvals | Smallest change | Colleagues who approve nothing still see nothing |

## What people see

- **Brain** is the start page: a search field, "Waiting for you" with a number, "Mine", and each place the person can read, with numbers. No note titles on this page.
- **Mine** lists private, waiting and returned notes. "Shared notes you wrote" is a separate link, one place at a time.
- **A place** lists its notes by title. Search shows titles without text extracts.
- **A note** shows its text, sources, who wrote and approved it, its history, and the AI app it came through with that app's warning.
- **Share** on a private note: choose a place, see who can read it once asked and once approved, and ask. "Take back the request" works until the decision.
- **Waiting for you** replaces Approvals. The decision page shows, in this order: who asks and where to, the warning, the text, the sources, the facts, then the code and the two buttons.
- A returned note reads "Returned to you on <date>. Not shared."

## Rules that shape the build

- Every page uses the one access check, before counts, lists and search. Anything hidden answers "Not found".
- Opening a note counts as reading it. A title seen in a list leaves only a light record of the place, never of the title. It can make a later note wait for that place's approver. The writer can set that aside with a fresh second factor, or wait.
- Reading needs no extra sign-in. A second factor is asked for only where an action needs it.
- The code and the decision can go in one request. A wrong or used code, or a changed note, approves nothing.
- No agent can approve, set titles aside, or use these pages through a tool.
- **The read audit is required.** If a read cannot be recorded, the note is not shown. Until it is built, no release carries these pages. Only the operator can view it, with a local command.

The normative text goes into `spec/brain-page.md` and the sections it names (build order, part 3).

## Look

The softer style with tight spacing: white cards on stone, a solid green main button, a light green second button, red only for removing something, small steps of space (4, 8, 12, 16, 24 px). System fonts, a serif for what people wrote, light and dark, touch targets of 44 px. The logo stands in the band, on the sign-in page and as the tab icon. The admin pages take over the same style.

## Build order

Each part is its own pull request with its own reviews.

1. Style and logo on the present pages (#157).
2. The read audit, for tools and pages alike.
3. The spec text.
4. Brain, places, Mine, a note, and search, read only.
5. Share and take back.
6. Waiting for you and the decision page, and setting titles aside.
7. The new conformance cases land with the part they test; then a full walk-through as four different people.

Parts 1 and 2 can run at the same time.

## Known gaps

- Someone who adds a second step on the phone itself cannot scan the code on that screen. The page offers the setup key to copy; a link that opens the authenticator app is added if it works on iPhone and Android.
- The screens were checked in one browser. Safari, Firefox, a real phone and a screen reader are checked on the built pages.
- Nobody can give a reason with a request or a refusal in v0.1.

## Left to the builder

File layout, queries and indexes, page sizes within the spec's limits, and the exact style sheet structure, within the rules above.
