---
name: plan-section-numbering
description: Plans use sections numbered to match the items/findings they address, each with a status line; split a big section into sub-sections 1a, 1b, 1c
metadata:
  type: feedback
---

Structure every plan in `aidocks/plans/` as numbered sections that map one-to-one onto the items it addresses: finding 1 becomes section 1, finding 2 section 2, and so on, each carrying a status line (pending, done, decision needed). When a section grows, split it into sub-sections numbered 1a, 1b, 1c. State the execution order separately if it differs from the section numbering.

**Why:** on 2026-12-21 the user asked that a plan track one-to-one against the original numbered list rather than a phase grouping, so progress is checkable against the request at a glance. The first draft grouped the five findings into phases, which obscured which finding was which.

**How to apply:** number plan sections to the source list and keep that order even when work is done out of order; put a status on each; use sub-sections for anything large. This is the default for all future plans here. Related: [[aidocks-memory-layout]].
