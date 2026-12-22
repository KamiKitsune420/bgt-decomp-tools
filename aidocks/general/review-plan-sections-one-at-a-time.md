---
name: review-plan-sections-one-at-a-time
description: Executing a committed plan, build one section (or sub-section slice) at a time, report it, and wait for the dev's review before the next; never dump a whole section at once or run ahead
metadata:
  type: feedback
---

When carrying out a plan that is built in sections, build one slice at a time, report it, and wait for the dev's review before starting the next. Do not dump a whole section at once, and do not run ahead into the next section on your own. A section may itself be split into sub-sections (for example 4.4a through 4.4e), each reviewed one at a time the same way.

This applies once the plan has been fully written and committed (pushed or not). Plan drafting beforehand still uses one question at a time ([[ask-one-question-at-a-time]]); this governs carrying the plan out.

**Why:** the dev's cross-project convention, stated here 2026-12-22 and matching CaveDefender's game-mode-free note ("build one slice, report it, wait for the dev's review before the next; don't dump a whole section at once"). Small, reviewed slices keep execution under the dev's control and catch a wrong turn before it compounds.

**How to apply:** this is the execution-phase counterpart to [[plan-section-numbering]]. One slice per message; report what it did; stop; wait for the review and the go-ahead for the next. The trigger is the plan being committed, not pushed. Related: [[ask-before-continuing]], [[confirm-before-implementing]], [[stage-commits-before-big-changes]].
