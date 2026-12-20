---
name: ask-before-continuing
description: At a batch or checkpoint boundary in long multi-step work, ask whether to keep going rather than announcing "continuing" and proceeding
metadata:
  type: feedback
---

When working through a long multi-step task in batches, stop at each natural boundary (a finished batch, a commit checkpoint) and ask whether to keep going, rather than announcing "continuing" and proceeding on your own. The user paces the work and reviews each step.

**Why:** the user asked for this (2026-12-20) while the bgt_internals doc was being split into memories; they were reviewing each committed batch and wanted to approve continuing, not have it roll on.

**How to apply:** end a batch by reporting what landed and asking a plain yes/no to continue. This extends [[confirm-before-implementing]] to the keep-going case. Related: [[ask-one-question-at-a-time]].
