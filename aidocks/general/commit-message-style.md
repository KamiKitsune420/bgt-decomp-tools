---
name: commit-message-style
description: A commit message is a single line — Added/Fixed/Removed X, or Major/Minor area enhancements — with no co-author trailer; the user directs when to commit and reviews the summary before each commit
metadata:
  type: feedback
---

Write a commit message as a single line: either "Added/Fixed/Removed X" or "Major/Minor <area> enhancements", with no co-author trailer and no file list. The descriptive form is fine here; this session's reorg commits follow it (for example "Add the aidocks memory system with the working-method notes").

**Why:** the user's cross-project preference; a short single-line message is what they keep.

**How to apply:** one descriptive line per commit. The user directs when to commit, so do not commit unprompted; and always show the proposed summary (every message, when a batch has several) for the user to review and approve before running the commit. Related: [[no-coauthor-lines]], [[stage-commits-before-big-changes]].
