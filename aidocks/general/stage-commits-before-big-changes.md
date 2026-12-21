---
name: stage-commits-before-big-changes
description: Flag a commit checkpoint before a large or risky change, with the change count, so there is a clean restore point
metadata:
  type: feedback
---

Before a large or risky change, flag a commit checkpoint so there is a clean restore point, and state how many files the change will touch.

**Why:** the user's cross-project preference; a checkpoint before bulk or destructive work is cheap insurance, and they like to know the scale first.

**How to apply:** at a natural boundary before big work, offer to commit and say the file count. Related: [[report-git-file-count]], [[commit-message-style]].
