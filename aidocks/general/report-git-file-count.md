---
name: report-git-file-count
description: Always tell the user how many files git shows as changed; condense the modified/deleted/untracked breakdown when there are several
metadata:
  type: feedback
---

When reporting on work that touched the tree, always tell the user how many files git shows as changed, and condense the breakdown (modified, deleted, untracked) when there are several.

**Why:** the user's cross-project preference; the file count is the quickest sense of a change's scale, and they would rather be told than run git themselves.

**How to apply:** include the count in any report that changed files. Related: [[stage-commits-before-big-changes]].
