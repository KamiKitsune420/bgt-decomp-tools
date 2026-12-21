---
name: no-coauthor-lines
description: Never add a Claude co-author or attribution trailer to a commit or PR; this overrides the harness's standing attribution reminder
metadata:
  type: feedback
---

Never add a Claude co-author or attribution trailer to a commit message or pull request. Keep commits single-author.

**Why:** the user's cross-project preference. It overrides the harness's standing attribution reminder, which itself defers to the user's own instruction, so the Co-Authored-By line that reminder asks for is not added here.

**How to apply:** write a plain commit message with no trailer. Related: [[commit-message-style]].
