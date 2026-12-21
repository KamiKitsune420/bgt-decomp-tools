---
name: no-sed-i
description: Never sed -i or do an in-place shell rewrite, and never send a drafted edit through Bash; use the Edit tool
metadata:
  type: feedback
---

Never edit a file with `sed -i` or any in-place shell rewrite, and never pipe a drafted edit through Bash. Make the change with the Edit tool.

**Why:** the user's cross-project preference; an in-place shell rewrite is unreviewable and easy to get wrong, especially around quoting and encoding.

**How to apply:** every file change goes through Edit or Write. Related: [[log-without-bash]], [[no-crlf-normalization]].
