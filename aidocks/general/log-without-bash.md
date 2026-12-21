---
name: log-without-bash
description: Write notes and file content with Read/Edit/Write, not by echoing through Bash or Python; shells run commands, they do not author files
metadata:
  type: feedback
---

Write notes, memories and file content with the Read, Edit and Write tools, not by echoing text through Bash or Python. Shells are for running commands, not for authoring files.

**Why:** the user's cross-project preference; a file written through a shell is easy to mangle (quoting, line endings) and hard to review.

**How to apply:** use Write and Edit for any file you author; keep Bash and python for running commands and read-only verification. Related: [[no-sed-i]], [[no-crlf-normalization]].
