---
name: no-crlf-normalization
description: Preserve each file's line endings; never run a tree-wide normalizer; verify endings with git or python, not grep
metadata:
  type: feedback
---

Preserve each file's existing line endings. Never run a tree-wide line-ending normalizer. When you need to check endings, verify with git or python, not grep.

**Why:** the user's cross-project preference; a normalizer rewrites files nobody asked about and buries the real change in noise.

**How to apply:** author new files in the convention's endings (LF for aidocks) and leave existing files' endings alone. Note that this repo's git config warns it will show `.md` as CRLF in the working tree on the next checkout; that is git's own smudge on an LF-stored blob, not a change to make. Related: [[log-without-bash]], [[aidocks-memory-layout]].
