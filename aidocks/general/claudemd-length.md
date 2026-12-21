---
name: claudemd-length
description: CLAUDE.md has a HARD cap of 10,000 characters; keep it a bit under, and put all detail in aidocks memories and doc/
metadata:
  type: feedback
---

CLAUDE.md must not exceed 10,000 characters. That is a hard cap, and it should sit a bit under it rather than right at it. CLAUDE.md is a lean dispatcher; substantive detail goes in aidocks memories and in doc/bgt_internals.md, never into CLAUDE.md.

**Why:** the user set this (2026-12-20) after the original CLAUDE.md reached about 974,000 characters and blew the harness context limit. CLAUDE.md loads in full every session, so it has to stay small.

**How to apply:** when tempted to add a paragraph to CLAUDE.md, write a memory note and leave CLAUDE.md pointing at it; check the character count before committing a CLAUDE.md change (the dispatcher was about 3,900 when written). Related: [[aidocks-memory-layout]].
