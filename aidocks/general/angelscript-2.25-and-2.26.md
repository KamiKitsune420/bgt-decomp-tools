---
name: angelscript-2.25-and-2.26
description: The 2012-12 (AngelScript 2.25) and 2013-04 (2.26) builds open now, read from the library's published reader; 2.26.1 and 2.26.2 are one format
metadata:
  type: reference
---

The 2012-12 and 2013-04 BGT builds were once open — they parsed only a few percent before stalling. They open now, because their serialized format is AngelScript's own and the reader was transcribed from that library's published source (`as_tokendef.h` and the rest) rather than guessed:

- zompocalypse (2012-12-28), 420 registrations, is AngelScript 2.25 (profile `"2.25"`, `as_early.RECORDS_2012_12`).
- X-Wheel, Active Soundscape Engine and River Raiders (2013-04-24), 427 registrations, are AngelScript 2.26 (profile `"2.26"`, `RECORDS_2013`).

**2.26.1 and 2.26.2 are one format.** The one 2.26.0 → 2.26.1 change that matters is in `templateSubType`, so a 2.26.0 debug build would not land and no profile reads one. Two more build-specific reads come with 2.26.1: `ALLOC`'s callee changed meaning ([[alloc-operand-one-based]]), and `?` is token 57 in this numbering.

The three modules on this machine (zompocalypse, Active Soundscape Engine, X-Wheel) land exactly on EOF, rewrite byte-exact, and their recoveries compile cleanly under BGT 1.3; none has been driven.

**Why:** this is `read-the-reader` at its cleanest — the format is a public library's, so the branch is published rather than buried in a binary, and transcribing it opened three builds that byte-pattern guessing had stalled on at about 5%.

**How to apply:** `bgt early` dispatches to these profiles; a build's AngelScript version is dated by its registration count ([[engine-version-timeline]]). The per-field table is in doc/bgt_internals.md. Related: [[early-module-format]], [[per-build-reader-fields]], [[read-the-reader]].
