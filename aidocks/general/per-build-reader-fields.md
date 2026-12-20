---
name: per-build-reader-fields
description: Several record fields vary by BUILD, not by dialect; trial each against the exact-EOF landing, held assumptions first, and report which won
metadata:
  type: reference
---

Some record details vary by build rather than by dialect, so `as_module` trials them and keeps the reading whose tail lands exactly on EOF, reporting the winner from `summarize()`. The known ones:

- `template_namespace` — whether `ReadTypeInfo`'s template form carries a namespace after the name.
- `unguarded_lists` — whether the zero-parameter in/out and default-argument lists are written unconditionally or guarded on `paramCount != 0`. Manamon 1 and Manamon 2 are both `len2` and answer oppositely, which is what disproved keying this to the dialect.
- `objvar_three` — whether an object-variable entry has three fields or two.
- `legacy_body` — whether a funcType-1 body opens with a flags byte. Manamon 1 is `len2` carrying the older body shape.
- the global-pointer encoding ([[global-pointer-encoding-per-build]]).

**Why:** two builds of one dialect gave two answers more than once, so a field that looks dialect-bound can be build-bound, and only the EOF landing settles it.

**How to apply:** trials try the assumptions the reader already holds first and keep them on a tie, so adding a field cannot silently re-describe a module that was already landing on EOF. Do not assume a third title matches two known ones; run `bgt validate`. Related: [[dialects-differ-in-record-layout]], [[layers-self-verify]].
