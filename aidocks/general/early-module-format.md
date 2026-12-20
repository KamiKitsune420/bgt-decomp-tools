---
name: early-module-format
description: The 2010-2012 module is a different format, not a third dialect; as_early.py reads it, release-profiled, and all five early titles recover end to end
metadata:
  type: reference
---

The 2010 to 2012 module is a separate format, not a third string dialect, and `as_early.py` (`bgt early`) reads it rather than `as_module`. How it differs from the tagged/len2 generation:

- no `noDebugInfo` byte: the module's first field is the enum count.
- no namespace in a type declaration (namespaces arrived across every record at once in 2012-02).
- the encoded integer is plain base-128 with no sign flag, so `0x40` and up is already a wide form.
- a template type-info carries one subtype and no count.
- a global property's initialiser is gated on a byte that says whether a function record follows.
- behaviour numbering is 0 constructor, 1 destructor, 2 factory (versus 0, 2, 3 later); and the default-argument list only arrives in 2011-09.

`as_early.PROFILES` holds one entry per engine release (a 2010 beta through 2012-03), tried verified-first, with the product of all per-build fields only as the fallback. All five early titles read end to end, land exactly on EOF, and recover.

**Why:** bolting this into `as_module` would be the drift [[two-places-one-question]] warns about — it is a different format, so it is a different reader; they share only the opcode table, taken from the game's own runtime.

**How to apply:** use `bgt early` for a pre-2012 title; `bgt recover` dispatches to its decoder. This is the module-level companion to [[early-engines-no-packfield-no-compression]]; dates in [[engine-version-timeline]].
