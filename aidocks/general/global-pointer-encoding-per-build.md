---
name: global-pointer-encoding-per-build
description: Whether a global-pointer operand carries a table-selector bit is per build; decide it by which opcode the build's literals arrive through
metadata:
  type: reference
---

A global-pointer operand (PGA, PshGPtr, LDG, PshG4, and the rest) either is a plain `usedGlobalProps` index or is `2 * index + tag`, where tag 0 selects the string-constant table and tag 1 the global-property table. This is per build, not per dialect — keying it to the dialect read every one of Manamon 1's 4,117 global operands wrong, resolving literals to the wrong table and globals to half their index, and nothing reported it.

Which encoding a build uses is decided by the opcode its literals arrive through, counted per module: a build that gives a literal its own `STR` has no selector bit (plain), and a build whose literals come through `PGA` must have one (`2n + tag`). `as_opcodes.global_index_is_plain` is the one place that answers it; a module with no literals returns None and the caller keeps its default.

**Why:** both readings fail quietly, each resolving to a real-but-wrong name, and the mechanism (does a literal have its own opcode?) is the honest discriminator, confirmed by reading `TranslateFunction`.

**How to apply:** the encoding is resolved in `as_disasm` and pre-shifted in `bgt_asir`, and those two must agree — the policy is one function, only the counting is local ([[two-places-one-question]]). Related: [[per-build-reader-fields]], [[a-resolver-returning-a-placeholder-isnt-resolving]].
