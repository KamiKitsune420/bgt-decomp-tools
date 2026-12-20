---
name: rare-opcode-shares-codepath
description: A rare opcode that shares a TranslateFunction branch with a well-evidenced one needs no evidence of its own; check for the grouping before hunting samples
metadata:
  type: reference
---

A rare opcode does not need its own range analysis when it shares a code path with a well-evidenced one. `LoadVObjR` occurs 36 times in the whole corpus, far too few to settle by range analysis, and does not need to be: it is the same `TranslateFunction` branch (0xB8/0xB9) as `LoadRObjR`, whose 61,421 sites run the identical property and type-id lookup. Likewise `Thiscall1` (0xC8) translates identically to `CALL`, `CALLSYS` and `CALLINTF`, so its operand is a `usedFunctions` index.

**Why:** the binary already proves the operand's meaning by putting the opcode in a branch with one whose meaning is known, which is stronger than a handful of samples would be.

**How to apply:** before going looking for more occurrences of a rare opcode, check whether `TranslateFunction` already groups it with a well-evidenced one. Related: [[operand-naming-by-saturation]], [[read-the-reader]].
