---
name: operand-naming-by-saturation
description: Fix which operand slot indexes which table by range analysis — the right table saturates, so the maximum operand equals its size minus one
metadata:
  type: reference
---

Which operand slot indexes which table was settled by range analysis, not assumption: collect every operand an opcode takes across the whole module and compare the maximum against each table's size. The right table saturates, its maximum equal to the size minus one, so an off-by-one is impossible in either direction.

Worked examples: `CALL`/`CALLSYS`/`CALLINTF` max 8179 against `usedFunctions` 8180; `PGA` (even) over 2 against `usedStringConstants`; `PshG4` (odd minus one) over 2 against `usedGlobalProps`; `LoadThisR` arg0 against `usedObjectProps` and arg1 against `usedTypeIds`. Across the corpus this resolves every operand, with every jump target landing on an instruction boundary and every property belonging to its enclosing class.

**Why:** a saturating maximum is positive evidence that the table is the right one; a table that is merely large enough is not.

**How to apply:** when a new opcode's operand is unclear, range-analyse it against the tables before guessing, and prefer a reading whose output is semantically consistent over one that merely produces a value ([[a-resolver-returning-a-placeholder-isnt-resolving]]). Related: [[alloc-operand-one-based]].
