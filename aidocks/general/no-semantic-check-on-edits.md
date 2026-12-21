---
name: no-semantic-check-on-edits
description: bgt asm proves the ENCODING round-trips, not that an edit makes sense; a stack-effect change or an out-of-range CALL loads and then misbehaves
metadata:
  type: project
---

`bgt asm` and the module writer prove that an edit round-trips at the encoding level, byte for byte, not that the edit makes sense. Renaming a string literal is safe. Changing an instruction to one with a different stack effect, or pointing a `CALL` at an index outside `usedFunctions`, produces a module that loads and then misbehaves. The round-trip proves the encoding, not the edit.

**Why:** the self-verifying layers catch a malformed module, not a well-formed one that does the wrong thing.

**How to apply:** edit a literal rather than an instruction where possible, and edit in place at equal length, because no tool here rewrites the operand tables, so a length change shifts every following offset. Related: [[layers-self-verify]], [[compiling-is-not-meaning]].
