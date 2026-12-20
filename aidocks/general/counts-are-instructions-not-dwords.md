---
name: counts-are-instructions-not-dwords
description: A body's length field and its jump offsets count instructions, not dwords; reading them as dwords resolves most jumps to the wrong instruction
metadata:
  type: reference
---

In the modern module, the bytecode length field counts instructions, not dwords, and jump offsets count instructions, not dwords. Both traps fail quietly:

- a length used as a byte or dword offset walks into the wrong place.
- a jump read as a dword offset still lands on a valid instruction boundary whenever the target happens to be one dword wide, so a majority of jumps resolve while silently pointing at the wrong instruction.

**Why:** "most jumps resolve" is exactly what the wrong unit produces, so it reads as correct until a jump to a wider instruction lands off by one.

**How to apply:** count instructions. Verify by requiring every jump target to land on an instruction boundary across the whole module, and never use the length field as a byte offset. The 2010-2012 generation is the exception, storing a jump offset as a dword count ([[early-module-format]]). Related: [[layers-self-verify]].
