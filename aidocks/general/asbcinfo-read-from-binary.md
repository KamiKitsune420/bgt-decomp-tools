---
name: asbcinfo-read-from-binary
description: Recover asBCInfo[] from the executable; the opcode table matches across BGT builds by number and name, and the agreement is asserted per module
metadata:
  type: reference
---

`as_opcodes` recovers `asBCInfo[]` from the executable rather than assuming it, because AngelScript bytecode is not x86 and `capstone` does not apply. The opcode table is effectively identical across BGT builds: all 200 opcodes a BGT runtime declares match the newer engine's numbering and name, which is what lets one decompiler read every build. Operand widths come from `asBCTypeSize` (21 entries) read from the same binary.

Two details worth knowing: a BGT executable carries `asBCInfo[]` twice, 363 entries apart and otherwise identical (`ReadByteCode` uses the second, `bgt opcodes` finds the first), which is harmless; and a VGStorm fork can add a few opcodes past 199 (Thiscall1 at 200, compiler pseudo-ops), while 0 to 199 match exactly.

**Why:** reading the table from the binary in hand is the only thing that stays correct across a fork that renumbered or extended the set.

**How to apply:** the per-build agreement is asserted per module, not trusted, so a build whose table declared a different operand count fails loudly rather than decoding every later instruction at the wrong offset. A prose transcription of the size table is a second place that can drift from the one the code uses ([[two-places-one-question]]). Related: [[read-the-reader]].
