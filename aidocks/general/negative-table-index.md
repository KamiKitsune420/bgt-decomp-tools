---
name: negative-table-index
description: A table index above 32,767 is written negative through a signed 16-bit field; wrap it with v+0x10000, guarded so a small-pool title is untouched
metadata:
  type: reference
---

A table index goes through a signed 16-bit field, so a module with more than 32,767 entries in a table writes every index above that as a negative number. The disassembler's resolver refused negatives outright, so the entry was dropped while the overall resolution rate still read high, which is the shape where the missing 1.2% are the ones that matter.

Crazy Party is the title that needs it, carrying over 51,000 string constants; in its card bodies hundreds of `STR` operands came back negative, hiding the card tag lists and passive effects. The fix is `v + 0x10000`, with two guards: only a value a signed word could hold (-32768 to -1) is a candidate, and only where the table is large enough to reach the wrapped index. So a title with a small pool is untouched by construction, not by measurement.

**Why:** a negative in a small table is a genuinely bad operand and must still report as one; without the signed-word bound the first version would have wrapped -60000 to 5536 and invented an entry.

**How to apply:** this was a defect in the `bgt disasm` and `bgt lift` reading path only; the recovery path (`bgt_asir`) hands the operand to the newer engine's reader and was right about every one. Related: [[operand-naming-by-saturation]].
