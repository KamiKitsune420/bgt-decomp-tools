---
name: comparisons-are-two-part
description: A comparison is a CMP that writes the operands plus the FOLLOWING jump that supplies the operator; JLow* tests a bool, following no compare
metadata:
  type: reference
---

A comparison is two instructions. `CMPi` (and its siblings) writes the operands, and the following jump supplies the relational operator. Lifted separately, every `if` reads as a bare `cond` with no operator. So the jump after a compare is part of the condition, not a separate branch.

Distinct from that, `JLowZ` and `JLowNZ` follow no compare at all. They test the low byte of the value register, which is what a bool-returning call leaves behind, so they render the boolean directly.

**Why:** reading the compare alone loses the operator, and reading a `JLow*` as if it followed a compare invents one.

**How to apply:** pair a compare with its following jump to recover the operator, and treat `JLow*` as a standalone boolean test on the value register. Related: [[registers-not-stack]], [[return-and-structure-placement]].
