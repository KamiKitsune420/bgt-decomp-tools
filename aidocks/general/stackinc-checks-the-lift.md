---
name: stackinc-checks-the-lift
description: asBCInfo.stackInc is authoritative for fixed-shape opcodes, so diff the lift against it; the end-to-end check is an empty stack at RET
metadata:
  type: reference
---

`asBCInfo[].stackInc` is read from the binary, so for every fixed-shape opcode it is the authoritative answer to what the stack should do, and the lifter can be diffed against it mechanically. It is not the reference for `CALL`, `CALLSYS`, `CALLINTF` or `ALLOC`, which depend on the callee (and whose `stackInc` of -1, stored as 0xFFFF, is the "depends on the callee" marker, not a literal pop), and it counts slots where the lifter counts values.

The end-to-end check is the stack being empty at `RET`. Every body in the four titles ends clean. A shortfall, a call asking for more values than the stack holds, counts as imbalance; a value the bytecode deliberately leaves, such as a `REFCPY` source nothing pops that `RET` discards, does not.

**Why:** a mechanical per-opcode reference plus a whole-body invariant together catch a modelling error at the opcode that caused it and at the body that exposes it.

**How to apply:** when the stack does not balance, check the fixed-shape opcodes against `stackInc` first, then look for a register opcode modelled as a push ([[registers-not-stack]]). Related: [[lift-call-frame]].
