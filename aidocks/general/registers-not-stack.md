---
name: registers-not-stack
description: The VM has value, object and reference registers, not just a stack; modelling register opcodes as stack pushes was the biggest source of imbalance
metadata:
  type: reference
---

The AngelScript VM has value, object and reference registers alongside the stack, and several opcodes touch those instead of the stack. `LoadThisR` and `LDG` load into the reference register, `WRTV*` writes through it, all with `stackInc` 0. `STOREOBJ` and `LOADOBJ` move the object register, where handles are returned, to and from a variable.

Modelling these as stack pushes was the single biggest source of stack imbalance: it stranded a value on every use and made `WRTV4` pop something unrelated, so the write landed on the wrong target. A reference-returning call leaves its address in the reference register, held until the `RDR`/`WRTV` that reads it, which turns a call plus a stray `ref` into one `v = totals[i]`.

**Why:** `stackInc` 0 is the tell that an opcode works through a register rather than the stack, and it is in the binary.

**How to apply:** model the three registers explicitly; do not treat a register load as a push. Related: [[lift-call-frame]], [[modelled-opcodes-not-noops]], [[stackinc-checks-the-lift]].
