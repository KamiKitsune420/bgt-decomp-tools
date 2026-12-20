---
name: modelled-opcodes-not-noops
description: REFCPY, STOREOBJ/LOADOBJ, CallPtr and ClrVPtr are statements, not no-ops or bare pops; modelling them as either dropped real code
metadata:
  type: reference
---

Several opcodes modelled as no-ops or bare pops were dropping real statements:

- `REFCPY` is a handle assignment: it pops the destination, copies the handle now on top into it, and leaves that source on the stack for `RET` to discard. As a bare pop, `pool = sound_pool(500)` lifted to an empty body; it reads `@pool = v2;`. `RefCpyV` is the same into a variable.
- `STOREOBJ` and `LOADOBJ` move the object register (where handles are returned) to and from a variable; as no-ops, variables appeared from nowhere and a factory returned the wrong value.
- `CallPtr` calls the funcdef held in a variable; its `stackInc` of -1 is the depends-on-callee marker, not a literal pop, so it consumes the funcdef's declared arguments.
- `ClrVPtr` nulls a handle, so it reads `@v = null;`.

**Why:** an opcode that leaves no visible effect in the lift is usually one that was modelled as a pop when it is really a store.

**How to apply:** model each opcode's real effect on the stack and registers; the empty-stack-at-RET check ([[stackinc-checks-the-lift]]) is what surfaces one left as a no-op. Related: [[registers-not-stack]].
