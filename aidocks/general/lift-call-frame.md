---
name: lift-call-frame
description: Arguments are pushed last to first and the receiver is pushed last; pop the callee's declared arity from the top, and residue sits underneath
metadata:
  type: reference
---

The call frame, top of stack first, as `asCContext::CallSystemFunction` consumes it: `this` (methods only), then a return address (only when the callee returns a value type on the stack, `DoesReturnOnStack`), then the arguments. Arguments are pushed last to first, so arg0 is on top and the deepest is argn-1. The receiver is pushed last, for ordinary methods as well as constructors.

Two special cases. `ALLOC` is the one inversion: its destination address is the deepest slot, because the constructor pops its own arguments before ALLOC pops the address. A `?&in` argument is two slots: the value, above the `TYPEID` pushed first.

**Why:** each of these replaced a rule that read plausibly and was wrong, for example rendering every multi-argument call reversed, which survived review because positional names gave nothing to check the order against.

**How to apply:** pop the callee's declared arity from the top, so residue from an imperfectly modelled construct sits underneath and is skipped rather than swept into the argument list. Confirm the frame against `MakeFunctionCall` in the binary. Related: [[registers-not-stack]], [[stackinc-checks-the-lift]].
