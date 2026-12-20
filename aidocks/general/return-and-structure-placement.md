---
name: return-and-structure-placement
description: Structuring is real CFG analysis; a return is placed where a register load flows only to cleanup and RET, and a branch-over guards the fallthrough
metadata:
  type: reference
---

Structuring is real control-flow analysis: a CFG, iterative dominators and post-dominators, natural loops from back edges, then nested `if`/`else`/`while`/`do-while`. Returns are placed where the source put them: `return x` compiles to the value moved into the register and a jump to the function's single exit, which runs only cleanup before `RET`, so a register load that flows only through cleanup to `RET` emits `return x;` on the spot rather than deferring to the final `RET`.

Three shapes each decide whether the output is right, and each was wrong first:

- branch-over is the common case: the compiler emits `if (!c) goto after;` around a guarded block, so the branch targets the reconvergence point and the guarded body is the fallthrough.
- a header that is also the latch is a `do-while`, not a `while`.
- a pre-tested loop re-evaluates its condition every iteration, so whatever the header computes stays inside the loop.

Arms that never rejoin (both end in their own `return`) keep the compiler's order, which is the source's.

**Why:** reading the jump as written, rather than as a branch-over, yields an empty `if` with the body dangling after it, valid structure that is wrong about what is conditional.

**How to apply:** emit `return x;` where a register load reaches `RET` through cleanup only; treat a guarded block as the fallthrough of a negated branch. Related: [[comparisons-are-two-part]], [[registers-not-stack]].
