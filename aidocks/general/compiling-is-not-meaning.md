---
name: compiling-is-not-meaning
description: Recovered source that recompiles is valid, not equivalent; run it and compare against the original to catch what compiles and lies
metadata:
  type: feedback
---

Output that recompiles is valid BGT, not the same program. A dropped `@h.item = b`, an out argument converted before the call that fills it, and a `?&in` handle passed as a copy all compiled cleanly and were wrong. Running the result and comparing it against the original caught each one.

A clean compile is the weakest real check. Stronger, roughly in order of cost and strength: `bgt audit` (callees, literals and numeric constants against the bytecode, costs nothing), `bgt libcheck` (against BGT's own library source), `bgt roundtrip` (recompiled bytecode against the original, body by body), `bgt oracle` (a known-answer source round-tripped through the engine), and `bgt drive` (run the recovered functions with keys held and read a value back).

**Why:** the worst defects here compile, run, open a window with the right title, and do the wrong thing. Several were found only by running the code or by pressing a key.

**How to apply:** never report a recovery as correct on a clean compile alone; run an audit, and where it matters drive or round-trip it. Related: [[validate-against-external-source]], [[cross-validate-across-titles]].
