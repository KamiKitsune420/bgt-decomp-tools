---
name: early-lift-unsupported
description: OPEN — bgt early reads and recovers the 2010-2012 generation, but bgt lift / as_disasm do not fully support it (token numbering, _beh_4_, factory owner)
metadata:
  type: project
---

`bgt early` reads and recovers the 2010-2012 generation end to end, and `bgt audit` now reads it too (one operand rule was fixed), but `bgt lift` and `as_disasm` do not fully support it:

- the token numbering is four below the IR's where `as_disasm` applies 1.3's two, so every `void` reads as a bare type number.
- the per-method `_beh_4_` AddRef has no handling and shows as a call on the first line of every method.
- the early factory has no owner, so the type it constructs cannot be named.

**Why:** these are naming gaps on the disassembly path, not stepping gaps; the bodies decode and the audits are sound, which is why the lift is rough rather than broken.

**How to apply:** use `bgt early` or `bgt recover` for a pre-2012 title; `bgt lift` is not for that generation yet, and it should say so rather than imply otherwise. Related: [[early-module-format]].
