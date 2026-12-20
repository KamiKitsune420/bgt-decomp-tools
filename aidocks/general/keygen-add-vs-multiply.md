---
name: keygen-add-vs-multiply
description: The keygen round is v*=3 on 2012+ engines and v+=3 on BGT 1.0 and the 2011 engines; one instruction, read from the binary
metadata:
  type: reference
---

The keygen round is `v *= 3` on the 2012 and 2014 engines and `v += 3` on BGT 1.0 and the 2011 engines. That one instruction, `lea ebx,[ebx+ebx*2]` versus `add ecx, 3`, is the whole reason this toolkit once could not open an early title (issue #6).

For the stock seed the add generator never clamps: the appended bytes climb 20, 23, 26, up to 113, a plain arithmetic sequence, where the multiply variant collapses into a short repeating cycle (0x33 then 0x05, 0x0f, 0x2d repeating). The two share not one byte, so a pre-2012 title reads as "not a BGT executable" rather than as a corrupt one.

**Why:** both generators were read out of their installs instruction for instruction, identical except for this one op, so the difference is a reading rather than a guess ([[read-the-reader]]).

**How to apply:** both variants are searched, the verified one first, so a build that adds cannot be re-described as one that multiplies. The change dates to between September 2011 and February 2012 ([[engine-version-timeline]]).
