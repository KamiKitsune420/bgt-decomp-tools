---
name: a-resolver-returning-a-placeholder-isnt-resolving
description: A field that parses to EOF can still be the wrong field; a resolver that yields a placeholder counts as unresolved, not resolved
metadata:
  type: feedback
---

A field that parses cleanly all the way to EOF can still be the wrong field, and a resolver that returns a placeholder is not resolving. `ALLOC`'s operand parsed as a function index and resolved to a real function, the wrong one, matching the allocated type in only 322 of 15,619 sites until the one-based rule was read from the binary. `usedObjectProps` read as indices rendered `class::prop[11939]`, and that placeholder still counted as "resolved".

**Why:** "it parses" and "it resolves to something" are both satisfied by wrong readings; only a reading whose result means something is right.

**How to apply:** judge a resolver by whether its output is semantically consistent, the property belongs to its owner, the operand saturates its table, the callee's owner matches the allocated type, not by whether it produced a value at all. Related: [[a-metric-can-be-confidently-wrong]], [[layers-self-verify]].
