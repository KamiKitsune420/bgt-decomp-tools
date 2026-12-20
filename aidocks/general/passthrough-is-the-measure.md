---
name: passthrough-is-the-measure
description: An unmodelled opcode is emitted as a counted comment, never dropped; the passthrough count says how much is really recovered, so count both spellings
metadata:
  type: reference
---

An opcode the lifter cannot model is emitted as `/* OPCODE ... */` and counted, never silently dropped, because a lifter that omits what it cannot model reads better and means less. So the passthrough count is the number that says how much is really recovered; it is zero across the four main titles.

The decompiler path spells an unhandled opcode differently, `// NAME (unhandled)`, and a counter that looks for only one spelling undercounts. Aliens Attack reported 0 unmodelled beside 330 dropped instructions for exactly that reason.

**Why:** a count that aggregates nothing is honest only if it counts every form of the thing; two spellings of "unhandled" is the same two-places trap as `$beh0` versus `_beh_0_`.

**How to apply:** emit and count the unmodelled opcode rather than dropping it, and make the counter match every spelling. Related: [[two-places-one-question]], [[check-the-instrument-ran]].
