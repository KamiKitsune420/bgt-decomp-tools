---
name: two-places-one-question
description: When two code paths answer the same question and one is stricter or blind, they drift; make it one function both call
metadata:
  type: feedback
---

A question answered in two places, with one copy stricter or blind, is the single most recurring bug shape in this toolkit:

- the global-pointer encoding was decided in both `as_disasm` and `bgt_asir`.
- `_short_circuit_slots` and a fold rule both asked whether an object slot was written, and only one of them counted a write through a behaviour.
- the string factory's two spellings (`_string_factory_` and `$str`), and the delegate factory's (`%delegate_factory` and `$dlgte`), each had to be known in every place that matched the name.
- the drive harness built a column name for the header and for the lookup separately, so a quote in a watch expression matched neither.

**Why:** two models of one fact drift silently, and the drift surfaces far from its cause.

**How to apply:** when you find yourself answering the same question in a second place, make it one function both call and keep only the counting local to each caller. A test that pins "both places agree" is cheap insurance. Related: [[read-the-reader]].
