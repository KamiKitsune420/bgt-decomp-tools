---
name: registered-name-is-per-build
description: An engine construct can have more than one registered name across builds; a registered name is a per-build field, and the cheap check is a literal search
metadata:
  type: reference
---

A registered engine construct can be spelled differently across builds, and a registered name is a per-build field like any other. Known pairs:

- the string factory: `_string_factory_` (BGT 1.3 and most) versus `$str` (Manamon 1's fork).
- the delegate factory: `%delegate_factory` versus `$dlgte`.
- the array template's list factory: `$list` versus `factstub`, and later `$fact` in the 2017 fork.
- the array template itself: `array` versus `_builtin_array_` in the 2010 beta.

Knowing only one spelling fails quietly: one unrecognised string-factory name rendered every string literal in a title as `string(<strlen>, "")`, which cascaded into 24,916 compiler diagnostics across one project.

**Why:** the name is a literal in the module, so which spelling a title uses costs one search to check, where assuming costs a whole-title compile to discover.

**How to apply:** when a construct is matched by name, know every spelling, and keep that knowledge in one place rather than in each matcher ([[two-places-one-question]]). Before assuming, grep the module for the literal. Related: [[per-build-reader-fields]].
