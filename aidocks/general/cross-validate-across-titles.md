---
name: cross-validate-across-titles
description: BGT games share one runtime, so a change that fixes one title and breaks another is wrong; measure every decoder or lifter change across several
metadata:
  type: feedback
---

A BGT game is the same runtime with a different compiled module appended, so a format or decompiler change that improves one title and breaks another is wrong. `bgt validate` runs the whole pipeline over two or more titles and compares stage by stage; run it before assuming a new title matches the ones already working.

Crazy Party is the canary for structurer and fold changes: its residual-goto count caught three rejected fold thresholds in turn (14 to 30, then 44, then 90). A change that holds every title's goto count, split verification and call count is correctly scoped; one that moves them on a single title is not.

**Why:** one title is not evidence. Paladin recovered well while its default-argument order was wrong, because Psycho Strike had too few defaults for the bug to show.

**How to apply:** measure a change across the corpus by line count, residual gotos, split verification and calls read back, and diff the rendered output rather than trusting equal counts, because equal counts have hidden badly wrong output before. Related: [[a-metric-can-be-confidently-wrong]], [[one-change-at-a-time]].
