---
name: one-change-at-a-time
description: Two changes in flight is one measurement of neither; freeze or stash a baseline so a delta is attributable to the change that caused it
metadata:
  type: feedback
---

Measure one change at a time. Two unrelated changes in the tree at once make the measurement attribute both to whichever you were thinking about: a libcheck run once read 147 to 145, and the real cause was a different decompiler change sitting in the tree, not the one under test.

A delta is only a delta against the base it was actually measured from. A line change published as +118 was really +68, because the baseline predated a committed change the run had also picked up.

**Why:** the whole-corpus measurement is how fold and structurer changes are judged, and it is worthless if the baseline is contaminated by a second change.

**How to apply:** freeze a copy of the committed `tools/` tree and point the run at it for the baseline, or stash the working change, so before and after differ only by the change under test. Related: [[cross-validate-across-titles]].
