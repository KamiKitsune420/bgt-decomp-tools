---
name: reduced-divisor-cascade-open
description: OPEN — a time cascade divides by an already-reduced value (ms_to_readable_time answers wrong); wants a bgt oracle shape before any fix
metadata:
  type: project
---

Air Puck's `ms_to_readable_time(90000)` answers "30 seconds" where it is a minute and a half, because `minutes = seconds / 60` folds into the `MOD` that reduces `seconds`, landing after `seconds %= 60`, so minutes, hours and the rest all come out zero.

The mechanism is a web with one reaching definition, which `_web_is_a_variable` reads as a temporary and folds. A debug build records which slots the source named and could answer directly, but a release build folds the same cascade the same way under the name `local_4`.

**Why:** it compiles, runs, and reads fluently; only running the function with a known answer caught it, which is what `bgt drive` is for.

**How to apply:** not fixed, and the first step is a `bgt oracle` shape (the same cascade in a release build), because no title in the corpus has been asked to compute one, so it is unknown whether this is general or two titles' luck. Fix nothing until the oracle says. Related: [[compiling-is-not-meaning]], [[debug-vs-release-names]].
