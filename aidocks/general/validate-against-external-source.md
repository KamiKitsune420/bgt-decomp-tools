---
name: validate-against-external-source
description: Score the decompiler against source nobody here wrote — BGT ships its own library — rather than eyeballing output that looks plausible
metadata:
  type: feedback
---

BGT ships the source of several standard-library classes in its install `include/*.bgt`, so a lifter or decompiler can be scored objectively against it instead of spot-checked against output that reads well. `bgt libcheck` compares every function that appears once in both the shipped source and a recovered module: the call sequence in evaluation order, and the string literals as a multiset.

The known-answer oracle `bgt oracle` goes further still, because it writes the source itself, then compiles and runs it both directly and through a recovery, so the expected answer was fixed before the bytecode existed. A game handed over with its own source (rage room, constant velocity, the cs client and server) is the strongest version of the same idea.

**Why:** output that looks plausible is exactly how a confident wrong rendering hides; a differential against source you did not write does not care how plausible it looks.

**How to apply:** when changing the lifter or decompiler, run `bgt libcheck --decompiler` and read each surviving difference as a lead, re-checking it after the change, since a "differs" line is a statement about the decompiler as much as about the game. Related: [[compiling-is-not-meaning]], [[cross-validate-across-titles]].
