---
name: early-recovery-defects-open
description: OPEN — a few early and beta recoveries are still wrong: Palace Punch-up's string@ locals, Aliens attack's undeclared tmpN, Perilous Hearts' conversion errors
metadata:
  type: project
---

A few recoveries in the early and beta generations are still wrong and known, none blocking reading or rewriting:

- Palace Punch-up (the 2010 beta) declares `string@` locals, invalid in both engines; 281 of its NVGT-conversion errors are that, and it is the only title with any. Not run down.
- Aliens attack has about 180 undeclared `tmpN` aliases. These are slots the body reads elsewhere, so the borrowed-handle fold correctly declines; what is missing is the declaration, and `objVariableTypes` has the type.
- Perilous Hearts converts at about eight errors that are the 2011 generation's own: a handle compared with the literal `0` where the rule says a zero meeting a reference type is `null`, a `const` assigned to a handle-array, and paths that do not return on every branch.

**Why:** these are recovery-quality gaps specific to the pre-2012 and beta generations, surfaced by the NVGT console compiler ([[tonvgt-nvgt-compiler-is-free-check]]), not defects in reading or rewriting.

**How to apply:** each is written up with its diagnosis in doc/bgt_internals.md; a fix is a decompiler change and wants the five-title measurement. Related: [[early-module-format]], [[pushed-slot-naming-open]].
