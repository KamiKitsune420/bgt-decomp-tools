---
name: early-recovery-defects-open
description: OPEN — Aliens attack still has undeclared tmpN aliases; Palace Punch-up's string@ and the 2011-2012 copied-string shapes are fixed
metadata:
  type: project
---

One early-generation recovery defect is still open, and it does not block reading or rewriting:

- Aliens attack has about 180 undeclared `tmpN` aliases. These are slots the body reads elsewhere, so the borrowed-handle fold correctly declines; what is missing is the declaration, and `objVariableTypes` has the type.

Fixed since this note was first written (#13):

- Palace Punch-up (the 2010 beta) declared `string@` locals, invalid in both engines — now 57 down to 0. It compiles cleanly and runs; its one remaining error is `network::setup_server` taking four arguments in the beta and three in 1.3, a beta API difference rather than a recovery defect.
- The copied-string shapes behind the 2011 and 2012 titles' conversion errors — Perilous Hearts, Ljudfarmen, Grodan Gun, Antony and the beta — where a value that was COPIED rather than constructed came back wrong. Each now recovers and compiles with its own engine.

**Why:** these are recovery-quality gaps specific to the pre-2012 and beta generations, surfaced by the NVGT console compiler ([[tonvgt-nvgt-compiler-is-free-check]]) and `bgt audit`, not defects in reading or rewriting.

**How to apply:** each is written up with its diagnosis and current per-title status in doc/bgt_internals.md; a fix is a decompiler change and wants the five-title measurement. Related: [[early-module-format]], [[pushed-slot-naming-open]].
