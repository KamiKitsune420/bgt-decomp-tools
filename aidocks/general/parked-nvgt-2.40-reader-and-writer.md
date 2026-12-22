---
name: parked-nvgt-2.40-reader-and-writer
description: Parked for much later — the AngelScript 2.40 reader (miniaudio NVGT is a constantly moving target) and an NVGT module writer (none exists for any version; would cover 2.37 and 2.38)
metadata:
  type: project
---

Two pieces of NVGT work are parked for much later, kept out of the active 2.38
reader plan ([[angelscript-2.38-reader-support]]):

- AngelScript 2.40 reader. The miniaudio NVGT updates constantly, so 2.40's module
  format is a moving target; supporting it now would mean re-validating every time
  the engine changes. Revisit only if and when 2.40 settles into a stable release.
  See [[nvgt-supported-angelscript-version]].
- NVGT module writer. The NVGT half has no module writer for any version; one would
  cover 2.37 and 2.38 together. It is only needed to patch a compiled module in
  place (what bgt asm does on the BGT side), which the ordinary recover-to-source
  then recompile path does not require, so it is low priority.

**Why:** stated 2026-12-22. The dev wants both deferred well past the 2.38 reader
work, not carried as plan sections or an imminent plan.

**How to apply:** do not start either without the dev's say-so; when one is picked
up it gets its own plan ([[plan-section-numbering]]). Related:
[[angelscript-2.38-reader-support]], [[nvgt-supported-angelscript-version]].
