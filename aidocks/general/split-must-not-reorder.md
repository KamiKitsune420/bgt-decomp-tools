---
name: split-must-not-reorder
description: A recovered project is its files concatenated in include order, so the split must not reorder declarations; verify against the one-file render
metadata:
  type: reference
---

`#include` is textual in BGT, so a recovered project is exactly its files concatenated in include order. `bgt_project.verify` compares that concatenation against the single-file render, because moving a declaration can change global initialisation order, which compiles perfectly and then behaves differently.

A mismatch is reported as a problem rather than refused, so the project is still there to read, and `recovery.json` records `verified: false`. It earned its keep on Manamon 2, the only title to fail it: a 71-line namespaced block emitted fifty thousand lines early, which the concatenation check was the only thing that noticed.

**Why:** a reordered declaration is invisible to a compile and to the counts; only comparing the split against the whole settles it.

**How to apply:** keep the split order-preserving and let `verify` assert it; for a debug build, re-render the one-file source from the recorded file-and-line order so the check stays exact ([[debug-vs-release-names]]). Related: [[entry-script-must-declare-something]], [[layers-self-verify]].
