---
name: stock-library-substitution-rules
description: A recovered run matching a shipped include/*.bgt is replaced by that file, but only if its types, every member, every signature AND every body match
metadata:
  type: reference
---

BGT ships the source of several library classes, so a recovered run that declares what a shipped `include/*.bgt` declares is that file and is substituted for it, recovering the real parameter names and comments. But games edit the library constantly, and substituting over an edit silently replaces the game's code with the engine's, so every check must pass:

- the file declares no types of its own, or they conflict with types.bgt.
- every member exists in the stock file.
- every signature matches, parameter types and all.
- every body matches too; the cost of substituting over a real edit is not symmetric with keeping a decompiled copy, so a body difference blocks substitution.

Paladin's `sound_pool` matched every member and signature and differed in four bodies, so it was being replaced wholesale until the body check was added.

**Why:** names matching is not enough, and the asymmetry of costs is the whole argument: a wrong substitution loses the game's behaviour silently.

**How to apply:** strip `#include` and `funcdef` lines from a copied file, and still register it in the file list and ZIP, or it is written but missing from both. `bgt libcheck --decompiler` says which differing bodies are the game's edits. Related: [[split-must-not-reorder]], [[validate-against-external-source]].
