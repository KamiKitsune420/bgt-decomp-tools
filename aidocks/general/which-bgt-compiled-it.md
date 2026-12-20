---
name: which-bgt-compiled-it
description: BGT 1.0 has no default arguments, so a recovered module cascades under it and compiles under 1.3; detect the install, and repoint the shell verbs
metadata:
  type: reference
---

BGT 1.0 has no default arguments at all, so a recovered module that uses them wherever the original did cascades under 1.0 with errors that read exactly like a broken decompilation (`Expected ')' or ','` at the `=`), and compiles cleanly under 1.3. `bgt_compile.capabilities()` answers which install this is, from two markers that must agree: the engine registers its own functions with default arguments, and it carries the diagnostics for a bad one. The answer is cached per install, because asking launches the compiler and a rejection draws a modal dialog.

The shell verbs are the other half. BGT's installer registers five verbs for a `.bgt`, and installing 1.0 after 1.3 leaves `open`, `run` and `compile` pointing at 1.0, so a project that compiles here fails on a double-click. `bgt verbs --repoint` fixes it in `HKEY_CURRENT_USER` (no administrator, and HKCU wins over HKLM), and `--restore` removes the override structurally.

**Why:** a hundred `Expected ')' or ','` errors on a double-click is how this was reported, and it was the wrong engine, not a bad recovery.

**How to apply:** report which `bgt.exe` a compile used, and that it cannot parse a default argument when that is the cause. Related: [[compiler-is-a-gui-judge]].
