---
name: entry-script-must-declare-something
description: BGT writes no executable for a script section it calls empty, so the entry script must inline a prefix up to the first real declaration, not only includes
metadata:
  type: reference
---

BGT writes no executable at all for a script section it considers empty: it shows a modal "the script section is empty" warning, waits on it, and produces either no file or a truncated stub with no `xproc10` trailer that Windows then refuses to launch. An entry script of nothing but `#include` lines triggers this.

So the entry script carries an inline prefix of the module's own declarations ahead of its includes (`inline_prefix`), taking as many sections from the front as it needs until one actually declares something. Inlining a `types.bgt` that holds only the decompiler's comment banner is not enough; the prefix must reach a real declaration.

**Why:** a clean compile report with no executable looks exactly like success, which is why `bgt compile --build` must check the artifact exists and is newer, not the report.

**How to apply:** `#include` is textual, so an inlined prefix moves nothing and `verify` still holds ([[split-must-not-reorder]]); a `main()` inside an included file runs. Related: [[compiling-is-not-meaning]].
