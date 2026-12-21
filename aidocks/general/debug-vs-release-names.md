---
name: debug-vs-release-names
description: A release (-C) build strips file names, local/param names and line numbers; a debug (-c) build keeps them, and ten shipped titles here are debug
metadata:
  type: reference
---

Beyond function, class, property and enum names and string literals, what survives depends on the switch the author used. A release build (`-C`, `noDebugInfo = 1`) strips the source file names, the local and parameter names, and line numbers: locals read as `local_4`, parameters as `arg0`, and the project comes out under generated file names. A debug build (`-c`, `noDebugInfo = 0`) keeps all of it, and the recovery lays the project out under the real file names with the author's own local and parameter names.

Ten shipped titles here are debug builds: Air Puck's client and server, Build to Survive's three, the four early Swedish titles, and Screaming Strike. For a release build `bgt files` reconstructs the file structure from declaration order; the game's own file names live only in debug info and are otherwise gone for good.

Five of the ten predate the choice: release builds did not exist until BGT 1.2 (the second half of 2012), so every pre-1.2 build — the four early Swedish titles and Screaming Strike — kept its debug information by necessity rather than by the author's choice ([[engine-version-timeline]]).

**Why:** a debug build changes what the recovered text looks like, and three rules that read that text had never seen a real local name until Air Puck, so every free check passed while the compiler reported 135 errors.

**How to apply:** check `noDebugInfo` first and, for a debug build, expect and use the real names (and watch for name clashes and shadowing the extra names introduce). Related: [[compiling-is-not-meaning]], [[split-must-not-reorder]].
