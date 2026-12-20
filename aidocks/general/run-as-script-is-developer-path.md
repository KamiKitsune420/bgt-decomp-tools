---
name: run-as-script-is-developer-path
description: Run from source, get_SCRIPT_COMPILED() is false, so a game takes its developer path, not the players' one; a window title is liveness, not behaviour
metadata:
  type: reference
---

Run a BGT script from source and `get_SCRIPT_COMPILED()` is false, and the run is a debug build besides, so a game takes its own uncompiled-build path rather than the one players see. A recovered game run as a script may therefore have no pack open, no voice configured, and loop through a developer menu, which reads like a decompiler bug and is not.

So a window title is a liveness check, that the module reached the engine, and nothing about whether the behaviour is right. Paladin reported its uncompiled-build prompt as a window title, then later the real title while the game was still unusable; the title moved for reasons unrelated to correctness, in both directions.

**Why:** diagnosing a recovered game by running it as a script blames the decompiler for the game's own developer path.

**How to apply:** exercise a recovery as a built executable (`bgt compile --build release`), or `bgt drive` it and read a value back, rather than trusting that it opened a window. An `alert` before a suspect `return` answers in one run what reading the source argues about for an afternoon. Related: [[compiling-is-not-meaning]].
