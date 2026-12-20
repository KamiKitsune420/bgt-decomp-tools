---
name: keep-repo-free-of-game-files
description: This repo ships only the docs and the Python tools — no game files, no extracted binaries, no per-title findings; scratch output goes elsewhere
metadata:
  type: feedback
---

This folder ships only its documentation and the Python tools. It holds no game files, no extracted binaries and no per-title findings; those belong in the working folder for the game in hand. Everything here is reproducible from a game executable in one command.

The test suite runs on synthetic inputs and owned fixtures only, so it runs anywhere with no game present.

**Why:** the tools are general-purpose and must stay so. A shipped binary or a per-title finding in the repo couples it to one game and bloats it.

**How to apply:** put intermediate results and scratch scripts in a scratch directory outside the repo, not at the repo root. `New File.txt` and `New File2.txt` at the root are the user's own scratchpad; leave them alone. Related: [[aidocks-memory-layout]].
