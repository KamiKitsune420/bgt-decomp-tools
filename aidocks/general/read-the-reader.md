---
name: read-the-reader
description: Read the format out of the game's own asCReader / pack::create in the binary; never infer a layout from byte patterns
metadata:
  type: feedback
---

When a format detail is in question, read it out of the binary's own reader — `asCReader::ReadInner` for a module, `pack::create` for a pack — or, for NVGT, its published source. The exact record layout for the build in front of you is statically linked into that executable, so transcribe the branch from Ghidra rather than inferring it from byte patterns.

This is not a style preference. Inferring layouts from byte patterns reliably produces answers that are confident, plausible and wrong: a signature model built that way once parsed at 92.5% while being wrong about three separate fields, because in the common case two counts were zero and the layout happened to coincide.

**Why:** every format detail in this toolkit was recovered this way, and every shortcut that guessed instead cost a desync that read as success until a specific title broke it.

**How to apply:** when the format is in question, read the engine; when your own reader is in question, lean on the self-verifying checks ([[layers-self-verify]]). The Ghidra workflow and the function addresses are in `doc/bgt_internals.md` and `doc/ghidra_workflow.md`.
