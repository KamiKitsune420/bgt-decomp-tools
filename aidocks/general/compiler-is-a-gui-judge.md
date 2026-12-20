---
name: compiler-is-a-gui-judge
description: bgt.exe runs the script and reports through a GUI window read via UI Automation; a clean exit is not a clean compile, and asking costs a modal dialog
metadata:
  type: reference
---

`bgt.exe` takes a script path and runs it; there is no console mode and no switches beyond `-c` and `-C`. It reports compilation through a window of its own class (`bgtgame`) with no child controls, exposed only to the accessibility tree, so `bgt_compile` launches it and reads the report through UI Automation. Traps, each learned the hard way:

- a clean exit is not a clean compile: some modules crash the compiler silently (read as success), so a compile-only check must disarm `main` or a successful compile looks like a hang, and the report text must be parsed before the exit code is believed, because the engine reports and then exits.
- a second report window used to wipe the first on a warning-only compile, so report text must accumulate across windows.
- one compiler at a time (two cannot both be read), so checks take a lock, and the `nodriver` outcome carries its reason.

**Why:** reading the exit code first once turned Psycho Strike's 33 errors into "compiled cleanly".

**How to apply:** asking costs a modal dialog on whoever is at the machine, so spend a whole-title compile deliberately; `bgt audit`, `bgt signatures` and `bgt drive` are the cheaper questions. Related: [[compiling-is-not-meaning]], [[which-bgt-compiled-it]].
