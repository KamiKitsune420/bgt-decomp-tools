---
name: angelscript-2.38-reader-support
description: Plan to extend the NVGT reader to AngelScript 2.38 (validated against nvgt 0.89.5beta); the 2.40 reader and an NVGT writer are parked for much later in their own note
metadata:
  type: project
---

# AngelScript 2.38 reader support

Opened 2026-12-22, planned (not started). Extend the `nvgt/` half's reader to read
AngelScript 2.38 modules, so games built with the 0.89.x (2.38) NVGT line
decompile. Sections are numbered per [[plan-section-numbering]], each with a
status; validation uses the user's nvgt 0.89.5beta as the runtime oracle.
Background and the version landscape: [[nvgt-supported-angelscript-version]].

Scope, settled 2026-12-22:

- AngelScript 2.38 only, and the reader only.
- Existing BGT 2.25-2.28 and NVGT 2.37 support is untouched; no NVGT rebuild.
- Parked for much later, in [[parked-nvgt-2.40-reader-and-writer]]: the AngelScript
  2.40 reader (the miniaudio NVGT is a moving target), and an NVGT module writer
  (there is none for any version today).

Execution order follows the section numbers, 1 through 6.

## 1. Pin the 2.38 source — STATUS: planned

- Check out AngelScript's tagged 2.38.0 release from the full clone at
  `user/libraries/angelscript` (remote anjo76/angelscript, complete history), plus
  the 2.37.0 tag as the baseline the current reader matches.
- Decision: start from the tagged 2.38.0 release, not the engine's exact
  "2.38.0 WIP" commit. The self-verifying parse against 0.89.5beta modules confirms
  the match; only if it fails to land exactly on EOF do we hunt the exact WIP commit.

## 2. Measure the reader diff and confirm scope — STATUS: planned

- Diff the asCReader side of `as_restore.cpp` between the pinned 2.37.0 and 2.38.0.
  Prior release-to-release measurement: ~257 changed lines across seven reader
  functions: ReadUsedFunctions (the one sizeable growth), ReadFunctionSignature,
  ReadFunction, ReadDataType, ReadTypeInfo, TranslateFunction, AdjustGetOffset.
- Decision: reader only. The asCWriter side is out of scope (the separate writer plan).

## 3. Check the opcode and token tables — STATUS: planned

### 3a. Discovery

- Because TranslateFunction changed, check `as_tokendef.h` and the bytecode
  instruction definitions between 2.37.0 and 2.38.0 for any new, removed or
  renumbered opcodes or tokens.

### 3b. Scope follow-through

- Decision: if 3a finds opcode or token changes, the lifter and decompiler fixes
  to handle them ARE in scope here. A reader that parses but a decompiler that
  mistranslates is the compile-and-lie failure ([[compiling-is-not-meaning]]). If
  3a finds none (the TranslateFunction change is offset bookkeeping only), there is
  nothing to do.

## 4. Add a 2.38 profile to asreader — STATUS: planned

- Transcribe the section-2 (and any section-3) changes as a NEW 2.38 profile
  alongside 2.37, never editing the working 2.37 path ([[read-the-reader]]).
- Decision: selection extends `read_module`'s existing trial loop, which tries each
  profile and keeps whichever lands exactly on EOF; add 2.38 to that set. Safe
  because 2.38's format genuinely diverges from 2.37 (a 2.38 module errors under the
  2.37 profile rather than mis-landing). Name the profile in the existing
  `bytecode_profile` style (current_64bit_flags / legacy_32bit_flags, so a 2.38 variant).

## 5. Validate against the 0.89.5beta oracle — STATUS: planned

- Point NVGT_COMPILER at the local 0.89.5beta engine (under `user/engines`).

### 5a. Behavioural fixtures first

- Require exact-EOF landing on exported modules, then the full round-trip via
  `tests/nvgt/test_roundtrip_behavior.py`: compile the fixture, decompile,
  recompile, run, compare.

### 5b. Library corpus for breadth

- Then `bgt nvgt libcheck` against 0.89.5beta (the ~50-module standard-library
  corpus). Expect a few includes marked unscored if they do not compile as shipped
  under 0.89.5beta, which is informative, not a failure ([[check-the-instrument-ran]]).

## 6. Regression guard — STATUS: planned

- Confirm the 2.37 path still parses unchanged (no regression) and the suite stays
  green with no engine.
- Decision: do NOT commit a 2.38 bytecode blob. 2.38 reading is validated by
  pointing NVGT_COMPILER at a local engine; `nvgt_compiler.find_exe` also falls back,
  in order, to an explicit --compiler/--nvgt arg, then NVGT_COMPILER, then the
  standard roots (~/Documents/GitHub/nvgt/release, C:\nvgt, C:\Program Files\nvgt),
  then nvgt on PATH. So anyone with a findable NVGT engine gets the 2.38 tests
  automatically; with none they skip. Keeps the tree blob-free. Revisit only if
  automatic 2.38 coverage for engine-less clones becomes wanted.
