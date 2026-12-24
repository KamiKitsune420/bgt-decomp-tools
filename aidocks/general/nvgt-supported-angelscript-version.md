---
name: nvgt-supported-angelscript-version
description: The nvgt reader carries named bytecode profiles (current 2.39-era, as238 for NVGT 0.89.5beta/AngelScript 2.38, legacy 32-bit); 0.89.5beta now runs the engine-backed round-trips green; the AngelScript version string is unreliable, judge by running
metadata:
  type: project
---

Compatibility is governed by the **AngelScript version** a build bundles (its
bytecode format), not the **NVGT release number** — easy-to-conflate, separate
axes. NVGT releases (0.89.1beta, 0.89.5beta, 0.90dev) version the product;
AngelScript (2.38, 2.39, 2.40) versions the scripting engine.

The `nvgt/` half reads modules through named bytecode profiles
(`asreader.BytecodeProfile`), one picked per module by the exact-EOF landing:

- **current_64bit_flags** — a 2.39-era build (anjo76/angelscript 3fc00a6, the
  reader's modern reference; 23900 "2.39.0 WIP"), 64-bit flags.
- **as238_64bit_flags** — NVGT 0.89.5beta, AngelScript 2.38.0 WIP: 64-bit flags
  with otherwise-legacy serialization (legacy token numbering, no enum
  underlying-type token, no try/catch stackSize, no global-function flags byte,
  pre-argCount CALLSYS/ALLOC/CallPtr). Added 2026-12-23; pin and the
  field-by-field derivation in [[angelscript-238-build-pin]] and the plan
  [[angelscript-2.38-reader-support]].
- **legacy_32bit_flags** — an older 32-bit-flags build (BGT-era token numbering;
  not a legacy NVGT engine as such, it is the 32-bit-flags format).

A build whose AngelScript has NO matching profile is rejected: `read_module`
fails under every profile with "unknown kind byte" or "datatype back-reference
out of range". The Modern miniaudio line (AngelScript 2.40.0 WIP) is such a
build — its 2.40 reader is parked ([[parked-nvgt-2.40-reader-and-writer]]).

SECOND requirement: the engine-backed tests also need a build whose **standard
library is recent enough** to compile the fixtures (they call e.g.
`file_put_contents`).

Local-build status (retested 2026-12-23):

- **nvgt 0.89.5beta** (reports "2.38.0 WIP", builds AngelScript 371fff1d): runs
  the behavioural round-trips GREEN via the as238 profile — 31 passed in
  `test_roundtrip_behavior`, and `bgt nvgt libcheck` scores 56/60 with 0
  decompiler errors and 0 unhandled opcodes. This is the reader's 2.38 oracle;
  point `NVGT_COMPILER` at `user/engines/nvgt0.89.5beta/release/nvgt/nvgt.exe`.
- **nvgt 0.89.1beta** (Oct 2024, also reports "2.38.0 WIP"): fixtures do not
  compile — "No matching symbol 'file_put_contents'". Stdlib too OLD; errors in
  test setup before the decompiler runs.
- **Modern-Nvgt** (miniaudio, AngelScript 2.40.0 WIP): bytecode rejected — no
  2.40 profile yet.

The "2.38.0 WIP" string is UNRELIABLE: both 0.89.x builds report it although
their stdlibs differ. Do not trust the string to judge compatibility — run the
tests.

Baselines: the engine-INDEPENDENT tests (synthetic/owned fixtures) pass with any
build or none. No engine installed: whole suite **1200 passed, 98 skipped** (the
engine-backed ones skip). With 0.89.5beta via `NVGT_COMPILER`: **1229 passed, 66
skipped, 3 xfailed** (the xfails are known rendering defects, not 2.38 issues).

`tests/nvgt/test_roundtrip_behavior.py`, `test_library_recovery.py` and `bgt
nvgt libcheck` auto-find an nvgt.exe via `nvgt_compiler.find_exe()`
(NVGT_COMPILER, else C:\nvgt, etc.). A build with no matching profile FAILS
(unparseable bytecode); a too-old stdlib ERRORS (fixtures will not compile); none
installed SKIPS.

**Why:** before 2026-12-23 the nvgt reader had only current and legacy profiles,
so 0.89.5beta's 2.38 modules failed at `read_module` and the round-trips could
not run green on any of the user's local builds. The as238 profile closed that;
0.89.5beta is now the supported 2.38 oracle.

**How to apply:** to run the behavioural round-trips green, point NVGT_COMPILER
at the 0.89.5beta build (as238), or run with no engine so they skip. Judge by
running, not by the version string. Never read a parse failure or a
missing-symbol compile error here as a repo bug; it is an engine/stdlib mismatch
— [[check-the-instrument-ran]]. Related: [[nvgt-unverified-packaging]],
[[angelscript-2.25-and-2.26]].
