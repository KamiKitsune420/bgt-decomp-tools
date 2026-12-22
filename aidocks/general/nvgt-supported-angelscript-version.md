---
name: nvgt-supported-angelscript-version
description: The engine-backed nvgt tests need a 2.37-era build with a recent stdlib (NVGT 0.90.0-dev); the AngelScript version string is unreliable, and none of the user's local builds runs them green
metadata:
  type: project
---

Compatibility is governed by the **AngelScript version** a build bundles (its bytecode format), not the **NVGT release number** — easy-to-conflate, separate axes. NVGT releases (0.89.1beta, 0.89.5beta, 0.90dev) version the product; AngelScript (2.37, 2.38, 2.40) versions the scripting engine. The `nvgt/` half reads **AngelScript 2.37-era** modules (64-bit flags); a newer one is rejected, `read_module` failing under both profiles with "unknown kind byte" or "datatype back-reference out of range". (`asreader`'s `legacy` mode is BGT's 32-bit token numbering, not a legacy NVGT engine.)

There is a SECOND requirement: the engine-backed tests also need a build whose **standard library is recent enough** to compile the fixtures (they call e.g. `file_put_contents`). doc/nvgt.md records the suite as verified against NVGT 0.90.0-dev (2026-09-15), which uniquely pairs that newer stdlib with AngelScript 2.37.

Tested 2026-12-21 against the user's local builds; NONE runs the behavioural round-trips green:

- **nvgt 0.89.1beta** (Oct 2024, reports AngelScript "2.38.0 WIP"): fixtures do not compile — "No matching symbol 'file_put_contents'". Errors in test setup (28 errors), before the decompiler runs. Stdlib too OLD.
- **nvgt 0.89.5beta** (modified-fork line, reports "2.38.0 WIP"): compiles the fixtures, but exports bytecode the 2.37 reader cannot parse (6 failures at `read_module`). AngelScript too NEW.
- **Modern-Nvgt** (miniaudio, AngelScript 2.40.0 WIP): bytecode rejected, same as 0.89.5beta.

The "2.38.0 WIP" AngelScript string is UNRELIABLE: both 0.89.x builds report it although their stdlibs differ. Do not trust the string to judge compatibility — run the tests.

The engine-INDEPENDENT NVGT tests (synthetic/owned fixtures) pass with any build or none (~281-303 per run). With no engine installed, the engine-backed ones skip — the clean whole-suite baseline (1197 passed, 98 skipped).

`tests/nvgt/test_roundtrip_behavior.py`, `test_library_recovery.py` and `bgt nvgt libcheck` auto-find an nvgt.exe via `nvgt_compiler.find_exe()` (NVGT_COMPILER, else C:\nvgt). A too-new build FAILS (unparseable bytecode); a too-old one ERRORS (fixtures will not compile); none installed SKIPS.

**Why:** on 2026-12-21, runs against the user's 0.89.1beta, 0.89.5beta and Modern builds each failed the engine-backed tests for the reasons above — all engine version/stdlib mismatches, not repo regressions.

**How to apply:** to run the behavioural round-trips green, use the NVGT 0.90.0-dev-era build the suite was verified against (newer stdlib AND AngelScript 2.37) via NVGT_COMPILER; otherwise run with no engine so they skip. Judge by running, not by the version string. Never read a parse failure or a missing-symbol compile error here as a repo bug; it is an engine mismatch — [[check-the-instrument-ran]]. Related: [[nvgt-unverified-packaging]], [[angelscript-2.25-and-2.26]].
