---
name: nvgt-supported-angelscript-version
description: The NVGT half targets AngelScript 2.37-era (NVGT 0.90.0-dev); a newer engine's bytecode is rejected, and the round-trip tests auto-find an nvgt.exe so a too-new one fails rather than skips
metadata:
  type: project
---

The `nvgt/` half reads AngelScript 2.37-era modules (64-bit flags), verified against NVGT 0.90.0-dev (see doc/nvgt.md). A newer engine's module format is not understood: `read_module` fails under both profiles with "unknown kind byte" or "datatype back-reference out of range". The `legacy` mode in `asreader` is BGT's 32-bit AngelScript token numbering, not a legacy NVGT engine; do not conflate the two.

The user keeps two local NVGT source trees, on different AngelScript versions:

- Legacy-NVGT (BASS engine): built exe reports AngelScript 2.38.0 WIP — the line this repo effectively supports.
- Modern-Nvgt (miniaudio engine): AngelScript 2.40.0 WIP (24000) — ahead of the reader, so its bytecode is rejected.

`tests/nvgt/test_roundtrip_behavior.py` (and `bgt nvgt libcheck`) auto-find an nvgt.exe via `nvgt_compiler.find_exe()` (NVGT_COMPILER, else C:\nvgt). A too-new engine therefore makes these tests FAIL, not skip, because it exports bytecode the 2.37 reader cannot parse. With no engine installed, `find_exe()` returns nothing and they skip, which is also how CI (no nvgt.exe) behaves.

**Why:** on 2026-12-21 a clean baseline run showed 4 failures, all in test_roundtrip_behavior.py, with that parse error. The cause was C:\nvgt pointing at a build newer than the 2.37 target (the Modern 2.40 WIP engine), not any repo regression. The other 1218 tests passed.

**How to apply:** to run the behavioural round-trip suite green, point NVGT_COMPILER at a 2.37-era build (the Legacy line), or run with no engine so the four skip. Never read the parse failure as a repo bug; it is an unsupported-engine-version symptom — [[check-the-instrument-ran]]. Related: [[nvgt-unverified-packaging]], [[angelscript-2.25-and-2.26]].
