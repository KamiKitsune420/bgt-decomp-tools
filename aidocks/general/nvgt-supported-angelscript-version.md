---
name: nvgt-supported-angelscript-version
description: The nvgt half's compatibility is set by the AngelScript version (2.37-era), not the NVGT release number; a newer AngelScript is rejected, and the round-trip tests auto-find an nvgt.exe so a too-new one fails rather than skips
metadata:
  type: project
---

Compatibility is governed by the **AngelScript version** a build bundles, not by the **NVGT release number** — two separate axes that are easy to conflate. NVGT release numbers (0.89.1beta, 0.89.5beta, 0.90dev) version the product; AngelScript versions (2.37, 2.38, 2.40) version the scripting engine, and that is what sets the bytecode format `asreader` must match. Judge compatibility by the AngelScript version.

The `nvgt/` half reads **AngelScript 2.37-era** modules (64-bit flags). doc/nvgt.md records the merge as verified against the NVGT release labelled 0.90.0-dev (2026-09-15). A build whose AngelScript is newer is not understood: `read_module` fails under both profiles with "unknown kind byte" or "datatype back-reference out of range". The `legacy` mode in `asreader` is BGT's 32-bit AngelScript token numbering, not a legacy NVGT engine; do not conflate that either.

The user keeps two local NVGT trees:

- **Legacy-NVGT** — a modified fork of Sam Tupy's 0.89.1beta (the last stable before he moved to GitHub releases for 0.90dev), since updated to 0.89.5beta; BASS audio engine. Its built exe reports **AngelScript 2.38.0 WIP**. This is the near-matching line the repo effectively supports.
- **Modern-Nvgt** — the miniaudio audio engine, **AngelScript 2.40.0 WIP** (24000). Ahead of the reader, so its bytecode is rejected.

Because Legacy is a modified fork, its bundled AngelScript (2.38 WIP) need not match whatever mainline 0.90.0-dev shipped, so the NVGT release number alone does not settle compatibility. Confirmed: 2.40 is rejected. NOT confirmed: that 0.89.5beta (2.38) round-trips fully green — only that it is the right line.

`tests/nvgt/test_roundtrip_behavior.py` (and `bgt nvgt libcheck`) auto-find an nvgt.exe via `nvgt_compiler.find_exe()` (NVGT_COMPILER, else C:\nvgt). A too-new engine therefore makes these tests FAIL, not skip, because it exports bytecode the 2.37 reader cannot parse. With no engine installed, `find_exe()` returns nothing and they skip — the clean baseline, and what a Windows machine without C:\nvgt sees.

**Why:** on 2026-12-21 a clean baseline showed 4 failures in test_roundtrip_behavior.py with that parse error, because C:\nvgt pointed at a build newer than the 2.37 target (the Modern 2.40 WIP engine), not any repo regression. The other ~1218 tests passed.

**How to apply:** to run the behavioural round-trips green, point NVGT_COMPILER at a 2.37-era build (the Legacy line), or run with no engine so the four skip. Judge compatibility by the AngelScript version, not the NVGT release label. Never read the parse failure as a repo bug; it is an unsupported-engine-version symptom — [[check-the-instrument-ran]]. Related: [[nvgt-unverified-packaging]], [[angelscript-2.25-and-2.26]].
