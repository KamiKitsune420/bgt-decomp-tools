---
name: angelscript-238-build-pin
description: NVGT 0.89.5beta builds AngelScript from codecat/angelscript-mirror 270b98a3 (== anjo76/angelscript 371fff1d), ANGELSCRIPT_VERSION 23800 "2.38.0 WIP"; blob-verified, the source behind the as238 reader profile
metadata:
  type: reference
---

NVGT 0.89.5beta (the user's tsatria03/Legacy-NVGT fork) builds AngelScript from
a pinned commit, resolved for the 2.38 reader work: build/build_linux.sh's
`setup_angelscript` clones https://github.com/codecat/angelscript-mirror and
checks out `270b98a332faa57a747c9265086c7bce49c041d9`. That commit is
ANGELSCRIPT_VERSION 23800, ANGELSCRIPT_VERSION_STRING "2.38.0 WIP", dated
2024-07-29 ("Fixed compiler error on Linux with gnuc").

The user's local AngelScript clone is anjo76/angelscript, a different SVN mirror
whose hashes differ, so the pin maps to anjo76 commit `371fff1d` (same message,
same date). They are the SAME source, not merely similar: the git blob SHA of
sdk/angelscript/source/as_restore.cpp is identical across both mirrors
(400fe14ce9b1e2a0d8896e8a6f687187f865d842). A git blob is content-addressed, so
identical SHA is proof of byte-identical content — the same [[read-the-reader]]
rigor as the exact-EOF landing. No empirical byte-match fallback was needed.

This commit's as_restore.cpp (plus as_tokendef.h, as_bytecode.h, angelscript.h)
is the authoritative source behind `asreader.PROFILE_AS238`
([[angelscript-2.38-reader-support]]). Caveats found while pinning:

- The 2.38.0 WIP window is 130 commits with as_restore.cpp changing 10 times, so
  the exact pin matters; the window alone is not one format.
- NVGT's `extra/plugin/external/fast/include/angelscript.h` shows "2.37.0 WIP" —
  a stale vendored plugin header, UNRELATED to the engine's AngelScript. A red
  herring; go by the build script's checkout.

See [[nvgt-supported-angelscript-version]] for how this sits beside the reader's
other profiles and which local builds run the tests.
