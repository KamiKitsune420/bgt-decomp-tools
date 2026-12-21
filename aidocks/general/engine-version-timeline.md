---
name: engine-version-timeline
description: A stub carries its own runtime, so the registered-name count dates a build; the serialized format broke three times between 2011 and 2014
metadata:
  type: reference
---

A BGT game's runtime is not compressed in the game, so its registration strings date the build. The count rises monotonically with date: a 2010 beta 177, BGT 1.0 240 (2010-12), then 283, 295, 309, 312, 322, 394, 427, to BGT 1.3's 432 (2014-06), then VGStorm's forks 453, 469, 509 (2015 to 2019). `bgt api --exe <game>` reads a game's own runtime.

Philip Bennefall's own version names, from his history of the engine: 1.0, then 1.1 (revisions 1 to 5), then 1.2 and its revisions, then 1.3. Release builds did not exist until 1.2 (the second half of 2012), so every earlier build kept its debug information by necessity rather than by the author's choice ([[debug-vs-release-names]]). The 420-registration 2012-12 build is AngelScript 2.25 and the 427-registration 2013-04 builds are 2.26, and both open now ([[angelscript-2.25-and-2.26]]).

The serialized format broke three times in that span:

- between 2011-09 and 2011-11: the key generator (add to multiply), compression (none to LZ77), the pack-size field, and the script-object flag.
- between 2011-11 and 2012-02: the namespace in a type declaration.
- between 2012-02 and 2014-06: the encoded integer's sign flag and the `noDebugInfo` byte (the sign flag is in by 2012-03).

**Why:** every count rising with the build date is what says these are successive versions of one engine, not forks; dating a format break from one install's file timestamp got the dates wrong before.

**How to apply:** suspect a different BGT version before a modified engine. A build date is when that copy was compiled, not when a fork began. The full per-field table is in doc/bgt_internals.md. Related: [[keygen-add-vs-multiply]], [[early-engines-no-packfield-no-compression]], [[angelscript-2.25-and-2.26]].
