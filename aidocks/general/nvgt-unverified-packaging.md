---
name: nvgt-unverified-packaging
description: An NVGT exe from a release without a verified packaging profile is reported unsupported — deliberate, not a bug; a profile is added only after verification
metadata:
  type: project
---

`bgt identify` reports an NVGT executable from an official release without a verified packaging profile as unsupported. This is deliberate, not a bug. Official NVGT releases get fresh packaging parameters per build, so a profile is added only after it has been verified against real samples; guessing would silently misread.

The wording was the real problem (issue #7): "not recognised" read as "not an audio game at all", so a deliberate refusal looked like a broken tool. `bgt identify` now records how many bytes are appended past the last PE section and says, when there are any, that this is probably an unverified packaging build rather than a game of neither engine. It adds no detection.

**Why:** one of the two games reported was a post-beta Crazy Party, which switched from BGT to NVGT, so its packaging simply is not one of the verified profiles.

**How to apply:** do not chase this as a defect; a profile needs real samples to verify against. Related: [[engine-version-timeline]].
