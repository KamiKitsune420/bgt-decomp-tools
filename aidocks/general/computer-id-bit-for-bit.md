---
name: computer-id-bit-for-bit
description: generate_computer_id has four steps a guess gets wrong and each is invisible; the SHA-1 words are little-endian, rand is VC++, the drive is geometry
metadata:
  type: reference
---

`generate_computer_id` was transcribed bit for bit from `bgt.exe`, and four of its steps are ones a plausible guess gets wrong while every wrong answer is still 27 characters of valid base64:

- the SHA-1 digest's five state words are assigned to the output little-endian, so every group of four bytes is reversed against a standard digest, and the two hold the same bytes so no length or alphabet check tells them apart.
- `rand()` is Visual C++'s, so the shuffle needs that generator's constants.
- the drive component is `IOCTL_DISK_GET_DRIVE_GEOMETRY`, not a volume serial; the documentation describes the volume serial and reads as if it described both.
- `BytesPerSector` is pushed and never consumed, so counting it in changes every id.

Verified 44 of 44 against the engine. BGT 1.0 reads the CPU `FeatureSet` registry value instead, a different number this toolkit does not compute.

**Why:** a port that computes a different id cannot validate a registration key the player already holds, and the id looks right (valid base64) while being wrong.

**How to apply:** `bgt computerid --verify` asks the engine and compares; this is one of the five formats a port must reproduce. Related: [[five-formats-a-port-must-reproduce]], [[recovered-game-keeps-licensing]].
