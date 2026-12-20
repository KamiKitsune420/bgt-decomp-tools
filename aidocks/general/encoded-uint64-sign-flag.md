---
name: encoded-uint64-sign-flag
description: ReadEncodedUInt64's top bit is a SIGN flag, not a continuation bit; a wrong decoder desyncs only at the first value >= 64
metadata:
  type: reference
---

`ReadEncodedUInt64` looks like a UTF-8-style continuation-bit varint and is not. The top bit of the lead byte is a sign flag, and the width is a run of set bits below it:

- `0xxxxxxx` — value = b (0..63)
- `10xxxxxx` + 1 byte, `110xxxxx` + 2 bytes, `1110xxxx` + 3 bytes, then wider forms out to 8 bytes.

So `40 5b` is one value, 91 — not 64 followed by `0x5b`.

This is the highest-value trap in the module format because it fails quietly. Every value below 64 encodes to a single byte under either reading, so a wrong decoder is correct for the large majority of lengths and counts and only desyncs at the first value of 64 or more — which in a large module can be thousands of records in, and in a small title may never happen, so the same broken decoder looks correct on one game and produces garbage on another.

**Why:** the sign flag and the quiet-failure mode together make this the single field most worth getting right before anything built on it is trusted.

**How to apply:** the sign flag is real — lengths and counts are unsigned, so a negative result means you are reading the wrong field; guard it, because an unguarded negative length moves the cursor backwards and a scan then appears to succeed while ending before it started. Check any decoder against known pairs first: `3f`→63, `40 56`→86, `40 5b`→91, `40 81`→129, `40 a7`→167, `40 e7`→231 (these are in tests/test_toolkit.py). Related: [[layers-self-verify]].
