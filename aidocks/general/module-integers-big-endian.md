---
name: module-integers-big-endian
description: Fixed-width integers inside a module are big-endian, because ReadData fills its destination backwards on a little-endian host
metadata:
  type: reference
---

Fixed-width multi-byte integers inside the module are big-endian. The engine's `ReadData` fills its destination backwards on a little-endian host, which is what makes the stream big-endian. This was confirmed by reading the binary, not assumed.

A class's `u32` flags field, an enum value's `i32`, and every other fixed-width integer in a record are stored high byte first.

**Why:** reading these little-endian gives wrong values that still parse, so it desyncs quietly rather than loudly.

**How to apply:** the variable-length encoded integer is a different thing with its own rules ([[encoded-uint64-sign-flag]]); this note is only about the fixed-width fields. Related: [[read-the-reader]].
