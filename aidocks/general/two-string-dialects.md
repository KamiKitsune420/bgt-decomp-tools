---
name: two-string-dialects
description: A module's strings are written in one of two dialects, tagged or len2; detect by trial parse, never by assumption
metadata:
  type: reference
---

`as_module` reads two string dialects. They share the big-endian integers, the varints and most record layout; they differ in how a string is written:

- `tagged` (older AngelScript): `0x6E` 'n' = a new string (`eu(len)` then bytes), `0x72` 'r' = a back-reference `eu(index)`, `0x00` = empty.
- `len2` (newer): `eu(v)`, where even means a new string of `v/2` bytes and odd means a back-reference to `(v-1)/2`.

Both append each new string to a running `savedStrings` table that back-references index into.

**Why:** guessing the dialect produces a plausible parse that desyncs later; trial-parsing fails within a record or two because an enum name has to be a valid identifier.

**How to apply:** detect by trial parse, not assumption. And do not stop at the strings: the dialects differ in record layout too, which is the deeper trap ([[dialects-differ-in-record-layout]]). The encoded varint is a separate matter ([[encoded-uint64-sign-flag]]).
