---
name: engine-primitives-semantics
description: A signature is not semantics; put a primitive to bgt.exe and compare bytes — string_mid is 1-based, string_hash(s,2) is SHA-512, base64 decode skips junk
metadata:
  type: reference
---

A signature is not semantics, and recovered source is only as meaningful as the primitives it calls, so primitives were put to `bgt.exe` directly and compared byte for byte against Python. What that settled:

- `string_mid` is 1-based: `(s, 5, 4)` of `0123456789abcdef` is `4567`. Nothing in a decompiled body can settle 1-based against 0-based, both read fine, so every recovered `string_mid(x, n, k)` is `x[n-1 : n-1+k]`.
- `string_hash(s, 2, true)` is raw SHA-512, 64 bytes; `string_reverse` reverses bytes.
- `string_base64_decode` skips every byte outside the alphabet, where NVGT's stops at the first one, which takes a ported game's computed pack key with it.

**Why:** 1-based versus 0-based is off by one in a way that only shows in the output, and base64 skip-versus-stop decides whether a ported game can open its own pack.

**How to apply:** when a primitive's behaviour matters, probe it (write the answer through `file::write`, compare to Python) rather than assuming; it is cheaper than arguing. Related: [[engine-documents-and-registers-itself]], [[five-formats-a-port-must-reproduce]].
