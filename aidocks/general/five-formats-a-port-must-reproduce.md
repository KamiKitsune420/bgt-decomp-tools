---
name: five-formats-a-port-must-reproduce
description: Five engine formats a port must reproduce exactly or it silently cannot read its own data: computer id, string_compress, serialize, string_encrypt, file_encrypt
metadata:
  type: reference
---

Five engine formats a port has to reproduce exactly, or the ported game compiles, runs, and silently cannot read data its BGT build wrote:

- `generate_computer_id` ([[computer-id-bit-for-bit]]), or a held registration key never validates.
- `string_compress` / `string_decompress`: BGT's own LZ77, the same codec as the module container, with a few encoder details (the escape is the lowest absent byte, a match may not overlap the cursor, minimum match four).
- `serialize` / `deserialize`: base64 keys and text values, `"%f"` to six decimals, with arrays and nested dictionaries silently dropped.
- `string_encrypt` / `string_decrypt`: BGT's AES arrangement (the KDF-derived key, a `printf<len>\0` header, an empty input giving an empty string).
- `file_encrypt` / `file_decrypt`: the SFPv pack's own `SWCR` AES-ECB arrangement, under the same key.

A BGT save is `serialize` into `string_compress` into `string_encrypt`, so fixing two of three still leaves it broken at the decrypt.

**Why:** each failure is silent, and each reaches real titles; NVGT's `bgt_compat.nvgt` shimmed several with its own non-compatible equivalents.

**How to apply:** `bgt tonvgt` reports all five as meaning differences with their sites, and asks the NVGT in hand whether its build already answers them exactly. Related: [[tonvgt-nvgt-compiler-is-free-check]], [[engine-primitives-semantics]].
