---
name: container-header-licence-mark
description: The container header's 32 hex characters are a licence mark, not a checksum; the header is fixed-shape but variable-length, so compute its length
metadata:
  type: reference
---

The decrypted container head is 32 hex characters, then `=`, then an edition flag, then `printf<len>\0`. The 32 hex are a licence mark, not a checksum: one AES block under a second built-in key (the same generator at seed 0x3F) holding `printf<n>\0` and an n-character licence code. The number after `=` is which BGT edition built the game. `*` at edition 3 ("pro unlimited") is the wildcard a released build stamps; a real code such as `1c594ad4` appears in the three Swedish titles, identical across their different modules, which is exactly why it cannot be a checksum: nothing in it derives from the module.

The header is fixed-shape but not fixed-length: the declared length is decimal, so a larger module means a longer header.

**Why:** reading it as a per-title checksum would be wrong; it is the developer's licence, and `*` is the standard unlimited-build mark that `build_overlay` hardcodes as its default.

**How to apply:** use `<32 hex>=` as the validity test for a trial decryption, and compute the header length, never hardcode it. Related: [[overlay-chain]], [[layers-self-verify]].
