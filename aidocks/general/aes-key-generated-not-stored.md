---
name: aes-key-generated-not-stored
description: The overlay AES key is generated from a seed, never stored, so no string search finds it; recover the seed by trial decryption
metadata:
  type: reference
---

The overlay cipher is AES-256-CBC with key = SHA256(keygen(seed)) and IV = key[:16]. The key is generated, never stored, which is why no string search in a BGT executable finds one. Stock BGT's seed is 0x11.

The generator, per round for 32 rounds:

    v = seed
    v *= 3                       # the 2012/2014 variant; the add variant differs
    v = 5 if v >= 0x80 else (0xd if v == 0 else v)
    append v & 0xff

`bgtlib.find_seed` recovers the seed by trial decryption rather than assuming it, so a build that changed the seed still opens. The container header (32 hex then `=`) is a strong enough constraint that a wrong seed is never mistaken for a right one.

**Why:** generated-not-stored is the whole reason a key cannot be grepped; trial plus a self-checking header is the whole reason the seed need not be known in advance.

**How to apply:** do not look for a key in the binary, recover the seed. The generator and the derivation each vary by build: [[keygen-add-vs-multiply]], [[key-derivation-sha256-vs-md5]].
