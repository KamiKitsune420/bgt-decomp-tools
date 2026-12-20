---
name: key-derivation-sha256-vs-md5
description: Stock BGT hashes the key material with SHA-256; the 2010 beta used MD5 of the material doubled and wrote no edition field
metadata:
  type: reference
---

The AES key is SHA256 of the key material on BGT 1.0 and after. The 2010 beta (Palace Punch-up, runtime 2010-07-07, five months before 1.0) instead takes MD5 of the material, doubled, and its container header has no `=<edition>` field yet. Its generator is byte-for-byte BGT 1.0's add variant; only the derivation and the edition field differ.

`bgtlib.KEY_DERIVATIONS` is the search axis, tried after the verified one, and `Unpacked.key_derivation` reports which opened a game.

**Why:** issue #5 claimed the key is built from the key material's hex text. That is refuted for every title this opens, and a build this old is where such a claim could plausibly have come from. It is not that either: the beta hashes the bytes, with a different digest.

**How to apply:** the plaintext verifies the derivation, so a wrong one cannot produce the literal `printf` and a NUL; trial it the same way as the seed. Related: [[aes-key-generated-not-stored]], [[engine-version-timeline]].
