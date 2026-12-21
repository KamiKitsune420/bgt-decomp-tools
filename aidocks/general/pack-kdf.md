---
name: pack-kdf
description: The pack key is SHA256(KDF(password)); the KDF has four details that each silently give a plausible-but-wrong 64 bytes — signed char, C division, salt order, NUL scrub
metadata:
  type: reference
---

`bgt_kdf` is the password-to-key derivation, transcribed instruction by instruction from the runtime. The AES key is `SHA256(KDF(password))`. The KDF: a seed from the first byte (high bit set, else `#`); fill 98 bytes with the generator; run it twice with state carrying across (A1, A2); `digest = SHA512(A1 + password + A2)`; scrub NUL bytes so the result is a C string; then `SHA256(digest)`.

Four details each silently produce a plausible-but-wrong 64 bytes:

- `char` is signed, and the divide inside the fill is C integer division, truncating toward zero, not Python's floor.
- it is one generator run twice with state carrying, not two independent runs; it reaches a fixed point almost immediately, so for most seeds both salts come out identical, and that is correct, not a bug to "fix".
- the password goes between the two salts, not before or after both.
- the NUL scrub is not cosmetic; the digest is consumed as a C string.

**Why:** each wrong reading gives a clean-looking key that opens nothing, which is the quiet-failure mode this whole chain rewards.

**How to apply:** the salts depend only on the seed byte, so cache them per seed (it takes a bulk search from ~8k to ~120k candidates a second). A candidate is confirmed by the SWCR tag in one block ([[swcr-tag-not-iv]]). Related: [[finding-the-pack-password]].
