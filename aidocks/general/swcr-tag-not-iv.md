---
name: swcr-tag-not-iv
description: An SWCR entry's 16-byte tag is a key-verification tag, not an IV; tag == AES-ECB(key, 16 zero bytes), so one AES block confirms a key
metadata:
  type: reference
---

An encrypted pack entry is `SWCR`, then the plaintext length three times, then a 16-byte tag, then AES-256-ECB ciphertext. The tag is not an IV, and reading it as one costs time. It is a key-verification tag:

    tag == AES-256-ECB(key, 16 zero bytes)

So a candidate key is confirmed with one AES block, without touching the ciphertext and without needing to recognise the plaintext, and `Entry.decrypt()` returns None rather than garbage when the key does not verify. Whether a pack uses one key or a key per file is visible at once from `tag_index`.

**Why:** the one-block check is what makes a password search cheap (offer every candidate, let the tag say which), and it needs no plaintext oracle.

**How to apply:** `bgt_pack.survey` reads each entry's 20-byte header at its known offset, so it gets the tags without loading a 372 MB pack; but `key_matches` needs the payloads (it reads `encrypted` and `tag`), so asking it after `parse(load_data=False)` reports 0 of N, a correct key indistinguishable from a wrong one, and is guarded. Related: [[pack-kdf]], [[finding-the-pack-password]].
