---
name: pack-entry-modes
description: A pack entry is SWCR, string_encrypt or plain; `str::` in a key field selects the string mode, and the string attempt cannot mangle plaintext because string_decrypt self-checks
metadata:
  type: reference
---

An SFPv1 entry's payload is stored one of three ways ([[sfpv-pack-format]]):

- **SWCR** -- the pack's own encryption, opened with the AES key, confirmed by
  the 16-byte tag rather than by recognising the plaintext ([[swcr-tag-not-iv]]).
- **string_encrypt** -- BGT's string encryption, per entry. A game using it reads
  a sound out of the pack and decrypts it itself instead of calling
  `set_sound_decryption_key`, so nothing about the pack says "encrypted": there
  is no SWCR magic, and the payload looks like bytes. The `str::` key field in
  x0's BGT Pack Tools readme (2018) is the convention for saying "this pack is
  in that mode"; `str::hex::` is how it composes with a hex key.
- **plain** -- the file, as-is.

Reading only the first two as distinct and the rest as plaintext is the defect
that made an extractor write a full tree of ciphertext and report success. That
is worse than a refusal, because it becomes a port that runs silent and nobody
knows why. `bgt_pack.recover` classifies one entry, and `bgt_pack.extract`
refuses to write an SWCR entry the key did not open: pizza_908296.pack with a
wrong key gives 0 files written and 31 names, where the old path gave 31 blobs
of garbage.

**Why the string attempt cannot mangle plaintext:** `string_decrypt` is
self-checking -- the plaintext must begin with `printf` and declare its own
length, or it returns None. So the attempt is safe to run on every non-SWCR
entry, and an entry's bytes are only ever replaced when that check passes. This
had to be pinned down rather than assumed, because "looks encrypted" is not a
test: docker.pack's `create` and `help` are plain CP1251 Russian text whose high
bytes look like ciphertext to any heuristic, and they come back unchanged.

**Caveat, and it matters:** the password-to-key path for SWCR entries
(`password_key`, via `bgt_string_crypt.pack_key`) had no callers before this and
has never been confirmed against a shipped pack. Every use is checked against
the entry's tag, so a wrong derivation reads as "opened nothing" rather than as
bad output -- but that also means a *correct* password opening nothing is a
possibility to consider before concluding the password is wrong. The first pack
with a known password settles it.

**How to apply:** give `bgt_pack.extract` a key field (`--key 'file::gamekey.txt'`,
`--key 'str::hex::...'`) and read its three lists: `locked` are SWCR entries the
key did not open, `unverified` are plain entries when a password was supplied --
genuine plaintext and string-mode-under-the-wrong-password are not
distinguishable, so neither is a success claim -- and `refused` are entry names
that would have escaped the output folder. Related: [[pack-kdf]],
[[finding-the-pack-password]], [[pack-rebuild-streams]].
