---
name: early-engines-no-packfield-no-compression
description: The 2010-2011 engines write no pack-size field and do not LZ77-compress the module; the overlay opens straight on ciphertext and the payload is the module
metadata:
  type: reference
---

The 2010 and 2011 engines differ from the chain's usual shape in two ways that each stopped an early title opening even with the right key:

- No pack-size field. The overlay's first byte is the ciphertext, where later builds write `"<n> "` first. `split_overlay` required the field, so those titles read as "no space-terminated length field" and never reached AES. `overlay_candidates` offers both readings, field first, and the container header decides.
- No compression. There is no LZ77 step and no trailing ` <length>`; the number after `printf` is the module's own length, so the container payload is the module. The guard is that the payload begins with `noDebugInfo`, which is 0 or 1 and nothing else.

**Why:** a correct key is not an open game; the packaging around the ciphertext moved too, and both differences read as a failure far from their cause.

**How to apply:** both readings are trialled and the container header decides, so a build with a field is never re-described as one without. These sit alongside the generator and derivation differences ([[keygen-add-vs-multiply]], [[key-derivation-sha256-vs-md5]]) and the module-format generation ([[early-module-format]]); the dates are in [[engine-version-timeline]].
