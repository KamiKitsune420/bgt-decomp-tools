---
name: finding-the-pack-password
description: The pack password is whatever set_sound_decryption_key got, often computed not stored; read the call site from the recovered script, and offer every candidate
metadata:
  type: reference
---

The pack password is whatever the script passed to `set_sound_decryption_key`, and it is often computed rather than stored: a base64 literal through a function that iterates SHA-512 hundreds of times and keeps the iteration whose digest holds the most NUL bytes. Read that function out of the recovered script (the raw disassembly reads clearer than the lift for the selection loop). The common shape is one step, `string_decrypt(h_key, "...")`, with both halves in the module.

The harvesters: `callsite` reads the caller's argument list; `hashchain` walks the chain and offers every step, deliberately not modelling the selection rule, because checking one step costs one AES block and the pack's tag says which; `encrypted` composes a stored blob with the literal that decrypts it.

**Why:** a search over candidates that cannot contain the answer is the most convincing kind of wrong — `bgt crack` once reported 0 hits over a candidate set while both halves of the password sat in the module, because `module_strings` rejected the very literal a key is stored in.

**How to apply:** recover first and read the call site, rather than guessing; a byte signature cannot even prove the KDF absent ([[check-the-instrument-ran]]). Related: [[pack-kdf]], [[swcr-tag-not-iv]].
