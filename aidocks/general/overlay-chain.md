---
name: overlay-chain
description: A BGT game is the runtime stub plus a PE overlay past the last section; the overlay layers a pack-size field, AES-CBC, a container header, LZ77 and a trailer
metadata:
  type: reference
---

A BGT game is the BGT runtime stub with the compiled AngelScript module appended as a PE overlay, past the last section, so it is never mapped into memory and no section dump shows it. The runtime is the same across titles, so BGT games need no per-title reverse engineering.

The overlay, outermost to innermost:

- `"<n> "` — ASCII decimal and a space, the size of an optional embedded pack, usually the two bytes `"0 "`.
- AES-256-CBC (see [[aes-key-generated-not-stored]]) of: the container header `"<32 hex>=<flag> printf<len>\0"` ([[container-header-licence-mark]]), then an LZ77 blob ending ` <uncompressed length>`, then the AngelScript bytecode.
- a 12-byte trailer: `"xproc10\0"` then a little-endian u32 overlay offset.

**Why:** every layer is self-verifying, which is what lets the chain be opened without per-title guessing ([[layers-self-verify]]).

**How to apply:** `bgtlib.unpack_file(path)` returns every intermediate. The trailer offset is absolute, so any PE rewrite such as a `upx -d` copy leaves it stale and `bgt identify` reports that. The 2010-2011 engines differ here ([[early-engines-no-packfield-no-compression]]).
