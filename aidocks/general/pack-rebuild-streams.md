---
name: pack-rebuild-streams
description: bgt_pack.rebuild streams a pack so a 372MB one fits and an encrypted entry needs no key; and the trailing footer is the game's business, not the engine's
metadata:
  type: reference
---

`build` serialises a whole pack as one `bytes` and `replace` loads it all first, so neither can rewrite a shipped pack (Crazy Party's is 372 MB). `bgt_pack.rebuild` streams instead: the entry table comes from `parse(load_data=False)`, which already carries each entry's offset, size and flags, and each kept payload is copied a chunk at a time. Nothing is re-encoded, so an encrypted entry needs no key. It refuses to write over its own source, and a name that matched no entry is reported rather than silently ignored.

The trailing footer is the game's business, not the engine's. The engine never reads past the declared entry count, but Crazy Party's own `getDataHash` checks the file size and the last 32 bytes against `g_dataHash`/`g_dataFooter` and refuses to start if they are wrong. So "the engine ignores the footer" is a fact about the engine, and the game is another program.

**Why:** a trimmed pack that was byte-perfect by every check here still failed, because a script-level hash check sits in `main`, which every probe disarms.

**How to apply:** carry the footer over by default, report dropping it, and reset `g_dataHash` for a trimmed pack. "The engine ignores it" is never a licence to drop it. Related: [[sfpv-pack-format]].
