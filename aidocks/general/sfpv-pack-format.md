---
name: sfpv-pack-format
description: An SFPv1 pack is a header plus entries that each repeat the SFPv magic; a walk must land exactly on EOF, but a count-bounded footer is the game's, not an error
metadata:
  type: reference
---

A BGT asset pack (SFPv1), read from `pack::create`: a header of magic `SFPv`, version 1, entry count and a reserved word, then entries that each repeat the `SFPv` magic and carry `name_len`, `flags`, `data_size`, the name (no NUL) and the data. The per-entry magic is the real self-check: a walk that does not land exactly where the last entry ends was never looking at a pack, and `bgt_pack.parse` raises.

A pack may carry a footer, and refusing it was once stricter than the engine. `pack::create` writes the entry count and `pack_file` reads exactly that many, so bytes after the last entry are never read by the engine. Crazy Party's `data.dat` has 32 such bytes. They are counted and reported, not refused.

**Why:** the per-entry magic, not "lands on EOF with nothing after", is the genuine check; a footer is legitimate.

**How to apply:** validate by the walk landing on the declared entry count, and treat trailing bytes as data to carry, not corruption, but see that the game itself may check the footer ([[pack-rebuild-streams]]). Related: [[swcr-tag-not-iv]], [[layers-self-verify]].
