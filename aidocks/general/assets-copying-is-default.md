---
name: assets-copying-is-default
description: bgt recover copies the asset packs by default, because a project with no pack beside it plays nothing; names come from module constants, the filter is SFPv
metadata:
  type: reference
---

A recovered script still calls `set_sound_storage("data.dat")`, and if the pack is not beside it the engine can die at startup, so `bgt recover` copies the packs by default. `--extract-data` adds decrypting the entries rather than replacing the copy; `--no-data` brings nothing.

Finding the packs takes two pieces of evidence, because neither alone is enough: the names come from the module's string constants (the call passes a local, so the literal never reaches the call site), and the filter is a file with `SFPv` magic sitting beside the executable. Finding nothing is the case that matters, because recovering from a copy of the exe finds no pack, so the module's own calls are the fallback: `set_sound_storage` means it opens a pack at all, `set_sound_decryption_key` means the entries are encrypted and the key is a separate hunt.

**Why:** copying and extracting answer different questions, can-this-run and what-is-in-the-pack, so forcing a choice once made the obvious way to get assets produce a silent game.

**How to apply:** join a name from a string constant to the game's folder (packs can live in a subdirectory such as `data/bgm.dat`), with guards against a name escaping the folder. Related: [[embedded-pack-asterisk]], [[recovery-brings-the-right-files]].
