---
name: pack-name-is-a-computed-constant
description: A pack is named by a string constant and keyed by a computed password, so neither is on disk; the name can be unrecoverable, and names are read as records
metadata:
  type: reference
---

A pack is named by a string constant in the module and its password is computed by the script, so neither is on disk to be found, which is why `bgt assets` still reads the module even with nothing decompiled. The name can be unrecoverable: which constant reaches `set_sound_storage` needs the call site, and some modules do not parse there, so the rule is narrow (one game, one pack, exactly one bare `.dat` constant gets the name; otherwise numbered, with candidates printed). Naming wrongly is worse than numbering, because the script then opens a name that is not there and reports a missing pack, which reads as a broken extraction.

And a path the script builds is in no string constant at all: Manamon 1 opens `data/tamerdata.dat` from the two literals `"tamerdata.dat"` and `"data/"`, so `bgt recover` brings the whole game folder (minus the exe, installers and other programs) rather than only what the constants name.

**Why:** names are read as records, not scanned as text; a tagged string is a length then bytes, so the length says where a name starts, and a scan glues `junk` written before `sounds.dat` onto it.

**How to apply:** number a pack rather than guess its name; bring the game's own files so a built path still resolves. Related: [[assets-copying-is-default]], [[usedobjectprops-stores-name]].
