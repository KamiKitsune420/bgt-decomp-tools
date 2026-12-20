---
name: embedded-pack-asterisk
description: A script names an embedded pack "*"; a correct recovery needs the pack written beside the project, an #include naming it, and the script left saying "*"
metadata:
  type: reference
---

A game may embed one pack inside the executable with `#include "packname.dat"`, and the script then refers to it as `"*"` (`set_sound_storage("*")`, `pack_file::open("*")`). Run from source, `"*"` means the pack on disk under that include name; compiled, it means the copy inside the program.

`bgt recover` finds packs by name beside the exe, and `"*"` names no file, so Battle of the Hunter (5.4 MB of `SFPv` inside the exe, no `.dat` beside it) recovered with no sound and nothing said why. A correct recovery needs all three: the pack written beside the project (the name is the toolkit's choice, since the original `#include` filename was a directive and is not recoverable), an `#include` naming it, and the script left saying `"*"`.

**Why:** the embedded pack's bytes were always available as `bgtlib.unpack_file`'s `embedded_pack`, but the recovery path never read that field, so the gap was latent until a user hit it.

**How to apply:** `get_sound_storage()` returning `*` is a second sign a module wants the embedded pack; do not copy an embedded pack onto itself when recovering into the game's own folder. Related: [[assets-copying-is-default]].
