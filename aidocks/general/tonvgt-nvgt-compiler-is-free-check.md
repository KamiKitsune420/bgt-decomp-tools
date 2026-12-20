---
name: tonvgt-nvgt-compiler-is-free-check
description: bgt tonvgt converts to NVGT, whose console compiler judges every run; a conversion that compiles is a cheap, honest check on the RECOVERY, not only the port
metadata:
  type: reference
---

`bgt tonvgt` converts a recovered BGT project to NVGT, and because NVGT's compiler is a console program with exit codes, the conversion is compiled on every run, where BGT's GUI compiler costs a modal dialog. So a conversion that compiles is a cheap, honest statement about the recovery itself, not only about the port: two titles (Aliens attack, Palace Punch-up) whose recoveries nothing had asked turned out wrong this way.

The mechanical steps: every `.bgt` becomes `.nvgt`, every `#include` is repointed, the entry gains `#include "bgt_compat.nvgt"`, and names the two engines spell differently are renamed, carefully. `get_length` is receiver-type-dependent (a `sound` has it, an array does not), so a blanket rename breaks sound; the receiver's declared type decides, resolved through the project's own declarations.

**Why:** NVGT's console compiler is the one cheap way this project has to put a recovered BGT game to a compiler at all.

**How to apply:** meaning differences (`library::call`'s return type, `string_base64_decode`, `pack_file::get_file`'s type) are reported with sites, not rewritten, because a rewrite there would compile and do something else. Related: [[five-formats-a-port-must-reproduce]], [[compiling-is-not-meaning]].
