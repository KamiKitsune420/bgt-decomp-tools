---
name: installer-read-not-run
description: bgt installer reads an Inno Setup installer rather than running it; the trap is Inno's exefilter rewriting call/jmp operands across the whole stream
metadata:
  type: reference
---

Almost every downloadable BGT game ships as an Inno Setup installer, and both obvious ways in are wrong on someone's machine: running a stranger's installer, and fetching the standard extraction binary. `bgt installer` reads it instead, executing nothing. A BGT executable ends with `xproc10` and a stub length, so each game can be carved out of the payload exactly. Three layers: a single-file Inno 5.x payload (`zlb\x1a` then an LZMA1 stream with no uncompressed length, so decode to the stream's own end marker); the filter; the carve.

The filter is the whole trap. Inno rewrites the operand of every `call` and `jmp` in the whole stream before compressing it, including an `0xE8` inside a game's compressed module, so it imitates a new engine's LZ77 and the decode fails deep. The decoder, from innoextract's `exefilter`: 64 KiB blocks; at each `0xE8`/`0xE9` a five-byte window whose operand high byte must be `0x00` or `0xFF`; the low 24 bits become `(operand - window_end) & 0xFFFFFF`; from Inno 5.3.9 a set bit 23 flips the high byte. The version is read from the installer's own id.

**Why:** the filter looked exactly like a new compression generation, the comfortable wrong answer; the compression was never involved.

**How to apply:** a carve must be verified, not computed (a payload can hold a second `xproc10` past the real one), so `bgt_installer.bgt_games` yields only what `unpack` opens. Read the filter from the documented rule, not from an encoder written as its inverse. Related: [[read-the-reader]], [[sfpv-pack-format]].
