---
name: upx-packed-runtime
description: Some runtimes are UPX-packed; the overlay is untouched so the script still unpacks, but reading asBCInfo needs the memory image rebuilt
metadata:
  type: reference
---

Some titles ship the runtime UPX-compressed. The overlay is untouched, because UPX leaves anything past the last section alone, so unpacking the script does not care. What breaks is everything that reads the engine, because `asBCInfo[]` is inside the compressed blob.

`upx.py` rebuilds the memory image following UPX 3.96's own `PeFile::unpack0`: the PackHeader names the method and lengths; NRV2B/2D/2E decode to exactly `u_len` with the adler checks; the original PE header and section table are located from the stream's last dword; the code range is unfiltered; and relocations are replayed, each stored big-endian as `value - imagebase - rvamin`. Missing the relocation step leaves every pointer in `.rdata` wrong while the data looks plausible. `as_opcodes.extract()` reads from the rebuilt image.

**Why:** checked against `upx -d` on a shipped title, `.text` and `.data` are identical and `bgt opcodes` gives the same table.

**How to apply:** the trailer stores an absolute overlay offset, so a `upx -d` copy (or any PE rewrite) has a stale trailer and BGT's own loader would not find the script; `bgt identify` reports the staleness. Related: [[asbcinfo-read-from-binary]], [[overlay-chain]].
