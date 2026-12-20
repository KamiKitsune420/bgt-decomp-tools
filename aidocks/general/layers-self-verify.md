---
name: layers-self-verify
description: Every stage of the pipeline is self-verifying — a wrong guess fails loudly, so rely on checks that pass only when the layer is right
metadata:
  type: feedback
---

Build and trust each layer so a wrong guess fails loudly rather than producing plausible garbage. The format gives strong checks for free, and if one passes the layer is right:

- the overlay trailer magic is `xproc10`
- the ciphertext length is a multiple of 16
- the decrypted container head is 32 hex characters then `=`
- LZ77 output length equals the length the container declared, exactly
- a pack walk ends exactly on EOF (`bgt_pack.parse` raises otherwise)
- the module's tail sections end exactly on EOF (`Reader.tail` raises otherwise), which transitively validates every field width upstream of it
- every function body decodes to exactly its declared instruction count
- an operand's maximum saturates its table: one more would not fit, one fewer leaves the last entry unreachable

**Why:** a parser that "mostly works" is one that is silently desynchronised; an exact check converts a subtle desync into a loud failure at the point it happens.

**How to apply:** when your own reader is in question, lean on these rather than on inspection. The strongest is the tail landing exactly on EOF, because nothing follows it to absorb a mistake. Related: [[read-the-reader]], [[encoded-uint64-sign-flag]].
