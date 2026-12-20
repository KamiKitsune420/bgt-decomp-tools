---
name: dialects-differ-in-record-layout
description: tagged is not len2 with a different string encoding — the records themselves differ, which is the single biggest trap in the module format
metadata:
  type: reference
---

The single biggest trap: `tagged` is not `len2` with a different string encoding. The records differ, and every difference was read out of the relevant binary. Among them:

- the script-object flag is `0x00100000` in `tagged` and `0x00200000` in `len2`.
- a funcType-1 body in `tagged` ends with one traits byte, read unconditionally and outside the debug-info block; `len2` has none.
- object variables are `{typeinfo, eu, eu}` in `tagged` and `{typeinfo, eu}` in `len2`.
- a funcdef's namespace is a plain string in `tagged` and carries an `'n'`/`'o'` tag in `len2`; and other per-record differences.

Two cost an afternoon each. The script-object flag decides whether a class block has a behaviour section (`IsInterface` is `(flags & X) && size == 0`, X `0x100000` older and `0x200000` newer), so the wrong constant desyncs on the first interface. The funcType-1 trailer, if missed, leaves a constructor one byte short and takes the whole class block with it.

**Why:** reading `len2` as "tagged with different strings" parses for a while and then produces garbage, which is the quiet-failure pattern this format rewards.

**How to apply:** treat the dialect as deciding record shape, not just strings. Some fields vary by build rather than by dialect ([[per-build-reader-fields]], [[global-pointer-encoding-per-build]]); the full difference table is in doc/bgt_internals.md. Related: [[two-string-dialects]], [[layers-self-verify]].
