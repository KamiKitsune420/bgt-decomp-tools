---
name: engine-documents-and-registers-itself
description: bgt.chm documents the API and bgt.exe registers it; the registration strings are authoritative and a game's own exe carries them, so bgt api --exe reads its build
metadata:
  type: reference
---

`bgt.chm` sits next to `bgt.exe` and documents every registered function, class and method with its signature; `bgt api` unpacks it with Windows' own `hh.exe`. But the help file is not the whole list: BGT 1.3 registers `string_compress`, `crc32`, `add_fx` and others it documents nowhere, so "does this engine have that?" asked of the documentation alone answered no about a function a shipped title calls.

The authority is the registration strings in the binary (`bgt_api.registered`), because AngelScript registers everything by a declaration string that is a literal in the executable. And a game's own exe carries the same strings, so `bgt api --exe <game>` reads the exact interface of the build that produced a module. There are two layers: the foundation layer (the engine's own API) and the helper layer (the `include/*.bgt` script classes).

**Why:** a name a check wrongly believes absent, or wrongly holds, is a gap it never reports; three sources answer three different questions (registered, library, documented) and must not be confused.

**How to apply:** for "does the build have X", read the registrations, not the docs; example code on a reference page named after a different API is not itself API. Related: [[read-the-reader]], [[engine-primitives-semantics]].
