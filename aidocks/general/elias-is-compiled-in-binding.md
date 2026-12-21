---
name: elias-is-compiled-in-binding
description: elias is a binding compiled into the engine, not a plugin; its methods are registration strings in the runtime and elias.dll is delay-loaded
metadata:
  type: reference
---

`elias` is a type some titles use, and it is a binding compiled into the engine rather than a plugin. BGT has no plugin mechanism (its `#include` takes a script or a pack, and a DLL gives "Expected identifier"). The proof is in the binaries: the `elias` type and its methods are registration strings inside the runtime (in `strike.exe`, `gate.exe`), `elias.dll` is absent from the import table and delay-loaded on first use, and the script methods are a thin binding over about 20 of the DLL's 92 exports. The full script interface is 26 members (an earlier "at least 25" was an undercount).

The C API was read from the game's own call sites, which is `read-the-reader` one layer out: cdecl, so count the pushes, and the arity is not what the script method's arity suggests (`elias_theme_start` takes nine arguments where the script method shows two).

**Why:** a registration is not a use; a module can register `elias` and never touch it (Manamon 1 inherits the binding and ignores it), so answering a question about a module with a fact about the engine is the same error as calling an undocumented-but-registered function absent.

**How to apply:** `bgt recover` reports the plugin and copies the DLL; a port should load the DLL the game already ships rather than transcribe Elias Software's engine. The Gate is the live case: with Philip Bennefall's own elias build (the `bgt.exe` installed here is that VGStorm fork), its recovery runs with music. The driving semantics — a theme's MODE picks the call that drives it, and action 2 is a seek carrying a position, not a rewind — are in doc/bgt_internals.md. Related: [[engine-documents-and-registers-itself]], [[recovery-brings-the-right-files]].
