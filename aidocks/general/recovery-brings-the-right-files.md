---
name: recovery-brings-the-right-files
description: bgt recover copies the other files a script needs — plugin DLLs, library::load DLLs, and the screen-reader clients — on name-plus-evidence, not blindly
metadata:
  type: reference
---

Besides the packs, a recovered project needs other files beside its script, and `bgt recover` brings each on evidence rather than scattering every DLL into the project:

- a plugin type the module uses but does not declare (elias) is reported, and its DLL, named after the type, is copied; BGT has no plugin directive, so the entry script notes that compiling needs that engine build rather than `#include`-ing the DLL.
- a DLL the script loads itself with `library::load("sqlite3.dll")` is copied when the module calls `library::load` or `call` and a PE of that name sits beside the exe; never a system DLL.
- the NVDA or System Access screen-reader client is copied when the module calls a `screen_reader_*` API, with NVDA's LGPL licence file alongside, since the engine falls back to SAPI silently without the client.

**Why:** each is a file whose absence leaves a project that compiles, runs, and is silent or missing data, with nothing in any report saying why, until someone plays it.

**How to apply:** copy on name-plus-evidence (the module uses it and the file is present), copy before writing the ZIP so the archive is not missing it, and report a missing one as a note rather than a problem. Related: [[assets-copying-is-default]], [[embedded-pack-asterisk]].
