---
name: angelscript-2.38-reader-support
description: Plan to add an AngelScript 2.38 (NVGT 0.89.5beta) reader profile by rigorous transcription — decompose the reader's single profile switch into toggles, pin and read the exact as_restore.cpp, derive the toggle combination, validate round-trip against 0.89.5beta; 2.40 reader and the writer parked
metadata:
  type: project
---

# AngelScript 2.38 (NVGT 0.89.5beta) reader support

Opened 2026-12-23, COMPLETE 2026-12-23 (sections 1-6; 7 parked). Add a reader profile for the module
format that NVGT 0.89.5beta (a 64-bit build reporting AngelScript 2.38.0 WIP)
writes, so games built with it decompile. Approach: Option 1, rigorous
transcription, read the exact serializer and copy it, rather than infer.
Sections numbered per [[plan-section-numbering]]; validation uses the user's
0.89.5beta as the oracle. Background: [[nvgt-supported-angelscript-version]].

## Why this approach (the two false starts)

Diagnosed 2026-12-23. Two earlier attempts went wrong and are the reason this
plan is transcription-first:

- Diffing AngelScript 2.37 vs 2.38 release source scoped the wrong baseline: the
  reader already handles those three changes (funcType template flag, template
  subtypes, try/catch stackSize).
- A minimal one-function module misled: it parses under the existing legacy
  profile only because it has no type declarations, so the real divergence never
  fired. A one-byte "skip the global-function flags byte" fix did not work and
  was reverted.

Root picture: the reader expresses format variation as a single legacy-or-current
switch, but 0.89.5beta needs a combination neither expresses, 64-bit field widths
(like current) with legacy-style token numbering and no global-function flags
byte. The switch cannot represent that mix. Lesson: [[read-the-reader]] and
[[check-the-instrument-ran]] — read the exact reader, validate against real output.

Scope: reader only; target 0.89.5beta; 2.40 reader and an NVGT writer parked
([[parked-nvgt-2.40-reader-and-writer]]). Execution order is the section order, 1
through 6.

## 1. Decompose the profile into independent toggles — STATUS: done (529f515)

- Split the single legacy/current switch into independent format toggles (flag
  width, token numbering, the global-function flags byte, try/catch shape, opcode
  quirks), and re-express today's two profiles as specific toggle sets.
- Decision: this is a standalone, behavior-preserving refactor, committed on its
  own and proven green by the existing suite BEFORE any 0.89.5beta work, so the
  risky profile work sits on a clean, known-good base ([[one-change-at-a-time]]).
  No format change; the existing current and legacy profiles must read exactly as
  before.

## 2. Pin 0.89.5beta's exact AngelScript source — STATUS: done

- Resolve the precise AngelScript revision 0.89.5beta was built from, via
  Legacy-NVGT's vcpkg pin, cross-referenced against Modern-Nvgt's full mainline
  history (samtupy/nvgt, back to 2024-04) to triangulate the version.
- Extract that revision's as_restore.cpp plus the token and bytecode headers from
  the full clone into scratch, and also pin the reader's current target
  (0.90.0-dev's AngelScript) for side-by-side comparison.
- Decision: if the vcpkg pin does not resolve cleanly, fall back to identifying
  the revision empirically, by matching a real 0.89.5beta module's bytes against
  as_restore.cpp at nearby clone commits until one fits exactly (a byte-exact
  match is itself proof of the right revision).

## 3. Map 0.89.5beta's serialization to toggles — STATUS: done

- Read that exact as_restore.cpp field by field against the reader's current
  implementation, and derive the exact toggle combination 0.89.5beta needs.
- Output: an evidence-based profile definition (which toggle each format decision
  takes), transcription not guessing.

## 4. Implement the 0.89.5beta profile — STATUS: done

- Add the profile as a toggle combination, never editing the working current or
  legacy paths, and wire it into read_module's trial order, named in the existing
  bytecode_profile style; the exact-EOF landing selects it.

## 5. Validate against the 0.89.5beta oracle — STATUS: done

- All with NVGT_COMPILER pointed at 0.89.5beta (under user/engines).

### 5a. Representative modules first

- A module WITH a class and try/catch (not a trivial one), requiring exact-EOF
  landing and a structural decode check (signatures, types) that is actually
  correct, not merely EOF-aligned ([[a-resolver-returning-a-placeholder-isnt-resolving]]).

### 5b. Behavioural round-trips, then the corpus

- The tests/nvgt/test_roundtrip_behavior.py fixtures (compile, decompile,
  recompile, run, compare), then bgt nvgt libcheck for breadth; expect a few
  includes unscored under 0.89.5beta.

## 6. Regression guard — STATUS: done

- Confirm the toggle refactor (section 1) and the new profile do not regress the
  existing current or legacy support, and the whole suite stays green with no
  engine installed ([[fetch-before-commit-and-push]] etc. unaffected).

## 7. AngelScript 2.40 and the NVGT writer — STATUS: parked

- Both parked for much later; see [[parked-nvgt-2.40-reader-and-writer]].

## Decisions settled 2026-12-23

1. Approach: Option 1, rigorous transcription (read the exact source), with the
   toggle decomposition (section 1) as a standalone committed step first.
2. Source pinning: vcpkg pin from Legacy-NVGT, cross-referenced with Modern-Nvgt's
   full history, byte-match fallback allowed.

## Results 2026-12-23

- Pin resolved: codecat/angelscript-mirror 270b98a3 == anjo76/angelscript
  371fff1d, 23800 "2.38.0 WIP", blob-verified (no byte-match fallback needed).
  Recorded in [[angelscript-238-build-pin]].
- The reader's single legacy/current switch became six toggles (529f515). The
  2.38 mix, from reading the pinned as_restore.cpp field by field, is: 64-bit
  type flags (wide_type_flags True, like current) with everything else
  legacy-style — legacy token numbering, no enum underlying-type token, no
  try/catch stackSize, no global-function flags byte, pre-argCount
  CALLSYS/ALLOC/CallPtr. That is PROFILE_AS238, "as238_64bit_flags".
- Also corrected: the reader's current profile tracks 3fc00a6 = 2.39.0 WIP, not
  2.37 as earlier notes said; docstring and [[nvgt-supported-angelscript-version]]
  updated.
- Validation (NVGT_COMPILER = user/engines/nvgt0.89.5beta): a representative
  class+try/catch module decodes structurally correct under as238; all
  behavioural round-trips pass; bgt nvgt libcheck 56/60 with 0 decompiler errors
  and 0 unhandled opcodes. Suite green with no engine (1200 passed) and with the
  engine (1229 passed, 3 xfailed). Guarded by tests/nvgt/test_as238.py.
- Follow-up, OUT of scope here: libcheck's two recompile failures (sound_pool,
  stat_set) are decompiler signature-RENDERING issues, not reader failures
  (0 reader errors). Left for a separate look; could not compare against another
  engine locally.
