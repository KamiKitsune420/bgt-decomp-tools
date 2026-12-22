---
name: repo-housekeeping-and-ci
description: COMPLETE — plan for the five repo-evaluation findings — crash-dump removal, README doc links, CI, the elias folder, and a test baseline; sections numbered to match the findings
metadata:
  type: project
---

# Repo housekeeping and CI

Opened 2026-12-21, COMPLETE 2026-12-21 (sections 1, 2, 4 done; 3 declined; 5
done). Sections are numbered to match the five
evaluation findings, each with a status. None of these touch recovery
correctness, so the Crazy Party residual-goto canary is not implicated; the test
suite is the verification that matters. See [[one-change-at-a-time]] and
[[commit-message-style]].

Execution order is not the section order: do 5 first (baseline), then 1 and 2
(safe housekeeping), then 3 and 4 (each needs a decision). Sections 3 and 4 are
independent of each other.

## 1. Crash dump — STATUS: done 2026-12-21 (commit 3e99bdc, pushed)

- Delete `hs_err_pid23312.log`; add `hs_err_pid*.log` and `replay_pid*.log` to
  `.gitignore` so neither variant returns.
- One commit, no Python touched. Risk: near zero.

## 2. README doc links — STATUS: done 2026-12-21 (commit 64f58c1, pushed)

- Change `docs/` to `doc/` in the three places: the two inline links near lines
  232 and 358, and the Files block near line 387, so they resolve on GitHub.
- One commit. Pairs naturally with section 1 in one small PR. Risk: near zero.

## 3. Continuous integration — STATUS: declined 2026-12-21 — the dev prefers manual testing over a CI workflow

### 3a. Decision: runner and Python versions

- The toolkit is Windows-centric (UIA-driven GUI, computer id, clipboard helper,
  driving BGT's compiler). Much of the suite is cross-platform bytecode parsing;
  some is not.
  - Option A, windows-latest: matches real use, so a green check means something.
    Slower, costlier minutes. **Recommended**, single Python 3.12 to start, with a
    3.10–3.12 matrix later if wanted.
  - Option B, ubuntu with Windows-only tests marked skip: cheaper, but needs those
    tests tagged and a green run proves less.

### 3b. Implementation

- Add `.github/workflows` that, on push and pull_request, set up Python, install
  the package with its `dev` extra, and run `python -m pytest tests/ -q`.
- The NVGT-compiler-dependent tests skip on a runner with no nvgt.exe, which is
  the same clean state as the section 5 baseline — see
  [[nvgt-supported-angelscript-version]]. First run may be red if it exposes a
  local-only pass; triaging that is the point. See [[check-the-instrument-ran]].

## 4. The elias folder — STATUS: done 2026-12-21 (relocated tools/elias/ to extra/elias/, commit 6197b05, pushed)

### 4a. Decision: what `tools/elias/` is for

- Confirmed: nothing under `tools/` imports `tools/elias/predecode.py` or calls it
  by path; pyproject packages only `bgtdecomp` and `bgtdecomp.nvgt`, so it does not
  ship in an installed build. `render.cs` is a C# file. See
  [[elias-is-compiled-in-binding]].
  - Leave it as a manually run helper.
  - Relocate to `extra/` (e.g. `extra/elias/`), beside the existing non-packaged
    helper `extra/nvgt/bcdump.cpp`. **Recommended**, pending confirmation of purpose.
  - Package it (add `bgtdecomp.elias` to pyproject) if the installed CLI should
    import it.

### 4b. Implementation note

- Before any move, grep `.bat` files and docs for path references. Risk: low.

## 5. Test baseline — STATUS: done (2026-12-21)

- pytest and pycryptodome installed in the user's Python 3.12 (user site).
- `python -m pytest tests/ -q` with no NVGT engine installed: 1197 passed, 98
  skipped, 418 subtests passed, 0 failed. The NVGT-compiler-dependent tests skip
  (find_exe returns None), which is the clean reference every later section is
  compared against and matches CI behaviour. See [[nvgt-supported-angelscript-version]].
- An earlier run with C:\nvgt present showed 4 failures in
  test_roundtrip_behavior.py, caused by a too-new engine, not a repo bug.

## Decisions needed

1. Section 3 (CI): resolved 2026-12-21 — declined; manual testing instead of CI.
2. Section 4 (elias): resolved 2026-12-21 — it is a research harness (render.cs
   drives the game's elias.dll, predecode.py decodes stems), not library code, so
   relocated to `extra/elias/`. Done (commit 6197b05, pushed).
