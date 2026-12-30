---
name: test-suite-results
description: Running log of pytest suite results (passed/skipped/xfailed/failed), newest first; counts vary with whether an nvgt engine is auto-found
metadata:
  type: project
---

Rolling record of `python -m pytest tests/` outcomes, per
[[record-test-suite-results]]. Newest first. Counts depend on whether
`nvgt_compiler.find_exe` auto-finds an nvgt engine — the engine-backed tests skip
without one ([[nvgt-supported-angelscript-version]]).

- 2026-12-30 (pack string-mode work): pytest is NOT installed on this machine, so each file was run with a stand-in runner instead of `pytest tests/`. tests/test_pack_modes.py 11 passed; tests/test_installer.py 3 passed; tests/test_recovery.py 2 failed, both pre-existing and unrelated ([[recovery-test-failures-open]]). No engine auto-found. No full-suite counts from this run; re-run properly where pytest exists.
- 2026-12-25: 1226 passed, 70 skipped, 3 xfailed, 418 subtests, 0 failed (exit 0).
  An engine WAS auto-found (the 3 xfails are engine-backed), but which build was
  not confirmed. Background run after fast-forwarding to merge #35.
- 2026-12-23 (2.38 reader work): no engine 1200 passed, 98 skipped, 0 failed;
  with 0.89.5beta via NVGT_COMPILER 1229 passed, 66 skipped, 3 xfailed, 0 failed.
- 2026-12-21 (clean baseline, no engine, before the 3 as238 tests): 1197 passed,
  98 skipped, 0 failed.
