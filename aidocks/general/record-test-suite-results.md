---
name: record-test-suite-results
description: Standing rule — after every pytest suite run, record its pass/skip/xfail/fail counts in [[test-suite-results]], with the date and whether an nvgt engine was auto-found
metadata:
  type: feedback
---

After running the pytest suite (any `python -m pytest tests/ ...` run), record its
outcome in [[test-suite-results]]: the passed / skipped / xfailed / failed counts,
the date, and whether an nvgt engine was auto-found — it changes the numbers,
because the engine-backed tests skip without one.

**Why:** the user asked on 2026-12-25 to keep a persistent record of all suite
results from now on, so regressions and count drift are visible across sessions
instead of being lost in a transcript.

**How to apply:** append a one-line, newest-first dated entry to
[[test-suite-results]] after each run; keep it to the counts plus context. Always
note the engine situation, since `find_exe` auto-discovery makes the numbers vary
([[nvgt-supported-angelscript-version]]).
