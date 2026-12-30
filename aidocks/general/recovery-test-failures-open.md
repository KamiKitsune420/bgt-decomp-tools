---
name: recovery-test-failures-open
description: Two tests in tests/test_recovery.py fail on a clean tree; they predate the pack work, are not caused by it, and are left alone until someone picks them up
metadata:
  type: project
---

As of 2026-12-30, two tests in `tests/test_recovery.py` fail on the tree that
also carries the string-mode pack work (commit 0b1cb83):

- `test_a_path_guard_that_fails_CLOSED_reports_success_having_done_nothing`
- `test_repointing_is_idempotent_and_leaves_a_correct_verb_alone`

**How that was established:** the pack change was stashed, the same two files
were re-run, and the same two failed. Nothing in the pack work touches
`bgt_recovery`; it is a different module and a different test file.

**Why it is recorded:** a red test in a suite that somebody is about to add to
looks like the new work's fault. The next person to run the suite should find
this note rather than spend the time on the stash-and-re-run that produced it.

**How to apply:** treat these two as the baseline, not as a regression, and do
not fold a fix into unrelated work -- the repo's rule is one change at a time
([[one-change-at-a-time]]), and a fix here wants its own measurement against a
clean baseline.

**Measurement caveat:** pytest is not installed on the machine where this was
measured, so these were run with a stand-in runner that calls each `test_*`
function with a fresh temporary directory for `tmp_path`. That is enough to say
"fails, and failed before too", not enough to state suite counts; a real
`python -m pytest tests/ -q` on a machine that has it should replace this
paragraph and add the counts to [[test-suite-results]].
