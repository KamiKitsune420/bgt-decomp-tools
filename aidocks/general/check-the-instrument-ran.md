---
name: check-the-instrument-ran
description: A measurement is not a measurement until you have checked the tool actually ran; a broken instrument returns confident, plausible, wrong output
metadata:
  type: feedback
---

Before trusting a measurement, check the instrument ran. Several times a tool silently did nothing and returned a clean-looking answer:

- `strings` is not installed here, so `strings exe | grep -c name` counted an empty stream and printed a confident 0, three times, nearly becoming a claim about the early engines.
- a help-file flattener's `<[^>]+>` ate 7% of the text because the source has raw `<` in code examples, and the prose stayed fluent.
- a regex whose `\b` was eaten by a shell heredoc into a literal backspace matched nothing, so the branch went dead with no error.

**Why:** a broken instrument does not raise. It produces output that is confident, plausible and wrong, which is harder to catch than a crash.

**How to apply:** verify with git or python rather than a shell pipeline that can fail silently ([[log-without-bash]]). When a negative result would itself be a finding, first show the instrument can produce a positive; a negative from an undemonstrated instrument is not a result. Related: [[a-metric-can-be-confidently-wrong]].
