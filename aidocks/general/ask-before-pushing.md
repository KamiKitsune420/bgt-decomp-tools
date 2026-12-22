---
name: ask-before-pushing
description: Always ask for the dev's go-ahead before any push to the remote, and especially before any force-push by any means; never push unprompted
metadata:
  type: feedback
---

Always ask the dev before pushing to the remote, every time, and never push as an unprompted step. The same holds, with extra care, for any force-push by any means (--force, --force-with-lease, or anything equivalent): call it out and get explicit approval first. Fetching and committing are not gated this way (fetch is automatic per [[fetch-before-commit-and-push]]; commit summaries are reviewed per [[commit-message-style]]), but the push itself always is.

**Why:** stated 2026-12-22. The repo is shared and a push is outward-facing, so the dev keeps the final say over what reaches origin; a force-push especially can rewrite shared history, as in this session's squash-merge recovery.

**How to apply:** after committing, stop and wait for an explicit go-ahead before `git push`. When the dev says "commit/push" or "push," that is the approval; otherwise do not push. For a force-push, name it as such, explain why, get approval, and prefer --force-with-lease when one is agreed. Related: [[commit-message-style]], [[fetch-before-commit-and-push]].
