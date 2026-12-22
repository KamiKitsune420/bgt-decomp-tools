---
name: fetch-before-commit-and-push
description: Always git fetch before committing or pushing (and when resuming git work), since this is a shared repo; never work on or push onto a stale origin view, integrate first if origin moved
metadata:
  type: feedback
---

Always run git fetch before committing or pushing, and when picking git work back up, so any commits a collaborator pushed to origin are seen first. This repo has several collaborators pushing to main, so acting on a stale view risks a rejected push or a needless divergence. If origin has moved, bring local up to it (fast-forward, or rebase the local work onto it) before pushing.

**Why:** stated 2026-12-22. The dev collaborates with others on this repo and wants the remote re-checked each time rather than assumed unchanged, exactly the kind of mishap the earlier squash-merge recovery came from.

**How to apply:** git fetch origin at the start of a commit/push round and again right before git push; if main advanced, integrate before pushing. Relates to [[commit-message-style]] (the dev directs commits and reviews each summary) and [[report-git-file-count]].
