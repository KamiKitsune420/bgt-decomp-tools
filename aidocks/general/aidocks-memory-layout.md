---
name: aidocks-memory-layout
description: Where and how to save memories for this repo — aidocks/general and aidocks/plans, LF endings, kebab names, full history in doc/bgt_internals.md
metadata:
  type: feedback
---

Save every memory for this project in this repo's own `aidocks/` folder, not the harness auto-memory directory. The layout mirrors the user's other repos (Legacy-NVGT, StrideRush):

- `aidocks/general/` — single-topic notes: BGT/NVGT format facts, repo conventions, project feedback. One durable fact per file.
- `aidocks/plans/` — feature plans, finished or in progress.
- `aidocks/MEMORY.md` — the index for both; one pointer line per file.

The full engineering history lives in `doc/bgt_internals.md`, the former oversized CLAUDE.md. Memories stay lean; open that reference for the blow-by-blow and the per-title measurement tables.

**Why:** the giant CLAUDE.md blew the 150k context limit (it was ~974k chars), so on 2026-12-20 the user moved it out of auto-load into `doc/bgt_internals.md` and asked that `aidocks/` hold this project's memories, pointing to Legacy-NVGT and StrideRush as the model for the general/ and plans/ split.

**How to apply:** match what is on disk here — LF line endings, plain kebab-case filenames with no `feedback_`/`project_` prefix (this is a tooling repo like Legacy-NVGT, not a game), and the plain `metadata: type: <feedback|project|reference|user>` frontmatter. Add a pointer line to MEMORY.md and cross-link related notes with `[[name]]`.
