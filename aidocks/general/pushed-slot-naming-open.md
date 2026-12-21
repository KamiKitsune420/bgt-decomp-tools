---
name: pushed-slot-naming-open
description: OPEN — three play-reported defects are one question (a value snapshotted then read across a change); two fold witnesses were built and reverted
metadata:
  type: project
---

Three defects reported from playing recovered games are one open question, and both attempted fixes were reverted:

- `cs`'s mouse-mode toggle switches on and never off: `if (mousemode == 1) { } else { } mousemode = 1;` (confirmed against that game's source).
- Perilous Hearts' `computer_character::think` acts on a level that changed under it: `if (level != level)`.
- a recovered Crazy Party never flips a `DeRetournable` tile: `if (x != x || y != y)`.

Each is a value snapshotted and then read across a call or branch that changed it, left stale because the fold could not see the change. The condition-call witness (a call rendered inside a condition has run) fixed the toggle but collapsed the `cs` server's three sound axes to one; the folded-call witness fixed the tile but undid the toggle.

**Why:** both fail the same way. Promoting a slot gives it a name, and `_snapshot_pushed` can only substitute a pushed value where the slot still holds a value, so promoting the slot destroys every pushed value that read it.

**How to apply:** the next attempt is not another staleness rule but to give a pushed value its own text at the push, before anything can promote its slot; then both witnesses are cheap. The two rejections, with their five-title numbers, are in doc/bgt_internals.md. Related: [[cross-validate-across-titles]].
