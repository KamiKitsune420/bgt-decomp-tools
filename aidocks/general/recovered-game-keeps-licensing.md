---
name: recovered-game-keeps-licensing
description: A game's registration check recovers like any code and still runs, reading the same per-company/product store, so a registered install stays registered
metadata:
  type: reference
---

A game's registration check is ordinary script code, so it recovers like everything else and still runs: it reads the same store and `exit()`s when the stored id does not match. The store is keyed by company and product (`game_data.setup("LWorks", "Super Egg Hunt", false)`), not by executable path, so a recovered build sees whatever the installed original wrote. A registered install stays registered in the recovery, an unregistered one stays unregistered, and the recovery changes neither.

**Why:** worth knowing before concluding a recovered build behaves differently from the original around licensing; it does not.

**How to apply:** do not read a registration prompt in a recovered game as a recovery defect; `bgt computerid` reproduces the computer id a key is checked against, and a port that computes a different id cannot validate a key the player already holds. Related: [[compiling-is-not-meaning]].
