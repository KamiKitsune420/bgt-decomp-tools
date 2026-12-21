# BGT & NVGT Decompilation Toolkit

General-purpose Python tooling for recovering code and assets from games built
with BGT (BlastBay Gaming Toolkit, 2010) and its open-source successor NVGT.
`bgt` (cli.py) is the one entry point and the tools live in tools/. `bgt
identify` decides whether an executable needs the BGT half or the NVGT half, and
claims an engine only when that engine's own self-verifying layer agrees.

This folder ships only its documentation and the Python tools: no game files, no
extracted binaries, no per-title findings. Everything is reproducible from a
game executable in one command.

## Where the knowledge lives

This file is a map, and it is deliberately short: it must stay under 10,000
characters, a hard cap. The detail is split in two, and this is the single
biggest thing to know about the repo:

- aidocks/MEMORY.md is the project memory: around 84 single-topic notes in
  aidocks/general/ covering how the formats work, the conventions, the traps,
  and the open problems. Read the index, then open the one note for the topic in
  hand. Plans, finished or in progress, go in aidocks/plans/.
- doc/bgt_internals.md is the full archived reference, the former oversized
  CLAUDE.md. Open it for the blow-by-blow and the per-title measurement tables
  behind a memory. doc/ghidra_workflow.md and doc/nvgt.md are the other
  references.

The memories are the living, authoritative copy; the doc is a frozen snapshot.
When a fact changes, update the memory, not the doc. When you learn something
durable, add a note (aidocks/general/aidocks-memory-layout.md says how).

## The rules that matter most

Inlined because getting them wrong is expensive; each has a fuller note in
aidocks/general/.

- Read the reader, don't guess the format. Every format detail is in the
  binary's own asCReader or pack::create, or in NVGT's published source.
  Transcribing the branch beats inferring from byte patterns, which reliably
  produces confident, plausible, wrong answers.
- Every layer is self-verifying: exact declared lengths, exact EOF landings,
  saturating operands. A wrong guess fails loudly, so rely on that rather than
  on inspection.
- Compiling is not meaning. Recovered source that recompiles is valid, not
  equivalent; the worst bugs compile cleanly and do the wrong thing, so audit,
  round-trip, or drive it and read a value back.
- Cross-validate across titles, since one runtime serves every game, and
  measure one change at a time against a clean baseline. Crazy Party's
  residual-goto count is the canary for fold and structurer changes.

## How to work here

The user's working preferences, each with a fuller note in aidocks/general/:

- Ask one question at a time, led by a recommendation; confirm before
  implementing; at a batch or checkpoint boundary, ask before continuing.
- Ask in plain chat, not the picker. Describe changes in prose; do not paste
  code blocks into chat.
- Author files with Edit and Write, never by echoing through Bash, and never
  sed -i. Preserve line endings (aidocks is LF, pinned in .gitattributes); never
  run a tree-wide normalizer.
- Commits are a single line with no co-author trailer; the user directs when to
  commit, a large change gets a checkpoint first, and always report the git file
  count.

## Running the tools

    bgt identify game.exe                    # BGT or NVGT?
    bgt recover game.exe -o out/             # a browsable, compilable project
    bgt installer game_setup.exe -o games/   # the game and its asset packs
    bgt early game.exe                       # the 2010-2012 BGT generation
    python -m pytest tests/ -q               # the suite (synthetic fixtures only)

Run the tests after any change to the Python tools. For a correctness question
on a recovery, prefer bgt audit, bgt libcheck, bgt roundtrip, bgt oracle or bgt
drive over a bare compile; a whole-title BGT compile draws a modal dialog on
whoever is at the machine, so spend it deliberately.
