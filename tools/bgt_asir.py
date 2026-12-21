"""
bgt_asir -- present a BGT module as the AngelScript IR the decompiler reads.

`as_module` is the BGT reader: it knows both string dialects, every record
layout difference between the two generations of `asCReader` BGT was built
against, and it carries the field trace that `as_write` replays for a
byte-exact rewrite. It yields plain dicts.

`nvgt/asreader.py` is the reader for the *other* engine's modules, and it
yields dataclasses -- `Module`, `TypeInfo`, `DataType`, `Function`, `Instr` --
which `nvgt/decompile.py` consumes to emit compilable source.

This file is the translation between the two, so BGT gets that decompiler
without a second BGT reader existing. Keeping one reader matters for the same
reason `as_write` replays a trace instead of duplicating the format: two models
of one format drift, and the drift is silent.

## Why a BGT module can drive that decompiler at all

Two facts, both checked rather than assumed (see `tests/test_recovery.py`):

* **The opcode tables are the same.** All 200 opcodes BGT's own `asBCInfo[]`
  declares match the newer engine's numbering *and* name exactly. The
  decompiler dispatches on the name, so the instruction layer needs no
  translation -- only the per-build widths, which come from BGT's table rather
  than from the newer one.

* **BGT is the "legacy" generation `asreader` already models.** Its token ids
  are the older `eTokenType` numbering, recovered by `t + (t>=36) + (t>=64)` --
  BGT's 65/68/79/92 are the newer 67/70/81/94, i.e. bool/int/float/double. And
  the only three opcodes whose operand count disagrees are exactly the three
  `asreader`'s legacy mode overrides: `CALLSYS`, `ALLOC` and `CallPtr`, all of
  them pointer-width differences of a 32-bit build.

The operand-count agreement is asserted per module rather than trusted: a
width that silently disagreed would decode every later instruction of that body
wrongly while still producing plausible opcode names.

## What does not survive, and is therefore not invented here

BGT compiles with `noDebugInfo = 1`, so there are no local names, no parameter
names, no line numbers and no script-section names. The IR is built with
`has_debug_info = False`, which is the same path the decompiler takes for a
stripped build -- the one checked by `bgt nvgt libcheck` on 25 stripped library
modules. Object-variable info and try/catch spans *are* kept, because they are
not debug info: they drive temporary lifetimes and object scopes.
"""
from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

try:                      # installed as a package
    from . import as_early, as_module, as_opcodes, bgt_api
    from .nvgt import asreader
except ImportError:       # run directly from a checkout
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvgt"))
    import as_early
    import as_module
    import as_opcodes
    import asreader
    import bgt_api

DataType = asreader.DataType
Function = asreader.Function
GlobalProperty = asreader.GlobalProperty
Instr = asreader.Instr
Module = asreader.Module
TypeInfo = asreader.TypeInfo


SIGNATURE_PARAMS = re.compile(r"\((.*)\)\s*(?:const)?$")
#: The identifier inside a declaration's parameter: `pathfinder_callback@
#: callback` -> `pathfinder_callback`.
_BARE_WORD = re.compile(r"[A-Za-z_]\w*")


def _name_from_registrations(m: Module, exe: str,
                             named: Dict[str, TypeInfo]) -> int:
    """The same naming, read off a runtime instead of the help file.

    The documentation is only available where BGT is *installed*, and
    recovery does not need BGT: the one executable that is always present is
    the game's own, and its registration strings are the whole interface of
    the build that compiled this module.

    The test for "this parameter names a funcdef" is direct rather than
    shaped. A registered **funcdef** is declared the way a function is --
    `int pathfinder_callback(int x, int y, int parent_x, int parent_y,
    string data)` -- so it appears in `registered()` under its own name,
    while a registered **type** never does: a type's constructors and
    factories are all declared under the literal name `f`, with the owner as
    a separate string. So a parameter whose type is itself a registered
    declaration is a callback, and nothing else is.

    An arity that matches more than one overload with *different* answers is
    declined rather than guessed at.
    """
    declarations = bgt_api.registered(exe)
    if not declarations:
        return 0
    count = 0
    for f in m.used_functions:
        if f is None or not f.param_types:
            continue
        holes = [i for i, dt in enumerate(f.param_types)
                 if dt.obj_type is not None
                 and dt.obj_type.name == BUILTIN_FUNCTION]
        if not holes:
            continue
        answers: Dict[int, set] = {i: set() for i in holes}
        for text in declarations.get(f.name, ()):
            match = bgt_api.REGISTRATION.match(text)
            if match is None:
                continue
            params = [p.strip() for p in match.group("params").split(",")
                      if p.strip()]
            if len(params) != len(f.param_types):
                continue
            for i in holes:
                word = _BARE_WORD.search(params[i].replace("const", "", 1))
                if word is not None and word.group() in declarations:
                    answers[i].add(word.group())
        for i in holes:
            if len(answers[i]) != 1:
                continue
            word = answers[i].pop()
            ti = named.get(word)
            if ti is None:
                ti = named[word] = TypeInfo(name=word, kind="app")
            f.param_types[i].obj_type = ti
            count += 1
    return count


def name_engine_funcdefs(m: Module, api: Optional[Dict[str, Any]] = None,
                         exe: Optional[str] = None) -> int:
    """Give the `_builtin_function_` placeholder the name the engine gives it.

    AngelScript records every funcdef-typed value under one placeholder with
    no signature, so a registered callback parameter arrives as
    `_builtin_function_@` and nothing in the module can say which funcdef it
    is. Two sources outside the module can, and both are consulted: the
    engine's documentation (`bgt api pathfinder` gives `bool
    set_callback_function(pathfinder_callback@ callback)`) and, where that
    cannot be read or does not reach, the registration strings in the game's
    own runtime.

    Without it, `pf.set_callback_function(obj.method)` is emitted with the
    bare method and rejected twice over ("Can't pass class method as arg
    directly"), which was the last error left on Crazy Party. With it the
    delegate can be written `pathfinder_callback(obj.method)`.

    **How much surface this has is now measured rather than assumed, and it
    is one name.** Every BGT binary available here -- 1.3, Paladin, Super Egg
    Hunt and Crazy Party at 432 registrations, Psycho Strike's fork at 453,
    Manamon 2's at 509, spanning 2010 to 2019 -- registers exactly one
    funcdef, `pathfinder_callback`, taken by exactly one method,
    `pathfinder::set_callback_function`. Not even the fork that added
    Crypto++ and a newer AngelScript adds a second callback type. So this is
    a complete answer to the question rather than a sample of it.

    This lives on the BGT side on purpose: the sources are BGT's, and the
    decompiler stays an AngelScript decompiler. Returns how many parameters
    were named, and does nothing at all when neither source can be read.
    """
    named: Dict[str, TypeInfo] = {}
    count = 0
    if api is None:
        try:
            api = bgt_api.read()
        except (RuntimeError, OSError):
            api = None
    types: Dict[str, Any] = (api or {}).get("types") or {}
    for f in m.used_functions:
        owner = getattr(f, "object_type", None) if f is not None else None
        if owner is None or not f.param_types:
            continue
        entry = types.get(owner.name)
        if not entry:
            continue
        for line in entry.get("methods") or ():
            head, _, rest = line.partition("(")
            if head.split()[-1:] != [f.name]:
                continue
            match = SIGNATURE_PARAMS.search(line)
            if match is None:
                continue
            documented = [p.strip() for p in match.group(1).split(",") if p.strip()]
            if len(documented) != len(f.param_types):
                continue
            for dt, text in zip(f.param_types, documented):
                if (dt.obj_type is None
                        or dt.obj_type.name != BUILTIN_FUNCTION):
                    continue
                # `pathfinder_callback@ callback` -> the type, handle dropped.
                word = text.split()[0].rstrip("@&")
                if not word or not word[0].isalpha():
                    continue
                ti = named.get(word)
                if ti is None:
                    ti = named[word] = TypeInfo(name=word, kind="app")
                dt.obj_type = ti
                count += 1
            break
    # Whatever the documentation did not reach, the runtime may. It is asked
    # second rather than first because a documented signature carries the
    # parameter *name* as well, and only the help file has that.
    if exe:
        count += _name_from_registrations(m, exe, named)
    return count


class AdapterError(ValueError):
    pass


# Which instruction field each operand of a bytecode type lands in, in the
# order the operands are written. This mirrors asreader's `_read_bytecode`
# exactly; it is spelled out as data here so the operand count can be checked
# against the count BGT's own asBCInfo[] declares.
BC_FIELDS: Dict[str, Tuple[str, ...]] = {
    "asBCTYPE_NO_ARG": (),
    "asBCTYPE_W_ARG": ("w_arg",),
    "asBCTYPE_wW_ARG": ("w_arg",),
    "asBCTYPE_rW_ARG": ("w_arg",),
    "asBCTYPE_DW_ARG": ("dw_arg",),
    "asBCTYPE_QW_ARG": ("qw_arg",),
    "asBCTYPE_rW_DW_ARG": ("w_arg", "dw_arg"),
    "asBCTYPE_wW_DW_ARG": ("w_arg", "dw_arg"),
    "asBCTYPE_W_DW_ARG": ("w_arg", "dw_arg"),
    "asBCTYPE_DW_DW_ARG": ("dw_arg", "qw_arg"),
    "asBCTYPE_wW_rW_ARG": ("w_arg", "w_arg2"),
    "asBCTYPE_rW_rW_ARG": ("w_arg", "w_arg2"),
    "asBCTYPE_wW_W_ARG": ("w_arg", "w_arg2"),
    "asBCTYPE_W_rW_ARG": ("w_arg", "w_arg2"),
    "asBCTYPE_QW_DW_ARG": ("qw_arg", "dw_arg"),
    "asBCTYPE_rW_QW_ARG": ("w_arg", "qw_arg"),
    "asBCTYPE_wW_QW_ARG": ("w_arg", "qw_arg"),
    "asBCTYPE_wW_rW_rW_ARG": ("w_arg", "w_arg2", "qw_arg"),
    "asBCTYPE_wW_rW_DW_ARG": ("w_arg", "w_arg2", "dw_arg"),
    "asBCTYPE_rW_W_DW_ARG": ("w_arg", "w_arg2", "dw_arg"),
    "asBCTYPE_rW_DW_DW_ARG": ("w_arg", "dw_arg", "qw_arg"),
    "asBCTYPE_W_DW_DW_ARG": ("w_arg", "dw_arg", "qw_arg"),
    "asBCTYPE_W_QW_DW_ARG": ("w_arg", "qw_arg", "dw_arg"),
}

MASK = {"w_arg": 0xFFFF, "w_arg2": 0xFFFF, "dw_arg": 0xFFFFFFFF,
        "qw_arg": 0xFFFFFFFFFFFFFFFF}

# A 32-bit build writes a pointer-sized operand as one dword where the 64-bit
# table says quadword. The operand still means the same thing, and
# TranslateFunction reads it from the quadword field, so these three keep the
# 64-bit field assignment -- which is what asreader's legacy mode does.
LEGACY_BC_TYPE = {"ALLOC": "asBCTYPE_QW_DW_ARG",
                  "CALLSYS": "asBCTYPE_DW_ARG",
                  "CallPtr": "asBCTYPE_rW_ARG"}

#: The bytecode type the newer reader gives each opcode, by NAME. The
#: opcode numbering moved between the 2010-2012 AngelScript and the one
#: `asreader` models, so a lookup by number would answer about a different
#: instruction -- and the name is what both tables agree on.
NEWER_BC_TYPE = {name: bc_type
                 for name, bc_type, _size, _inc in asreader.OPCODES.values()}

#: What each behaviour of the 2010-2012 engine is, in the name the newer
#: reader uses. Read off what each one is registered on and what it looks
#: like: `_beh_1_` on `string` taking nothing and returning nothing is the
#: destructor, which is 2 later; `_beh_2_` with no owner returning an object
#: is the factory, which is 3; `_beh_10_` taking one argument and returning
#: an object is the assignment, which became the METHOD `opAssign` and is
#: how the decompiler recognises a string or array copy.
#:
#: `_beh_4_` on `_builtin_object_` is ADDREF, which this engine called on
#: `this` at the top of every method and released on the way out. Source
#: never wrote it and no later engine emits it, so it is named for what it
#: is and declared droppable in `purity.ENGINE_PURE`.
#:
#: **`_beh_10_` is the INDEX, and this map said assignment.** The
#: parameter is what refutes that: it is a `uint`, where an assignment
#: takes `const T&`. Asked of every behaviour both generations record,
#: with its owner and its signature, `_beh_10_` is always `(uint) -> T&`
#: -- `asBEHAVE_INDEX`, which is how an AngelScript of this vintage
#: registered subscripting, `opIndex` having arrived with the operator
#: rework in 2.22. `string::opAssign` is in the beta's own
#: `usedFunctions` under that name, so it was never a behaviour.
#:
#: Named wrongly, every indexed member write in the beta came out as an
#: assignment to the array itself: `this.items = local_1;
#: this.items = arg0;` where `sound_pool::play_stationary_extended` is
#: filling in the fields of `items[slot]`.
#: The array template's internal name, in both spellings a BGT build gives
#: it: `array` from BGT 1.0 on, `_builtin_array_` in the 2010 beta.
ARRAY_TEMPLATE = ("array", "_builtin_array_")
EARLY_BEHAVIOURS = {0: "$beh0", 1: "$beh2", 2: "$beh3", 4: "$addref",
                    10: "opIndex"}

# The opcodes whose operand is a global pointer: a global property, or (for the
# two that can carry one) a string constant.
GLOBAL_PTR_OPS = ("PGA", "PshGPtr", "LDG", "PshG4", "LdGRdR4",
                  "CpyGtoV4", "CpyVtoG4", "SetG4")


def _slot_fields(bc_type: str) -> Tuple[str, ...]:
    """Which of a bytecode type's operands are frame slots.

    The type's own name says so: `wW` is a slot written, `rW` one read, and a
    plain `W` is some other word -- an object-property index, say. Deriving it
    from the name rather than listing it per opcode keeps the two in step.
    """
    parts = bc_type[len("asBCTYPE_"):-len("_ARG")].split("_")
    return tuple(field for field, part in zip(BC_FIELDS[bc_type], parts)
                 if part in ("wW", "rW"))


SLOT_FIELDS: Dict[str, Tuple[str, ...]] = {
    bc_type: _slot_fields(bc_type) for bc_type in BC_FIELDS}

INT, UINT, I64, U64, FLT, DBL, BOOL, I16 = 70, 77, 73, 80, 81, 94, 67, 72

# Opcodes that name the type of their operands, per slot, in the order
# BC_FIELDS lists them (0 where an operand is not a slot or says nothing).
# AngelScript has a separate opcode per operand type for every arithmetic,
# comparison and two-slot conversion, which makes these authoritative.
TYPED_SLOT_OPS: Dict[str, Tuple[int, ...]] = {}
for _ops, _token in (
        (("ADDi", "SUBi", "MULi", "DIVi", "MODi", "POWi"), INT),
        (("ADDu", "SUBu", "MULu", "DIVu", "MODu", "POWu"), UINT),
        (("ADDf", "SUBf", "MULf", "DIVf", "MODf", "POWf"), FLT),
        (("ADDd", "SUBd", "MULd", "DIVd", "MODd", "POWd"), DBL),
        (("ADDi64", "SUBi64", "MULi64", "DIVi64", "MODi64", "POWi64"), I64),
        (("DIVu64", "MODu64", "POWu64"), U64)):
    for _op in _ops:                      # wW_rW_rW: destination, then both sources
        TYPED_SLOT_OPS[_op] = (_token, _token, _token)
TYPED_SLOT_OPS.update({
    "POWdi": (DBL, DBL, INT),             # double ** int
    # rW_rW comparisons: both operands
    "CMPi": (INT, INT), "CMPu": (UINT, UINT), "CMPf": (FLT, FLT),
    "CMPd": (DBL, DBL), "CMPi64": (I64, I64), "CMPu64": (U64, U64),
    # rW_DW comparisons against an immediate
    "CMPIi": (INT, 0), "CMPIu": (UINT, 0), "CMPIf": (FLT, 0),
    # wW_rW_DW arithmetic with an immediate
    "ADDIi": (INT, INT, 0), "SUBIi": (INT, INT, 0), "MULIi": (INT, INT, 0),
    "ADDIf": (FLT, FLT, 0), "SUBIf": (FLT, FLT, 0), "MULIf": (FLT, FLT, 0),
    # rW unary, acting on the slot itself
    "IncVi": (INT,), "DecVi": (INT,), "NEGi": (INT,), "NEGf": (FLT,),
    "NEGd": (DBL,), "NEGi64": (I64,),
    # wW_rW conversions: destination type, then source type. The in-place
    # ones (iTOf, fTOi, dTOi64 ...) say nothing about a single slot, because
    # the slot holds the source before and the result after.
    "iTOd": (DBL, INT), "uTOd": (DBL, UINT), "fTOd": (DBL, FLT),
    "dTOi": (INT, DBL), "dTOu": (UINT, DBL), "dTOf": (FLT, DBL),
    "i64TOf": (FLT, I64), "u64TOf": (FLT, U64), "fTOi64": (I64, FLT),
    "fTOu64": (U64, FLT), "uTOi64": (I64, UINT), "iTOi64": (I64, INT),
    "i64TOi": (INT, I64),
})

# Opcodes that give a slot's width but not its type. A guess, taken only where
# nothing above fired: AngelScript writes a bool with SetV1 far more often than
# an int8, and a 4-byte slot is an int more often than a float -- and when it
# is wrong the compiler says so, which is why these are kept separate.
WIDTH_SLOT_OPS: Dict[str, int] = {
    "SetV1": BOOL, "WRTV1": BOOL, "RDR1": BOOL,
    "SetV2": I16, "WRTV2": I16, "RDR2": I16,
    "SetV4": INT, "CpyVtoV4": INT, "PshV4": INT, "WRTV4": INT, "RDR4": INT,
    "CpyVtoR4": INT, "CpyRtoV4": INT, "CpyVtoG4": INT, "CpyGtoV4": INT,
    "SetV8": DBL, "CpyVtoV8": DBL, "PshV8": DBL, "WRTV8": DBL, "RDR8": DBL,
    "CpyVtoR8": DBL, "CpyRtoV8": DBL,
    "BNOT": INT, "BAND": INT, "BOR": INT, "BXOR": INT,
    "BSLL": INT, "BSRL": INT, "BSRA": INT,
    "BNOT64": I64, "BAND64": I64, "BOR64": I64, "BXOR64": I64,
    "BSLL64": I64, "BSRL64": I64, "BSRA64": I64,
}


def _sign_agnostic_int_ops(instruction_set):
    """Integer opcodes that do NOT distinguish signed from unsigned.

    `instruction_set` is the set of opcode NAMES this build declares, read
    out of the executable -- not `TYPED_SLOT_OPS`, which lists `ADDu`,
    `SUBu` and `MULu` for completeness although no BGT build has them. Asked
    of the static table instead, `ADDi`, `SUBi` and `MULi` come out
    authoritative and the whole rule changes meaning. Read the instruction
    set, not a table about it.

    **Derived rather than listed, and the first attempt at this was listed.**
    An integer operation carries signedness exactly when a `u` spelling of it
    also exists, because only then did the compiler have to choose; where
    there is no `u` form the `i` form serves both and its `INT` vote is no
    evidence that the slot is signed. Asked of BGT's instruction set:

      a `u` sibling exists, so AUTHORITATIVE
          CMPi/CMPu  CMPIi/CMPIu  DIVi/DIVu  MODi/MODu  POWi/POWu
          dTOi/dTOu  iTOd/uTOd  iTOi64/uTOi64
      no `u` sibling, so agnostic
          ADDi SUBi MULi ADDIi SUBIi MULIi NEGi IncVi DecVi POWdi i64TOi

    Writing that list by hand got **four of the eleven wrong** -- `IncVi` and
    `DecVi` are the opcode names, not `INCi`/`DECi`, and the hand list also
    carried six names that vote `I64` or do not appear at all. The missing
    `IncVi` is the loop counter, so the rule did nothing where it mattered:
    on Super Egg Hunt the written project came out **byte-identical** and
    only the one-file render moved, which is exactly the shape of a change
    that looks measured and measured nothing.

    `array<T>::length()` returns `uint`, so that title's mode setup computes
    `length() - 1` with `SUBIi` -- agnostic -- and compares the loop counter
    with `CMPu` -- authoritative. Counting the `SUBIi` as an `INT` vote and
    keeping the first vote seen declared the slot `int`, so the rebuilt
    module emitted `CMPi`: a signed compare where the original compares
    unsigned, which differs exactly when the array is empty, since
    `length() - 1` is 4,294,967,295 unsigned and -1 signed.
    """
    def siblings(name):
        out = set()
        if name.endswith("i"):
            out.add(name[:-1] + "u")
        if name.endswith("i64"):
            out.add(name[:-3] + "u64")
        # Wherever the `i` sits: a CONVERSION carries it at the front,
        # `iTOd` against `uTOd`, which the two rules above cannot reach.
        at = name.find("i")           # case-sensitive, so `IncVi` is safe
        if at >= 0:
            out.add(name[:at] + "u" + name[at + 1:])
        return out

    return frozenset(name for name, tokens in TYPED_SLOT_OPS.items()
                     if (INT in tokens or I64 in tokens)
                     and name in instruction_set
                     and not (siblings(name) & instruction_set))


# A slot these touch holds a handle rather than an object: the engine's own
# record says which slots are objects but not which are references to one.
HANDLE_SLOT_OPS = ("RefCpyV", "ClrVPtr", "STOREOBJ", "LOADOBJ")

# The type a funcdef-typed value is recorded under in this generation. In a
# data type it is followed by the whole nested signature, which identifies the
# funcdef; in `objVariableTypes` it stands alone and identifies nothing.
BUILTIN_FUNCTION = "_builtin_function_"


def _s16(value: int) -> int:
    """A frame slot is a signed short; negative offsets are the parameters."""
    return value - 0x10000 if value >= 0x8000 else value


def _token(t: int) -> int:
    """BGT's eTokenType id in the numbering the newer reader uses.

    Two tokens were inserted into `eTokenType` between the two generations, at
    36 (`variadic`) and 64 (`foreach`), so every id at or above those shifts up
    by one. Confirmed from both ends: BGT's own primitive ids (65 bool, 68 int,
    79 float, 92 double, from its shipped class sources and member widths) map
    onto 67/70/81/94, which is what the newer reader calls those types.
    """
    return t + int(t >= 36) + int(t >= 64)


def _text(value: Any) -> str:
    """A reader string as `str`. It comes back as bytes, latin1 on the wire."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin1")
    return value or ""


class _Translator:
    """Holds `.module` so asreader's own TranslateFunction port can run on it.

    Instruction resolution -- call targets, string constants, global and
    property names, jump targets -- is `asCReader::TranslateFunction`, and it is
    identical for both engines because the serialised operands are. Rather than
    transcribe it a second time, the two methods are borrowed from the reader
    that already has it.
    """
    _post_process = asreader._Reader._post_process
    _translate_function = asreader._Reader._translate_function

    def __init__(self, module: Module,
                 positions_are_dwords: bool = False) -> None:
        self.module = module
        #: The one operand kind the two engines do NOT serialise alike --
        #: see `asreader._Reader.positions_are_dwords`.
        self.positions_are_dwords = positions_are_dwords


class Builder:
    def __init__(self, data: bytes, info: Dict[str, Any],
                 opcodes: Dict[int, Dict[str, Any]]) -> None:
        self.data = data
        self.info = info
        self.opcodes = opcodes
        #: Which integer opcodes carry signedness, for THIS build -- see
        #: `_sign_agnostic_int_ops`. Per build because the answer comes from
        #: the instruction set the executable declares.
        self.sign_agnostic = _sign_agnostic_int_ops(
            {entry["name"] for entry in opcodes.values()})
        self.m = Module(debug_info=False)
        self.m.bytecode_profile = (info.get("profile")
                                   or "bgt_%s" % info["dialect"])
        #: How a stored `eTokenType` becomes the one the IR uses: this
        #: generation is four lower, BGT 1.3 two -- and one 1.3-shaped build
        #: carries the four-lower numbering, which is why this asks the
        #: reader's own answer rather than only whether the module came
        #: through the early reader. Getting it wrong is not subtle but it
        #: is confident: every `void` function came out returning `uint64`
        #: and every `int` local as `tok68`.
        self.token = (as_early.token
                      if info.get("early") or info.get("token_shift") == 4
                      else _token)
        #: Whether the operands are stored this generation's way -- a word
        #: as two raw bytes, a dword as a plain encoded integer, a quadword
        #: as eight raw bytes -- rather than as the newer varints.
        self.early = bool(info.get("early"))
        #: ...and whether the BEHAVIOUR numbering is that generation's,
        #: which is a separate question: one build stores its operands the
        #: newer way and numbers its behaviours the older way. Taking the
        #: two together read every string temp's destructor as a
        #: copy-construction.
        self.early_behaviours = bool(info.get("early")
                                     or info.get("early_behaviours"))
        #: ...and whether the opcode NUMBERING is that generation's, which
        #: is a third separate question. Aliens Attack (2012-03) stores its
        #: operands 1.3's way and numbers its opcodes the old way, so the
        #: name and the operand shape come from its own table while the
        #: reading stays the newer one. Taking the two together decoded
        #: `PUSH` as `PshGPtr` and refused the module outright.
        self.early_opcodes = bool(info.get("early")
                                  or info.get("early_opcodes"))
        #: ...and whether an `ALLOC`'s callee operand is worth reading at
        #: all for a type the module does not declare. Carried on the
        #: module, because the decompiler is where the arity is used.
        #: The 2011 and 2012 engines read by `as_early` are such builds too,
        #: and leaving them out cost every one of them the strings it copied
        #: into an argument: `PSF 6 ; <member> ; ALLOC string 33` resolved 33
        #: to a callee with no parameters, so the member became the
        #: destination and the call got `null` -- 101 such arguments in
        #: Antony, 77 in Grodan Gun, 12 in Ljudfarmen, and Survive would not
        #: compile. **The 2010 beta is not one**: its operand names the copy
        #: constructor, and taking the stack rule there instead puts 18
        #: `null`s INTO Palace Punch-up. So it is the release, measured both
        #: ways, that decides.
        self.m.alloc_callee_script_only = bool(
            info.get("alloc_callee_script_only")
            or (info.get("early") and info.get("release") != "2010-07"))
        #: The 2010 beta resolves a type only once it has been declared: its
        #: own compiler says "Identifier 'dynamic_menu' is not a data type"
        #: for `funcdef int menu_callback(dynamic_menu@, string);` ahead of
        #: the class -- which is why BGT's own `dynamic_menu.bgt` declares
        #: that funcdef at the END of the file. Every later engine resolves
        #: forward, so only this release changes where a funcdef goes.
        self.m.declare_before_use = bool(
            info.get("early") and info.get("release") == "2010-07")
        self._types: Dict[int, TypeInfo] = {}      # id(type_info dict) -> TypeInfo
        self._named: Dict[Tuple[str, str], TypeInfo] = {}
        self._dts: Dict[int, DataType] = {}
        self._fns: Dict[int, Function] = {}
        self._order: List[Function] = []
        # (data type, nested signature record) for every `_builtin_function_`
        self._builtin_functions: List[Tuple[DataType, Dict[str, Any]]] = []
        # The funcdefs this module declares, for the placeholder above.
        self._funcdefs: List[TypeInfo] = []
        # Which bit marks a script class moved three times across the
        # 2010-2012 releases, so the reader derives it and passes it on.
        self._script_object = (
            info.get("script_object_flag")
            or (as_module.ASOBJ_SCRIPT_OBJECT_TAGGED
                if info["dialect"] == as_module.TAGGED
                else as_module.ASOBJ_SCRIPT_OBJECT))

    # -- types -------------------------------------------------------------

    def _is_interface(self, decl: Dict[str, Any]) -> bool:
        return bool(decl["flags"] & self._script_object) and decl["size"] == 0

    def declared(self, kind: str, name: str, ns: str, **kw: Any) -> TypeInfo:
        """A type the module declares. Registered by name so references find it."""
        ti = self._named.get((ns, name))
        if ti is None:
            ti = TypeInfo(kind=kind, name=name, namespace_=ns, **kw)
            self._named[(ns, name)] = ti
        else:
            ti.kind = kind
            for key, value in kw.items():
                setattr(ti, key, value)
        return ti

    def ti(self, ref: Optional[Dict[str, Any]]) -> Optional[TypeInfo]:
        """Resolve one ReadTypeInfo record to a TypeInfo."""
        if ref is None or "kind" not in ref:       # null, or an unresolved back-ref
            return None
        cached = self._types.get(id(ref))
        if cached is not None:
            return cached

        kind = ref["kind"]
        if kind == "named":
            ti = self._named.get((ref["namespace"], ref["name"]))
            if ti is None:
                ti = self.declared("app", ref["name"], ref["namespace"])
        elif kind == "template":
            # A template instance is a type of its own; its arguments live on
            # the DataType that refers to it.
            ti = TypeInfo(kind="template", name=ref["name"],
                          namespace_=ref.get("namespace", ""))
            # BGT's one template is the array, and its source syntax is `T[]`:
            # the compiler's own registered signatures say so
            # (`string[]@ string_split(const string& in, const string& in,
            # bool)`, read out of bgt.exe). Written `array<string>` it is
            # "Identifier 'array' is not a data type".
            #
            # **And the template's own NAME is a per-build field**, like the
            # string factory's and the template factory stub's. The 2010 beta
            # calls it `_builtin_array_` -- 7 occurrences in Palace
            # Punch-up's runtime, where `array` does not appear at all, while
            # that same runtime registers `string[]@ find_files(...)`, so the
            # source syntax is `T[]` there too. Known by one name only, the
            # other build's arrays came out as
            # `_builtin_array_<sound> preloads(50);`, which is "Expected
            # identifier" and then "Instead found '<'".
            if ref["name"] in ARRAY_TEMPLATE and not ref.get("namespace"):
                ti.template_syntax = "suffix"
        elif kind == "subtype":
            ti = TypeInfo(kind="subtype", name=ref["name"],
                          template_typename=ref["name"])
        elif kind == "child":
            owner = self.ti(ref.get("owner"))
            ti = TypeInfo(kind="funcdef", name=ref["name"], parent_class=owner,
                          namespace_=owner.namespace_ if owner else "")
        elif kind == "listpattern":
            ti = TypeInfo(kind="list", name="$list")
        else:                                      # pragma: no cover - guarded above
            raise AdapterError("unknown type-info kind %r" % kind)
        self._types[id(ref)] = ti
        return ti

    def dt(self, d: Optional[Dict[str, Any]]) -> DataType:
        """Resolve one ReadDataType record to a DataType."""
        if d is None or "token" not in d:
            return DataType()
        cached = self._dts.get(id(d))
        if cached is not None:
            return cached
        out = DataType(token_type=self.token(d["token"]),
                       is_object_handle=d["handle"],
                       is_handle_to_const=d["const"],
                       is_reference=d["reference"],
                       is_readonly=d["readonly"])
        self._dts[id(d)] = out                     # before subtypes: they may recurse
        ref = d.get("type")
        out.obj_type = self.ti(ref)
        if isinstance(d.get("funcdef"), dict):
            self._builtin_functions.append((out, d["funcdef"]))
        out.template_subtypes.extend(self.subtypes(ref))
        return out

    def subtypes(self, ref: Optional[Dict[str, Any]]) -> List[DataType]:
        """A template reference's arguments, in order.

        `'s'` introduces a whole data type; the other form writes a single
        encoded value, and that value is a **token type**, not an engine type
        id. Psycho Strike's are 65, 68, 75 and 76 -- this generation's bool,
        int, uint and uint8 -- so `int[] get_list_selections(int)` came out as
        `tok0[]`, which is not a type the compiler knows.
        """
        if not isinstance(ref, dict) or ref.get("kind") != "template":
            return []
        out = []
        for sub in ref.get("subtypes", []):
            if "token" in sub:
                out.append(self.dt(sub))
            else:
                out.append(DataType(
                    token_type=self.token(sub.get("typeid", 0))))
        return out

    #: How many bytes a property of each primitive type occupies, which
    #: is what makes the offset reading self-verifying. Read off the
    #: beta's own layout: a `bool` takes one byte (`dynamic_menu`'s two
    #: flags are at 16 and 17), a `double` eight (`sound_pool_item`'s six
    #: run 36, 44, 52, 60, 68, 76) and a pointer, a handle, a reference
    #: and every four-byte primitive take four.
    PROPERTY_WIDTHS = {"bool": 1, "int8": 1, "uint8": 1,
                       "int16": 2, "uint16": 2,
                       "int64": 8, "uint64": 8, "double": 8}

    def property_offsets(self, ti) -> Dict[int, str]:
        """{byte offset: name}, where the record really holds offsets.

        The third field of a property record is one byte. The 2010 beta
        puts the property's **byte offset** there -- its `ADDSi` names a
        property that way, having no `usedObjectProperties` table -- and
        the 2011 and 2012 builds put the flags there, which is 0 for every
        property of every class in all four of them.

        Both readings parse, so this is not trialled against the EOF
        landing: it is **checked**. The offsets must not decrease, and the
        last one plus its own property's width must equal the class's
        declared size. Five of the beta's five classes land exactly --
        104 + 8 = 112, 36 + 4 = 40, 24 + 4 = 28, 72 + 4 = 76, 52 + 4 = 56
        -- and the later builds fail at the first class, 0 + 1 against 89.
        """
        props = ti.properties or []
        if not props or not ti.size:
            return {}
        offsets = [flags for _n, _dt, flags in props]
        if offsets != sorted(offsets) or len(set(offsets)) != len(offsets):
            return {}
        name, dt, last = props[-1]
        width = self.PROPERTY_WIDTHS.get(
            dt.format().replace("const ", "").replace("&", "").strip(), 4)
        if last + width != ti.size:
            return {}
        return {flags: n for n, _dt, flags in props}

    def dt_of_type(self, ref: Optional[Dict[str, Any]],
                   handle: bool = False) -> DataType:
        """A DataType for an object whose record is a bare ReadTypeInfo.

        `objVariableTypes` names a slot's type that way. A template's arguments
        belong to the DataType rather than to the type, so they have to be
        carried across here too -- without them the slot is declared `array@`,
        and this generation has no `array` identifier: its arrays are `T[]`.
        """
        return DataType(token_type=5, obj_type=self.ti(ref),
                        is_object_handle=handle,
                        template_subtypes=self.subtypes(ref))

    # -- functions ---------------------------------------------------------

    def fn(self, rec: Optional[Dict[str, Any]]) -> Optional[Function]:
        """Build (once) the Function for one ReadFunction record."""
        if rec is None or "name" not in rec:       # null marker, or a bad back-ref
            return None
        cached = self._fns.get(id(rec))
        if cached is not None:
            return cached

        params = [self.dt(p) for p in rec.get("params", [])]
        defaults: List[Optional[str]] = list(rec.get("defaults", []))
        # The list is written **last parameter first** (`asCReader` assigns the
        # n-th string read to `defaultArgs[length - n - 1]`), and only the
        # parameters that have one are written, so they are the trailing ones.
        # Reverse, then pad at the front.
        #
        # Read in file order instead, every default lands on the wrong
        # parameter -- which still prints a plausible declaration, and changes
        # what a call that omits an argument does. Paladin's
        # `storyline_scroll(string, bool = true, bool = true, bool = false,
        # STORYLINE_LOOP@ = null)` came out as `bool = null, bool = false,
        # bool = true, STORYLINE_LOOP@ = true`: 220 errors, and the compiler's
        # own candidate line is what showed it.
        defaults = ([None] * max(0, len(params) - len(defaults))
                    + list(reversed(defaults)))
        inout = list(rec.get("inOut", []))
        inout += [0] * max(0, len(params) - len(inout))

        f = Function(name=rec["name"],
                     return_type=self.dt(rec.get("returns")),
                     param_types=params,
                     in_out_flags=inout,
                     default_args=defaults,
                     func_type=rec.get("funcType") or 0,
                     namespace_=rec.get("namespace") or "",
                     flags_byte=rec.get("traits", 0),
                     vf_table_idx=rec.get("vfTableIdx", 0))
        self._fns[id(rec)] = f
        self._order.append(f)
        owner = self.ti(rec.get("owner"))
        if owner is not None:
            if owner.kind == "funcdef":            # a class-scoped funcdef
                f.parent_class = owner.parent_class
            else:
                f.object_type = owner
        f.has_debug_info = False
        f.variable_space = rec.get("stackNeeded", 0)
        f.obj_variable_info = list(rec.get("objInfo", []))
        f.try_catch_info = [(t, c, 0) for t, c in rec.get("tryCatch", [])]
        if rec.get("body"):
            decode = self.decode_early if self.early else self.decode
            f.bytecode = decode(rec["body"], rec["instructions"], rec["name"])
            self.slot_types(f, rec)
            self.debug_names(f, rec)
        return f

    def debug_names(self, f: Function, rec: Dict[str, Any]) -> None:
        """Overlay a DEBUG build's own names on the slots inferred from bytecode.

        `slot_types` above is a whole section of this project's notes: the
        engine records a declaration only for an *object* local, so a scalar
        slot has no type at all and no slot has a name, and both have to be
        guessed from the opcodes that touch them. A `-c` build records the
        name, the type and the declaration position of every local and every
        parameter, which is the same information `nvgt/asreader` reads for
        NVGT's debug builds -- and `FuncDecompiler` already consumes it, from
        `param_names` for the signature and from `variables` for the body.

        **The two lists are merged rather than swapped**, because they answer
        different halves. Debug info names what the SOURCE declared and says
        nothing about the compiler's own scratch slots; `slot_types` types
        every slot the bytecode touches and cannot tell the two apart. So a
        slot's own declarations replace its inferred entry and the inferred
        entries stand for every slot the source never named -- which is what
        lets a temporary still be folded into its use while a real local
        keeps its name. A declared local the bytecode never computes with --
        a `string` the body only passes along -- has no inferred entry at
        all, so it is appended rather than dropped.

        **Every declaration is kept, not one per slot.** The compiler reuses
        a slot hard: Air Puck's `netloop` makes twenty-seven declarations in
        slot 26 and twenty-one in slot 23, mixing `int`, `uint` and `bool`.
        Keyed by offset, only the last survived -- so `run_extended`'s slot
        13, which is `int i` and then `bool success`, gave the loop counter
        the name `success` and the type `bool`:

            for (success = false; (success ? 1 : 0) < item_count; success++)
            Error: Illegal operation on this datatype

        `FuncDecompiler.redeclare` exists for exactly this and is what the
        NVGT side relies on for its own debug builds: each declaration takes
        effect at its own recorded position. It needs all of them, in the
        order the record lists them.
        """
        debug_vars = rec.get("variables")
        if (debug_vars is None and not rec.get("paramNames")
                and not rec.get("section")):
            return
        f.has_debug_info = True
        f.param_names = [_text(n) for n in rec.get("paramNames") or ()]
        # `as_early` calls this field `section`; one question, two keys.
        f.script_section = _text(rec.get("scriptSection")
                                 or rec.get("section") or b"")
        f.declared_at = rec.get("declaredAt") or 0
        f.line_numbers = list(rec.get("lineNumbers") or ())

        by_slot: Dict[int, List[Any]] = {}
        for v in debug_vars or ():
            by_slot.setdefault(v["stack_offset"], []).append(v)

        # **A name belongs to one offset.** The source may declare `i` twice
        # in one body -- Air Puck's `netloop` has a `string i` in slot 18 and
        # a `uint i` in slot 16, in different blocks -- and a slot's
        # declaration is hoisted to the top of the body, so the two collide
        # and the second assignment is a type error. The first offset to
        # claim a name keeps it; a name reused at the SAME offset is one
        # variable in two scopes and keeps it too. Parameters claim theirs
        # first, because a local may not shadow one.
        owner: Dict[str, int] = {name: -1 - i
                                 for i, name in enumerate(f.param_names)}

        def claim(name: str, off: int) -> str:
            if not name:
                return name
            if owner.setdefault(name, off) == off:
                return name
            for n in range(2, 1000):
                alt = "%s_%d" % (name, n)
                if owner.setdefault(alt, off) == off:
                    return alt
            return name

        def declarations(off: int) -> List[Any]:
            return [asreader.ScriptVariable(
                declared_at=v["declared_at"],
                name=claim(_text(v["name"]), off),
                stack_offset=off, type=self.dt(v["type"]))
                for v in by_slot[off]]

        # The inferred list keeps its order, because `FuncDecompiler` reads
        # that order to find where the compiler's own scratch begins.
        rebuilt: List[Any] = []
        placed = set()
        for sv in f.variables:
            if sv.stack_offset not in by_slot:
                rebuilt.append(sv)
            elif sv.stack_offset not in placed:
                placed.add(sv.stack_offset)
                rebuilt.extend(declarations(sv.stack_offset))
        for off in sorted(by_slot):
            if off > 0 and off not in placed:
                rebuilt.extend(declarations(off))
        f.variables = rebuilt

    # -- slot types --------------------------------------------------------

    def slot_types(self, f: Function, rec: Dict[str, Any]) -> None:
        """Fill `f.variables` with one typed, unnamed entry per frame slot.

        The newer engine saves a declaration for every local -- offset and type
        always, name only with debug info -- and that is what tells a
        decompiler which slots are real variables rather than compiler
        scratch. This generation saves it only for *object* locals
        (`objVariableTypes`), so the scalar slots have to be typed from the
        bytecode, which is a sound source for them: AngelScript's arithmetic,
        comparison and conversion opcodes each name their operand type.

        Why it matters beyond readability: a slot with no type cannot be
        declared, so the decompiler folds it into the expressions that read it.
        Folded into *several* reads, a call is then written -- and run -- once
        per read. That is how one body came out as a 21,000-character
        expression calling `enemies_in_range` fourteen times where the source
        called it once.

        Object types come from the engine's own record and win over anything
        inferred; between inferences, a type-tagged opcode beats a width-only
        hint, because `SetV4` is as true of an int as of a float.
        """
        strong: Dict[int, List[int]] = {}
        weak: Dict[int, List[int]] = {}
        handles: set = set()
        #: Votes from an integer op that does not distinguish signedness.
        #: Promoted into `strong` below, but only for a slot that no
        #: authoritative op has typed.
        agnostic: Dict[int, List[int]] = {}

        #: The two handle writes `HANDLE_SLOT_OPS` cannot see, because in
        #: both the slot is named by something other than the instruction
        #: doing the writing. `PSF v ; REFCPY` is the unfused form of
        #: `RefCpyV` and means the same thing; `SetV4 v, 0` into a slot
        #: `objVariableTypes` records as an object is `@v = null`, there
        #: being no `ClrVPtr` in this instruction set.
        object_slots = {ov[-1] for ov in rec.get("objVars", [])}
        for index, ins in enumerate(f.bytecode):
            if ins.name == "PSF":
                # `GETOBJREF n` between them converts a value further down
                # the stack and leaves the destination where it is:
                # `VAR 8 ; PSF 6 ; GETOBJREF 1 ; REFCPY` is `@slot6 = slot8`
                # in BGT's own `dynamic_menu::run_extended`, and missed it
                # declared `sound local_6;` and assigned it by value.
                nxt = next((f.bytecode[j] for j in
                            range(index + 1, min(index + 4, len(f.bytecode)))
                            if f.bytecode[j].name not in
                            ("SUSPEND", "GETOBJREF", "GETREF")), None)
                if nxt is not None and nxt.name == "REFCPY":
                    handles.add(_s16(ins.w_arg))
            elif (ins.name in ("SetV4", "SetV8") and not ins.dw_arg
                  and _s16(ins.w_arg) in object_slots):
                handles.add(_s16(ins.w_arg))
            #: ...and a slot COMPARED as an integer is a handle. An object
            #: held by value is compared through its `opEquals`; `CMPi` on
            #: two object slots compares the pointers, which is `is`. The
            #: 2011 engine writes `sound@ s; if (s is null)` as
            #: `SetV4 5, 0 ; CMPi 4, 5`, and slot 4 is never written at all,
            #: so nothing else says it is a handle -- it came out
            #: `sound local_4;` compared with `==`, which is no program.
            elif (ins.name == "CMPi"
                  and _s16(ins.w_arg) in object_slots
                  and _s16(ins.w_arg2) in object_slots):
                handles.add(_s16(ins.w_arg))
                handles.add(_s16(ins.w_arg2))

        #: **A `STOREOBJ` of the string factory's result is not a handle.**
        #: The 2010 to 2011-02 engines hand a literal back in the object
        #: register, so it reaches its slot by `STOREOBJ` -- the opcode that
        #: is otherwise the plainest handle witness there is. Counted as one,
        #: every string temp was declared `string@`, which is "Object handle
        #: is not supported for this type" in every engine: 22 errors in BGT
        #: 1.0's Power Player, and the 281 this file records for Palace
        #: Punch-up, with Ljudfarmen's 73 declarations beside them.
        used = ((getattr(self, "info", None) or {}).get("tail")
                or {}).get("used_functions") or []
        factory_stores = set()
        #: Only the early generation hands a VALUE type back this way. From
        #: 2011-09 a string comes back through a hidden return address, so
        #: a `STOREOBJ` of a non-handle return there is a reference type --
        #: Sable's `find_sounds` returns a `string[]` -- and whether the
        #: source held it by handle is not this rule's to change.
        early = bool(getattr(self, "early", False))
        ret = (rec or {}).get("returns") or {}
        returns_by_value = bool(ret.get("token") == 5 and ret.get("type")
                                and not ret.get("handle"))
        prev = None
        for ins in f.bytecode:
            if ins.name == "SUSPEND":
                continue
            #: ...and the same is true of ANY call whose declared return is
            #: an object by value rather than a handle: `string::opAdd`
            #: returns a `string` the same way, so `"music\\" + list[0]`
            #: landed in a `string@` too. The record says it outright --
            #: a return type with no handle flag cannot be a handle. A
            #: METHOD is no different: Maestro Monster's `form.bgt` stores
            #: `control::type_to_name()`, a `CALLINTF`, the same way.
            returns = ((used[prev.dw_arg] or {}).get("returns")
                       if prev is not None
                       and prev.name in ("CALLSYS", "CALL", "CALLINTF")
                       and 0 <= prev.dw_arg < len(used) else None)
            if (early and ins.name == "STOREOBJ" and returns
                    and returns.get("token") == 5 and returns.get("type")
                    and not returns.get("handle")):
                factory_stores.add(id(ins))
            #: ...and `LOADOBJ` returning a slot from a function that
            #: returns an object BY VALUE is the same thing at the other end:
            #: the 2010 engines hand a returned `string` back in the object
            #: register, so Palace Punch-up's `serialize_player` declared its
            #: result `string@`.
            if early and ins.name == "LOADOBJ" and returns_by_value:
                factory_stores.add(id(ins))
            prev = ins

        for ins in f.bytecode:
            slots = SLOT_FIELDS.get(ins.bc_type, ())
            if ins.name in HANDLE_SLOT_OPS and id(ins) not in factory_stores:
                handles.add(_s16(ins.w_arg))
            typed = TYPED_SLOT_OPS.get(ins.name)
            if typed is not None:
                # An integer op with no `u` form says four bytes and a whole
                # number, not which signedness -- so its vote is kept apart
                # and used only where nothing authoritative disagrees.
                into = (agnostic if ins.name in self.sign_agnostic
                        else strong)
                for field, token in zip(BC_FIELDS[ins.bc_type], typed):
                    if token and field in slots:
                        votes = into.setdefault(_s16(getattr(ins, field)), [])
                        if token not in votes:
                            votes.append(token)
                continue
            width = WIDTH_SLOT_OPS.get(ins.name)
            if width is not None:
                for field in slots:
                    hints = weak.setdefault(_s16(getattr(ins, field)), [])
                    if width not in hints:
                        hints.append(width)

        for offset, votes in agnostic.items():
            # Only where nothing authoritative said otherwise: a `CMPu` on
            # the slot is the compiler saying it knew the operands were
            # unsigned, and a `SUBIi` on the same slot is the one opcode
            # either signedness uses.
            have = strong.setdefault(offset, [])
            if not any(token != 67 for token in have):
                for token in votes:
                    if token not in have:
                        have.append(token)
            if not have:
                del strong[offset]

        variables = []
        for token, offset in ((ov[0], ov[-1]) for ov in rec.get("objVars", [])):
            dt = self.dt_of_type(token, handle=offset in handles)
            if dt.obj_type is not None and dt.obj_type.name == BUILTIN_FUNCTION:
                # The placeholder type a funcdef-typed variable is recorded
                # under. `objVariableTypes` carries no signature with it, so
                # which funcdef it is cannot be read off the record -- and
                # `_builtin_function_@` is not a type any source can name.
                #
                # One funcdef in the module makes it unambiguous. Otherwise
                # the slot is left to whatever the opcodes say, which is the
                # right answer more often than it sounds: a slot recorded as
                # an object *and* used by integer opcodes is a reused slot,
                # and the placeholder is the half that cannot be declared
                # (Paladin's `puck::act` uses slot 9 with RDR4 and PshV4).
                if len(self._funcdefs) != 1:
                    continue
                dt = DataType(token_type=5, obj_type=self._funcdefs[0],
                              is_object_handle=True, guessed_funcdef=True)
            variables.append(asreader.ScriptVariable(stack_offset=offset, type=dt))
            strong.pop(offset, None)
            weak.pop(offset, None)
        for offset, votes in strong.items():
            if offset <= 0:
                continue
            for token in self._slot_votes(offset, votes, weak):
                variables.append(asreader.ScriptVariable(
                    stack_offset=offset, type=DataType(token_type=token)))
        for offset, hints in weak.items():
            if offset > 0 and offset not in strong:
                for token in self._width_votes(hints):
                    variables.append(asreader.ScriptVariable(
                        stack_offset=offset,
                        type=DataType(token_type=token)))
        f.variables = variables
        # **This list has no declaration order, and saying so matters.** The
        # newer engine writes one declaration per local in the order the
        # builder declared them, which is what tells a decompiler where the
        # source's own locals stop and the compiler's scratch begins. Nothing
        # here is in that order: object slots come from `objVariableTypes` in
        # record order, and every scalar is appended the first time a typed
        # opcode happens to mention it -- bytecode order, which says nothing
        # about scope. A consumer that reads meaning into it is reading a
        # field that exists and means nothing, so it is flagged rather than
        # left to look like the real thing.
        f.synthetic_variables = True

    @staticmethod
    def _slot_votes(offset: int, votes: List[int],
                    weak: Dict[int, List[int]]) -> List[int]:
        """The declarations to record for one slot, given its evidence.

        One slot serves several source locals, and without debug information
        there is nothing to say which is live where: `clear_pathway` uses slot
        1 as an int it returns *and* as the bool it writes to a `bool&out`
        parameter. Where the evidence is a bool and a number both, both
        declarations are recorded -- which is exactly what the newer format
        would hold for a reused slot, and what the decompiler already reads to
        pick the numeric type and convert the boolean uses. Typed as a bool
        alone it was 104 errors in that one body.

        Any other disagreement keeps the first vote: two numeric types in one
        slot is a width difference the bytecode does not usually make, and
        guessing between them would be a worse answer than the first thing
        seen.
        """
        numeric = [token for token in votes if token != 67]
        if not numeric:
            return votes[:1]
        # The bool evidence can be a width-only one: `clear_pathway` writes
        # slot 1 with SetV1 and WRTV1 -- one byte, through a `bool&out`
        # parameter -- and reads it with RDR4 and CMPIi as the int it returns.
        # The type-tagged int wins the declaration either way; what matters is
        # recording that the slot is also used as a bool, so the boolean uses
        # are converted instead of assigned straight across.
        if 67 in votes or 67 in weak.get(offset, ()):
            return [67, numeric[0]]
        return votes[:1]

    @staticmethod
    def _width_votes(hints: List[int]) -> List[int]:
        """The declarations for a slot whose only evidence is WIDTH.

        `SetV1`/`RDR1`/`WRTV1` say one byte, `SetV4`/`CpyVtoV4`/`RDR4`
        four, `SetV8` eight -- and the first of those seen is not the
        answer, which is what this used to take it for. A slot that is
        written one byte wide *and* four is a reused slot, exactly as in
        `_slot_votes` above: the allocator erases a one-dword
        primitive's type to `ttInt` before matching its free list, so
        `bool`, `int`, `float` and every enum share one class and one
        offset serves them in turn.

        A four-byte store cannot land in a one-byte slot, so the WIDER
        hint is the declaration and the one-byte one is a boolean use to
        convert -- the same answer `_slot_votes` gives when the numeric
        half happens to be type-tagged, reached here from width alone.

        Paladin's `player_menu_callback` is what it costs. Slot 5 reads
        `allow_escape` one byte wide and then carries the function's
        `return -200;` -- dynamic_menu's "the user backed out" -- so
        declared `bool`, that constant rendered as `true`, which is 1,
        which is "the user chose item 1". Escape and the backup key
        both SELECTED in every pause, shop and battle menu instead of
        cancelling. It compiles, it runs, and the only way to see it is
        to press escape.
        """
        if 67 in hints and len(hints) > 1:
            return [67, next(t for t in hints if t != 67)]
        return hints[:1]

    # -- bytecode ----------------------------------------------------------

    def _field_layout(self, name: str, bgt: Dict[str, Any],
                      where: str) -> Tuple[str, Tuple[str, ...]]:
        """Which field each of `name`'s operands lands in, and its bc_type.

        **A POINTER-sized operand is named differently by a 32-bit build and
        the 64-bit engine `asreader` models, and the field NAME is what every
        resolver downstream reads.** `PGA` is `asBCTYPE_DW_ARG` in a 2012
        runtime and `asBCTYPE_QW_ARG` there, so the operand was written to
        `dw_arg` and read from `qw_arg` -- which is 0, so every global
        pointer in Aliens attack resolved to `usedGlobalProps[0]`. That is
        `KEY_RETURN` in that game, **327 times**, with the construction it
        was storing landing on an engine constant.

        The widths stay the build's -- it is the same value, stored narrower
        -- and only the field it lands in comes from the newer reader, and
        only where the two agree on how many operands there are. Where they
        disagree the instruction really differs, and the earlier engine's
        operands are the LEADING ones, because what a later AngelScript did
        to those two instructions was append a type id.

        **One answer for both decoders.** `decode_early` had this and
        `decode` did not, which is the failure this project keeps recording:
        two places answering one question with one of them blind. The
        2012-03 generation is the one that goes through `decode`, so it was
        the only build left reading a pointer out of an empty field.
        """
        bc_type = as_early.BC_TYPE_NAMES.get(bgt["type"])
        if bc_type is None:
            raise AdapterError(
                "%s: %s has bytecode type %d, which is not an asEBCType"
                % (where, name, bgt["type"]))
        bc_type = LEGACY_BC_TYPE.get(name, bc_type)
        newer = LEGACY_BC_TYPE.get(name, NEWER_BC_TYPE.get(name))
        fields = BC_FIELDS[bc_type]
        if newer is not None and len(BC_FIELDS[newer]) >= len(fields):
            fields = BC_FIELDS[newer][:len(fields)]
            if len(fields) == len(BC_FIELDS[newer]):
                bc_type = newer
        return bc_type, fields

    def decode(self, span: Tuple[int, int], count: int, where: str) -> List[Instr]:
        """Decode one function body into instructions.

        Positions are dword offsets, using the instruction widths BGT's own
        opcode table declares -- not the 64-bit widths -- so every position and
        every restored jump target is in the units the runtime uses.
        """
        start, end = span
        p, pos = start, 0
        out: List[Instr] = []
        for _ in range(count):
            op = self.data[p]
            p += 1
            bgt = self.opcodes.get(op)
            if bgt is None:
                raise AdapterError("%s: unknown opcode 0x%02X" % (where, op))
            if self.early_opcodes:
                # This build numbers its opcodes the generation before 1.3's,
                # so its own table is the only authority for what 0x01 is --
                # the equality check below would refuse the module. The
                # operands are still stored the newer way, which is why this
                # is `decode` and not `decode_early`; which FIELD each one
                # lands in is a third question, and `_field_layout` is its
                # one answer for both decoders.
                name = bgt["name"]
                bc_type, fields = self._field_layout(name, bgt, where)
            else:
                name, bc_type, _size, _stack = asreader.OPCODES[op]
                if name != bgt["name"]:
                    raise AdapterError(
                        "%s: opcode 0x%02X is %r here and %r there"
                        % (where, op, bgt["name"], name))
                bc_type = LEGACY_BC_TYPE.get(name, bc_type)
                fields = BC_FIELDS[bc_type]
            # The check that makes the shared table safe: this build's own
            # operand count has to match the one the field layout implies, or
            # every instruction after this one is decoded at the wrong offset.
            if len(fields) != bgt["operands"]:
                raise AdapterError(
                    "%s: %s takes %d operands here, %s implies %d"
                    % (where, name, bgt["operands"], bc_type, len(fields)))
            ins = Instr(pos=pos, op=op, name=name, bc_type=bc_type,
                        size=bgt["dwords"])
            for field in fields:
                v, p = as_module.read_encoded_uint(self.data, p)
                setattr(ins, field, v & MASK[field])
            out.append(ins)
            pos += ins.size
        if p != end:
            raise AdapterError("%s: body decoded to 0x%X, record ends at 0x%X"
                               % (where, p, end))
        return out

    def decode_early(self, span: Tuple[int, int], dwords: int,
                     where: str) -> List[Instr]:
        """Decode a 2010-2012 body, whose operands are not varints.

        A word is two raw bytes big-endian, a dword is a plain encoded
        integer and a quadword is eight raw bytes -- read out of
        `ReadByteCode`'s own switch, and the reason `as_opcodes.disassemble`
        cannot step these bodies at all. The field each operand lands in is
        the same as for the newer generation, so the one table that assigns
        them stays the one table.

        The declared length is a count of DWORDS here, not of instructions,
        so the loop spends a budget rather than counting.
        """
        start, end = span
        p, pos = start, 0
        out: List[Instr] = []
        remaining = dwords
        while remaining > 0:
            op = self.data[p]
            p += 1
            bgt = self.opcodes.get(op)
            if bgt is None:
                raise AdapterError("%s: unknown opcode 0x%02X" % (where, op))
            # The opcode NUMBERING moved between this AngelScript and the one
            # `asreader` models -- 0x01 is `PUSH` here and `PshGPtr` there --
            # so both the name and the field layout come from the build's own
            # table, which is the only authority for it.
            name = bgt["name"]
            bc_type, fields = self._field_layout(name, bgt, where)
            reads = as_early.BC_READS.get(bgt["type"])
            # ...but a POINTER-sized operand is named differently by a
            # 32-bit build and the 64-bit engine `asreader` models, and the
            # field NAME is what every resolver downstream reads. `REFCPY`
            # is `asBCTYPE_DW_ARG` here and `asBCTYPE_QW_ARG` there, so the
            # operand was written to `dw_arg` and read from `qw_arg`, which
            # is 0: `used_types[0]` for an object type and `used_strings[0]`
            # for a literal. The widths stay the build's -- it is the same
            # value, stored narrower -- and only the field it lands in comes
            # from the newer reader, and only where the two agree on how
            # many operands there are. Where they disagree the instruction
            # really differs: Palace Punch-up's `ADDSi` takes one operand
            # where the newer takes two.
            #: The 2010 beta is the only build here where an operand COUNT
            #: disagrees: its `COPY` is the size alone and its `ADDSi` the
            #: member offset alone, where the newer form is
            #: `(offset, typeid)`. `COPY` was right by luck -- both name
            #: their first operand `w_arg` -- and `ADDSi` was not: its
            #: offset landed in `dw_arg` where every resolver reads `w_arg`,
            #: so every member access in that whole game resolved to offset
            #: 0, which is `this`. `_field_layout` carries the rule.
            if reads is None:
                raise AdapterError("%s: %s has bytecode type %d, whose "
                                   "operand reads are not known"
                                   % (where, name, bgt["type"]))
            if len(fields) != bgt["operands"] or len(fields) != len(reads):
                raise AdapterError(
                    "%s: %s takes %d operands here, %s implies %d and the "
                    "stored form %d"
                    % (where, name, bgt["operands"], bc_type, len(fields),
                       len(reads)))
            ins = Instr(pos=pos, op=op, name=name, bc_type=bc_type,
                        size=bgt["dwords"])
            for field, width in zip(fields, reads):
                if width is None:
                    value, p = as_early.read_plain_uint(self.data, p)
                else:
                    value = int.from_bytes(self.data[p:p + width], "big")
                    p += width
                setattr(ins, field, value & MASK[field])
            out.append(ins)
            pos += ins.size
            remaining -= ins.size
        if remaining < 0:
            raise AdapterError("%s: the bytecode overran its declared length "
                               "by %d dword(s)" % (where, -remaining))
        if p != end:
            raise AdapterError("%s: body decoded to 0x%X, record ends at 0x%X"
                               % (where, p, end))
        return out

    # -- the module --------------------------------------------------------

    def build(self) -> Module:
        info, m = self.info, self.m
        tail = info.get("tail") or {}

        for e in info["enums"]:
            m.enums.append(self.declared("enum", e["name"], e["namespace"],
                                         flags=0, size=e["size"],
                                         enum_values=list(e["members"])))
        for t in tail.get("typedefs", []):
            ti = self.declared("typedef", t["name"], t["namespace"], flags=0)
            ti.typedef_target = DataType(token_type=self.token(t.get("token", 0)))
            m.typedefs.append(ti)

        # Class declarations come before anything that can refer to them, so a
        # reference from inside a method body resolves to the same TypeInfo.
        decls = info["classes"]
        for decl in decls:
            self.declared("class", decl["name"], decl["namespace"],
                          flags=0, size=decl["size"],
                          is_interface=self._is_interface(decl),
                          is_shared=bool(decl["flags"] & as_module.ASOBJ_SHARED))

        for rec in info["funcdefs"]:
            f = self.fn(rec)
            if f is not None:
                m.funcdefs.append(f)
                # A funcdef is also a type: a variable or parameter can hold one.
                self._funcdefs.append(self.declared("funcdef", f.name, f.namespace_))

        # Blocks are read interfaces-first, then everything else, and paired to
        # declarations by position within each of those two groups -- the same
        # way phase 3 pairs property tables, and for the same reason: two
        # classes may share a name in different namespaces.
        ifaces = [d for d in decls if self._is_interface(d)]
        others = [d for d in decls if not self._is_interface(d)]
        for decl, block in zip(ifaces + others, info["blocks"]):
            ti = self._named[(decl["namespace"], decl["name"])]
            m.classes.append(ti)
            ti.derived_from = self.ti(block.get("derivedFrom"))
            ti.interfaces = [t for t in (self.ti(i) for i in block["interfaces"]) if t]
            ti.destructor = self.fn(block.get("destructor"))
            for ctor, factory in block["ctors"]:
                cf, ff = self.fn(ctor), self.fn(factory)
                if cf is not None:
                    ti.constructors.append(cf)
                if ff is not None:
                    ti.factories.append(ff)
            ti.methods = [f for f in (self.fn(x) for x in block["methods"]) if f]
            ti.vft = [f for f in (self.fn(x) for x in block["virtuals"]) if f]
            ti.properties = [(p["name"], self.dt(p["type"]), p["flags"])
                             for p in block.get("properties", [])]
            ti.property_offsets = self.property_offsets(ti)
            #: ...and where that field is proven to be an offset it is not
            #: flags as well. Read as flags, the beta's offsets set the
            #: private bit and the inherited bit at random: `allow_escape`,
            #: at offset 17, came out `private` -- a keyword that engine has
            #: never heard of, "Expected method or property" -- and every
            #: member whose offset happened to carry the inherited bit was
            #: left undeclared, so Palace Punch-up reported 300 errors of
            #: the form "'crumbling_speed' is not a member of 'square'".
            if ti.property_offsets:
                ti.properties = [(n, dt, 0) for n, dt, _o in ti.properties]
            for f in ti.constructors + ti.factories + ti.methods + ti.vft:
                if f.object_type is None:
                    f.object_type = ti

        for g in tail.get("global_properties", []):
            m.globals.append(GlobalProperty(name=g["name"], namespace_=g["namespace"],
                                            type=self.dt(g["type"]),
                                            init_func=self.fn(g.get("init")),
                                            from_module=True))
        m.script_functions = [f for f in (self.fn(r) for r in
                                          tail.get("module_functions", [])) if f]
        m.global_functions = [f for f in (self.fn(r) for r in
                                          tail.get("global_functions", [])) if f]

        m.used_types = [self.ti(t) for t in tail.get("used_types", [])]
        m.used_type_ids = [self.dt(d) for d in tail.get("used_type_ids", [])]
        m.used_functions = [self.fn(r) for r in tail.get("used_functions", [])]
        m.used_globals = [GlobalProperty(name=g["name"], namespace_=g["namespace"],
                                         type=self.dt(g["type"]),
                                         from_module=g["module"])
                          for g in tail.get("used_global_props", [])]
        m.used_strings = [s.decode("latin1") for s in tail.get("used_string_constants", [])]
        m._by_name["__used_obj_props__"] = [
            (self.ti(p["owner"]), p["name"]) for p in tail.get("used_object_props", [])]
        m.saved_functions = list(self._order)
        for f in m.saved_functions:
            m._by_name.setdefault(f.name, f)

        self.mark_inherited(m)
        self.name_funcdef_types(m)
        self.normalise(m)
        _Translator(m, positions_are_dwords=self.early)._post_process()
        #: After the translator, which is what resolves `global_name` -- the
        #: evidence this pass turns on.
        self.rename_shadowed_locals(m)
        return m

    def rename_shadowed_locals(self, m: Module) -> None:
        """Rename a debug local that shares a global's name.

        Every declaration this decompiler emits is hoisted to the top of its
        body, so a local the author scoped to an inner block shadows the
        global for the whole function. Build to Survive's client declares
        `sound_pool p(5000)` and its `netloop` has a `uint p`: hoisted, the
        sixteen `p.play_stationary(...)` calls on the pool are `Illegal
        operation on 'uint'`.

        **Only where the body reads that global as well.** Shadowing is
        legal, and a function that only ever means its own local compiled
        before this pass and after it: renaming those is noise that loses the
        author's names, measured at six files of the client -- `seconds`,
        `m`, `w`, `s`, `r`, `bla`. What hoisting creates is a body that means
        both, and the bytecode says which bodies those are, because a global
        read names the global it reads.

        A PARAMETER is left alone: it is in scope for the whole function in
        the original too, so if the body uses that name it means the
        parameter, and renaming would change which variable is read.

        Run after the module is built and translated: `debug_names` is called
        while the globals are still being read, and `global_name` is what the
        translator resolves.
        """
        names = {g.name for g in list(m.globals) + list(m.used_globals)
                 if g.name and not g.namespace_}
        if not names:
            return
        for f in m.saved_functions:
            if not getattr(f, "has_debug_info", False) or not f.variables:
                continue
            reads = {ins.global_name for ins in (f.bytecode or ())
                     if getattr(ins, "global_name", None)}
            if not reads:
                continue
            taken = {v.name for v in f.variables if v.name}
            taken.update(f.param_names or ())
            # One new name per OFFSET, so a slot with several declarations
            # keeps one identity -- which is what `claim` guarantees and what
            # `redeclare` relies on.
            renamed: Dict[str, str] = {}
            for v in f.variables:
                if (v.stack_offset or 0) <= 0 or not v.name:
                    continue
                if v.name not in names or v.name not in reads:
                    continue
                key = "%s@%s" % (v.name, v.stack_offset)
                if key not in renamed:
                    for n in range(2, 1000):
                        alt = "%s_%d" % (v.name, n)
                        if alt not in taken and alt not in names:
                            taken.add(alt)
                            renamed[key] = alt
                            break
                    else:
                        continue
                v.name = renamed[key]

    def mark_inherited(self, m: Module) -> None:
        """Flag the properties a class inherits rather than declares.

        A derived class's property table opens with its base's table, in the
        base's order, and this generation records no flag to say so -- the
        flags here are only 0 and 1 (private). Re-declared in the derived
        class, every one of them is a "Name conflict ... is an object
        property": 1,700 of Psycho Strike's 1,827 first errors were this.

        The newer format has a bit for it and the renderer already honours
        that bit, so the prefix is marked with the same bit rather than
        dropped -- the entries are still needed to resolve a member access by
        name.
        """
        done: set = set()

        def own(ti: TypeInfo) -> None:
            if id(ti) in done:
                return
            done.add(id(ti))
            base = ti.derived_from
            if base is None or base.kind != "class":
                return
            own(base)
            inherited = [name for name, _, flags in base.properties]
            # Trust the prefix only where it actually is one; a table that
            # does not start with the base's is not understood, and marking it
            # by position would hide a real property.
            prefix = [name for name, _, _ in ti.properties[:len(inherited)]]
            if prefix != inherited:
                return
            ti.properties = [
                (name, dt, flags | (4 if index < len(inherited) else 0))
                for index, (name, dt, flags) in enumerate(ti.properties)]

        for ti in m.classes:
            own(ti)

    def name_funcdef_types(self, m: Module) -> None:
        """Give a funcdef-typed parameter the funcdef's name.

        This generation stores such a parameter as the placeholder type
        `_builtin_function_` followed by a whole nested signature, where the
        newer one names the funcdef directly. The nested signature is what the
        funcdef declares, so it identifies which funcdef this is -- and it has
        to, because `_builtin_function_@` is not a type any source can name.
        """
        by_shape: Dict[str, TypeInfo] = {}
        for f in m.funcdefs:
            ti = self._named.get((f.namespace_, f.name))
            if ti is None:
                continue
            by_shape.setdefault(self._shape(f.return_type, f.param_types), ti)
        if not by_shape:
            return
        for dt, nested in self._builtin_functions:
            shape = self._shape(self.dt(nested.get("returns")),
                                [self.dt(p) for p in nested.get("params", [])])
            match = by_shape.get(shape)
            if match is not None:
                dt.obj_type = match

    @staticmethod
    def _shape(ret: DataType, params: List[DataType]) -> str:
        return "%s(%s)" % (ret.format(), ",".join(p.format() for p in params))

    def normalise(self, m: Module) -> None:
        """Put the operands and names in the form TranslateFunction reads.

        Both differences below are this generation writing the same thing in a
        different place or under a different name -- not a different meaning --
        so they are normalised once here rather than branched on everywhere
        downstream.
        """
        tagged = self.info["dialect"] == as_module.TAGGED
        # Which opcode this build's literals arrive through decides
        # whether a global pointer needs the table-selector bit. Counted
        # here rather than taken from the dialect, because Manamon 1 is
        # `len2` and plain -- see `as_opcodes.global_index_is_plain`.
        str_count = pga_count = 0
        for f in m.saved_functions:
            for ins in f.bytecode or ():
                if ins.name == "STR":
                    str_count += 1
                elif ins.name == "PGA":
                    pga_count += 1
        plain_global = as_opcodes.global_index_is_plain(str_count,
                                                       pga_count)
        if plain_global is None:
            plain_global = tagged
        for f in m.saved_functions:
            # A behaviour's name is `_beh_N_` in this generation and `$behN` in
            # the newer one, for the same N: `_beh_0_` is the constructor (seen
            # with no arguments, with a copy argument and with a parameter
            # list), `_beh_2_` the destructor, and `_beh_3_` the factory, which
            # returns a handle and has no owner.
            if f.name.startswith("_beh_") and f.name.endswith("_"):
                digits = f.name[5:-1]
                if digits.isdigit():
                    f.original_name = f.name
                    f.name = (EARLY_BEHAVIOURS.get(int(digits))
                              if self.early_behaviours else None)
                    if f.name is None:
                        f.name = "$beh" + digits
            for ins in f.bytecode:
                if ins.name == "CallPtr":
                    # One operand here, two there, and the variable holding
                    # the funcdef is the *second* one -- which is where
                    # everything downstream looks for it. Left in the first,
                    # the call read slot 0 as its target (`this`) and took the
                    # slot number as the argument count: `this(local_8, <?>,
                    # <?>, ...)` nine times over, in 20 of Paladin's errors.
                    ins.w_arg2, ins.w_arg = ins.w_arg, 0
                elif self.early_opcodes and ins.name in ("RDS4", "RDS8"):
                    # A pointer dereference, under the name this
                    # AngelScript gave it. Antony declares `RDSPtr` and
                    # neither of these; every build before it declares
                    # these and no `RDSPtr`.
                    ins.name = "RDSPtr"
                elif (self.early_opcodes and ins.name == "POP"
                        and ins.w_arg in (0, 1)):
                    # One dword is one value on a 32-bit build, so `POP 1`
                    # discards one -- which is what the newer engine spells
                    # `PopPtr`, with no operand at all.
                    #
                    # **And `POP 0` is the same instruction**, which cost
                    # Aliens attack 330 dropped instructions: the 2010-2012
                    # builds write 1 and the 2012-03 one writes 0, and the
                    # guard was widened on evidence rather than on the
                    # symptom. That build emits `POP` with **no other
                    # operand** -- 251 of 251 -- so there is no second
                    # meaning to confuse it with; and every one sits where
                    # a `PopPtr` goes, 235 straight after a `REFCPY`, whose
                    # source this file records as left on the stack for
                    # exactly this, and the other 16 after a `CALLSYS`
                    # whose result nothing reads.
                    #
                    # The newer engine's `PopPtr` takes no operand, so a
                    # build that kept `POP`'s word field and stopped using
                    # it writes whatever an unused field holds. Any OTHER
                    # operand is still left unhandled rather than guessed
                    # at: `POP 3` would really pop three.
                    ins.name = "PopPtr"
                elif (ins.name == "ALLOC" and self.info.get("alloc_callee_plain")
                        and 0 <= ins.qw_arg < len(m.used_types)
                        and any(m.used_types[ins.qw_arg] is c
                                for c in (m.classes or ()))):
                    # AngelScript 2.25 to 2.26.0 store a script class's
                    # constructor as a PLAIN usedFunctions index, where
                    # TranslateFunction reads `index + 1` with 0 meaning none.
                    # Read unshifted, every script class was built by the
                    # function one place lower in the table: zompocalypse's
                    # `enemy` by `sound_pool::clean_unused`. A registered
                    # type's operand is the engine's raw id and is left for
                    # the decompiler's stack rule.
                    ins.dw_arg += 1
                elif ins.name == "STR":
                    # STR's string index is a word operand here and a dword one
                    # there. Left in the word field it resolves to whichever
                    # literal sits at index 0 -- a real string, in every body
                    # that has one, which is why this fails quietly.
                    ins.dw_arg = ins.w_arg
                elif plain_global and ins.name in GLOBAL_PTR_OPS:
                    # The operand carries a table selector in its low bit in
                    # the newer dialect and no selector at all in the older
                    # one, where a string literal has its own STR opcode.
                    # Pre-shift it so the selector says what the operand meant:
                    # the global-property table.
                    #
                    # Only the pointer-sized field: a global pointer is always
                    # the quadword operand (TranslateFunction reads no other),
                    # and `SetG4` carries the value being stored in the dword
                    # one. Shifting that too rewrote every constant assigned to
                    # a global as 2n+1 -- `const int male = 1` came out as 3,
                    # which is a plausible constant and not a plausible error.
                    ins.qw_arg = ins.qw_arg * 2 + 1


def load(module_path: str, exe_path: Optional[str] = None,
         opcodes: Optional[Dict[int, Dict[str, Any]]] = None) -> Module:
    """Read a recovered BGT module and return it as an AngelScript IR Module."""
    if opcodes is None:
        if exe_path is None:
            raise AdapterError("function bodies need an opcode table: "
                               "pass the game executable or a table")
        opcodes = as_opcodes.extract(exe_path)["table"]
    with open(module_path, "rb") as fh:
        data = fh.read()
    info = None
    try:
        info = as_module.summarize(module_path, opcodes=opcodes)
    except Exception:                              # noqa: BLE001
        info = None
    if info is None or not info.get("tail"):
        # The 2010-2012 generation is a different format, not a third
        # dialect, so it has its own reader -- and the claim that makes it
        # safe to use is the same one: the walk lands exactly on EOF.
        early = as_early.summarize(data, opcodes)
        if early is not None and early.get("eof"):
            info = early
        elif info is None:
            raise AdapterError(
                "neither reader could parse this module: %s"
                % ((early or {}).get("error") or "unknown"))
        else:
            raise AdapterError("module tail did not land on EOF: %s"
                               % (info.get("tail_error") or "unknown"))
    m = Builder(data, info, opcodes).build()
    # The engine names the funcdefs the module records only as
    # `_builtin_function_` -- from its documentation where BGT is installed,
    # and otherwise from the registration strings in the game's own runtime,
    # which is the one executable always on hand. Neither available changes
    # nothing.
    name_engine_funcdefs(m, exe=exe_path)
    # ...and a slot the module left as the placeholder was guessed from a
    # COUNT, which the call it is passed to can answer outright.
    retype_funcdef_slots(m)
    return m


def retype_funcdef_slots(m: Module) -> int:
    """Take a funcdef-typed slot's type from the call it is passed to.

    `objVariableTypes` records a funcdef-typed local as `_builtin_function_`
    with no signature, so which funcdef it is cannot be read off the record.
    The reader guesses when the module declares exactly one, on the grounds
    that one makes it unambiguous -- and **that is false**, because the
    ENGINE declares one too. Every BGT binary available here registers
    `pathfinder_callback`, which this file establishes as a complete answer
    rather than a sample, so one module funcdef means two candidates.

    Perilous Hearts is where it costs something, and the two errors are the
    same slot:

        menu_callback@ local_16;
        @local_16 = @path_callback;
        sherlock.set_callback_function(local_16);

        Can't implicitly convert from '<function>@const' to 'menu_callback@'
        No matching signatures to
            'pathfinder::set_callback_function(menu_callback@&)'

    **The call says which, and declining the guess would be worse than
    making it.** Most of that title's funcdef slots are in `dynamic_menu`,
    where `menu_callback` is right, so refusing on two candidates would
    break the many to fix the one -- measured: 7 such slots on Perilous
    Hearts and 4 on Palace Punch-up, of which exactly one is wrong.

    So the guess stands and is CORRECTED where the callee disagrees. Kept
    narrow by three things: the callee takes exactly one parameter, so the
    argument's position is not in question; the slot's current type is one
    the reader guessed, so nothing the records state is overwritten; and the
    argument is found by scanning back a bounded window for the `VAR` or
    `PshVPtr` that names it, which is the call frame this file derives from
    the bytecode -- arguments pushed first, the receiver last.
    """
    guessed = {f.name for f in m.funcdefs}
    if not guessed:
        return 0
    changed = 0
    for f in m.saved_functions:
        body = f.bytecode or []
        if not body:
            continue
        slots = {v.stack_offset: v for v in (f.variables or [])}
        for k, ins in enumerate(body):
            ref = getattr(ins, "func_ref", None)
            if ref is None or len(getattr(ref, "param_types", ()) or ()) != 1:
                continue
            want = ref.param_types[0]
            if want.obj_type is None or want.obj_type.name in guessed:
                continue
            for back in body[max(0, k - _FUNCDEF_ARG_WINDOW):k][::-1]:
                # **A call in between has consumed what was pushed before
                # it.** Without this the window reached past one call to the
                # argument of another: X-Wheel's `reset_menu(callback)` is
                # followed by `string`'s copy constructor, one `string`
                # parameter, whose scan found `reset_menu`'s `VAR 6` and
                # retyped the menu callback `string@` -- "Object handle is
                # not supported for this type", ten times over.
                if back.name in _CALL_OPS:
                    break
                if back.name not in ("VAR", "PshVPtr"):
                    continue
                var = slots.get(_s16(back.w_arg))
                if var is None or var.type.obj_type is None:
                    continue
                if (var.type.obj_type.name not in guessed
                        or not getattr(var.type, "guessed_funcdef", False)):
                    continue
                var.type = DataType(token_type=5, obj_type=want.obj_type,
                                    is_object_handle=True)
                changed += 1
                break
    return changed


#: How far back to look for the argument of a one-parameter call. The frame is
#: the argument then the receiver, with the receiver's own address built in
#: between -- `VAR 16 ; PGA 77 ; ChkRefS ; RDSPtr ; GETOBJ 1 ; CALLSYS` is the
#: site this exists for, which is five.
_FUNCDEF_ARG_WINDOW = 8

#: Every instruction that calls something and so pops its own arguments.
_CALL_OPS = frozenset(("CALL", "CALLSYS", "CALLINTF", "CALLBND", "Thiscall1",
                       "CallPtr", "ALLOC"))


if __name__ == "__main__":
    mod = load(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    bodies = [f for f in mod.saved_functions if f.bytecode]
    print("profile        %s" % mod.bytecode_profile)
    print("enums          %d" % len(mod.enums))
    print("classes        %d" % len(mod.classes))
    print("funcdefs       %d" % len(mod.funcdefs))
    print("globals        %d" % len(mod.globals))
    print("module funcs   %d" % len(mod.script_functions))
    print("global funcs   %d" % len(mod.global_functions))
    print("bodies         %d  (%d instructions)"
          % (len(bodies), sum(len(f.bytecode) for f in bodies)))
    print("used funcs     %d" % len(mod.used_functions))
    print("used strings   %d" % len(mod.used_strings))
