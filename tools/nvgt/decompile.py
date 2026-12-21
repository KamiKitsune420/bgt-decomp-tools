"""AngelScript bytecode decompiler — reconstructs readable source.

Pipeline:
    raw stream -> asreader.read_module() -> Module IR
               -> per-function stack/register simulation -> statements
               -> structured control flow (if/else/while from jump analysis)
               -> pretty-printed AngelScript

VM protocol (verified against as_context.cpp + compiled micro-tests):
  * Register-style ops act directly on frame variables: ADDi d,s1,s2,
    CpyVtoR4 s (value register), CpyRtoV4 d, SetV4 d,imm, CpyVtoV4 d,s.
  * LdGRdR4 v,g loads a global into v and leaves &g in the value register;
    a later WRTV4 v writes v back through it (compound assignment pattern).
  * Calls push args, then (for value-object returns) a hidden out-ref,
    then `this` on top (CALLSYS); script CALL has no `this` (object
    register instead for ctors). Args are consumed in reverse pop order.
  * $beh0/$beh1 = construct/copy-construct, $beh2/$beh3 = destruct,
    opAssign/opAdd/... render as operators, opCmp folds into comparisons.
  * Forward conditional jump = negated condition (skips the if-body);
    backward conditional jump = loop back edge with the condition as-is.

Usage:
    python decompile.py module.bin [-o out.as] [--comments] [--disasm]
    (--raw for streams without our 12-byte ASBC test wrapper)
"""

from __future__ import annotations

import sys
import argparse
import re
import struct
import collections
import copy
from pathlib import Path
from dataclasses import dataclass, field

try:                      # installed as a package
    from .asreader import DataType, Function, Instr, Module, PRIMITIVE_NAMES, TypeInfo, read_module, unwrap_bytecode
    from .signatures import function_signature, format_parameters, funcdef_declaration, class_header, namespace_block
    from .purity import Purity
except ImportError:       # run directly from a checkout
    from asreader import DataType, Function, Instr, Module, PRIMITIVE_NAMES, TypeInfo, read_module, unwrap_bytecode
    from signatures import function_signature, format_parameters, funcdef_declaration, class_header, namespace_block
    from purity import Purity

# --------------------------------------------------------------------------
# opcode tables
# --------------------------------------------------------------------------

BINARY = {
    "ADDi": "+", "SUBi": "-", "MULi": "*", "DIVi": "/", "MODi": "%",
    "ADDi64": "+", "SUBi64": "-", "MULi64": "*", "DIVi64": "/", "MODi64": "%",
    "ADDu": "+", "SUBu": "-", "MULu": "*", "DIVu": "/", "MODu": "%",
    "ADDu64": "+", "SUBu64": "-", "MULu64": "*", "DIVu64": "/", "MODu64": "%",
    "ADDf": "+", "SUBf": "-", "MULf": "*", "DIVf": "/", "MODf": "%",
    "ADDd": "+", "SUBd": "-", "MULd": "*", "DIVd": "/", "MODd": "%",
    "BAND": "&", "BOR": "|", "BXOR": "^",
    "BAND64": "&", "BOR64": "|", "BXOR64": "^",
    # AngelScript: `>>` is the logical right shift, `>>>` the arithmetic one.
    "BSLL": "<<", "BSRL": ">>", "BSRA": ">>>",
    "BSLL64": "<<", "BSRL64": ">>", "BSRA64": ">>>",
    "POWi": "**", "POWi64": "**", "POWu": "**", "POWu64": "**",
    "POWf": "**", "POWd": "**", "POWdi": "**",
}
NUMERIC_TYPES = {"i": 70, "u": 77, "i64": 73, "u64": 80, "f": 81, "d": 94}

def _numeric_type(opcode):
    suffix = next((s for s in ("i64", "u64", "i", "u", "f", "d") if opcode.endswith(s)), None)
    return DataType(token_type=NUMERIC_TYPES[suffix]) if suffix else None
IMM_BINARY = {"ADDIi": "+", "SUBIi": "-", "MULIi": "*",
              "ADDIf": "+", "SUBIf": "-", "MULIf": "*",
              "ADDIi64": "+", "SUBIi64": "-", "MULIi64": "*"}
CONV_OPS = {
    "iTOi64", "iTOu64", "iTOf", "iTOd", "iTOb", "iTOw", "iTOu",
    "uTOi64", "uTOf", "uTOd", "uTOi", "uTOu64",
    "sbTOi", "swTOi", "ubTOi", "uwTOi",
    "fTOi", "fTOi64", "fTOu", "fTOu64", "fTOd",
    "dTOi", "dTOi64", "dTOu", "dTOu64", "dTOf",
    "i64TOi", "i64TOf", "i64TOd", "i64TOu", "u64TOd", "u64TOf", "u64TOi64",
}
#: Opcodes that assign to the frame slot in their FIRST operand (`w_arg`).
#: Used to tell the slots a short-circuit arm computes in -- which belong to
#: the compiler -- from the ones it merely reads, which may be the source's
#: own. Reading is not writing: an arm that calls a method on a local pushes
#: that local's slot, and counting the push would unforce a real variable.
#: How much work `slot_webs` will spend on ONE slot before declining: the
#: body's instruction count times the number of definitions reaching it,
#: which is what the reaching-definitions fixpoint costs. Declining means
#: nothing is split, which is the conservative answer.
#:
#: Measured rather than guessed. The largest in the corpus is Build to
#: Survive's `mainloop`, 100,540 instructions and 892 definitions of its
#: busiest slot -- 89.7M, which takes 2.4s and peaks at 85 MB -- so this is
#: about 2.8x the worst real case.
#:
#: It replaces a limit on the body's SIZE, whose stated reason was that a
#: fixpoint over Crazy Party's million-instruction `ajouteLangue` would cost
#: more than it buys. That body writes no frame slot at all, so no fixpoint
#: ever ran over it; the limit was refusing `mainloop` and `ajouteCarte`,
#: which it can afford, to guard against something that cannot happen.
WEB_ANALYSIS_BUDGET = 250_000_000

#: How long a body `slot_webs` will build its per-instruction tables for.
#: `_slot_io` allocates one entry per instruction, measured at 251 MB and 16
#: seconds on Crazy Party's `ajouteLangue` (1,074,460 instructions) -- spent
#: to discover that it writes no frame slot and nothing can be split.
#:
#: This is an **optimisation, not a limit**: it is four times the largest
#: body in the corpus that has anything to split, and the only body above it
#: answers `[]` either way. A limit changes what is recovered; this changes
#: what is spent discovering that nothing is.
WEB_TABLE_LIMIT = 400_000

#: Opcodes that write through the REFERENCE register rather than naming a
#: slot. `a++` is `LDV 1 ; INCi`, so the increment's operand mentions nothing
#: -- which made it invisible to `slot_writes`, the record that is supposed to
#: hold every write.
_REF_WRITE_PREFIXES = ("INC", "DEC", "WRTV")

#: ...and the opcodes that put something ELSE in that register, which is where
#: a run of writes through it ends. `LDV` is the only one that loads a frame
#: slot; the rest load a member, a global or a returned reference, so a write
#: after one of them is not a write to any slot this can name.
_REF_LOAD_OPS = frozenset({
    "LDV", "LDG", "LoadThisR", "LoadRObjR", "LoadVObjR", "PopRPtr",
    "LdGRdR4", "ChkRefS", "PshRPtr",
})

_SLOT_WRITE_OPS = (
    {"SetV1", "SetV2", "SetV4", "SetV8",
     "CpyVtoV4", "CpyVtoV8", "CpyRtoV4", "CpyRtoV8",
     "CpyGtoV4", "CpyGtoV8", "RDR1", "RDR2", "RDR4", "RDR8",
     "NOT", "NEGi", "NEGf", "NEGd", "NEGi64", "IncVi", "DecVi"}
    | set(BINARY) | set(IMM_BINARY) | CONV_OPS
)


def _ref_register_writes(instrs: list[Instr]) -> dict[int, list[int]]:
    """Slot -> the positions written THROUGH the reference register.

    `a++` is `LDV 1 ; INCi`, so the increment's operands name nothing and the
    write was invisible to `slot_writes` -- the record that is supposed to
    hold every write. That is the third place in this file where a write
    cannot be seen by the record built from operands, after a behaviour's
    pushed address and `ALLOC`'s stacked destination.

    `pre_and_post` is what found it, and `bgt oracle` is what reported it:

        int a = 5;
        int b = a++;        // b = 5, a = 6
        int c = ++a;        // a = 7, c = 7
        return a*100 + b*10 + c;                    // 757

        SetV4 1 5 ; LDV 1 ; RDR4 2 ; INCi ; CpyVtoV4 3 2
                  ; LDV 1 ; INCi ; RDR4 2 ; CpyVtoV4 4 2

    Slot 2 is the compiler's scratch, so a value taken out of it folds -- and
    the value is `local_1`, read after `INCi` has changed slot 1. Nothing
    could see that, so the recovery returned 777.

    A jump between the load and the write makes the write conditional, and it
    is recorded anyway: the only consumer asks whether anything MAY have
    changed the slot, so a write that might not happen is the safe direction
    -- it promotes a value to a variable, which is verbose and correct.
    """
    out: dict[int, list[int]] = {}
    held: int | None = None
    for op in instrs:
        if op.name == "LDV":
            held = _s16(op.w_arg)
        elif op.name in _REF_LOAD_OPS or op.name.startswith("CALL"):
            #: the register now holds a member, a global or a returned
            #: reference -- something this cannot name
            held = None
        elif held is not None and op.name.startswith(_REF_WRITE_PREFIXES):
            out.setdefault(held, []).append(op.pos)
    return out


#: Only digits, spaces, brackets and the four arithmetic operators -- no
#: name and no call can match, so evaluating one is bounded.
_CONST_ARITHMETIC = re.compile(r"^[-\d\s()+*/]+$")

#: The unsigned integer tokens, by the spelling the IR carries. A store of a
#: negative constant into one of these is what BGT warns about.
_UNSIGNED_NAMES = ("uint", "uint8", "uint16", "uint32", "uint64")


def _negative_constant(text: str) -> bool:
    """Is this rendered value a compile-time constant below zero?

    The engine warns `Implicit conversion changed sign of value` for exactly
    that, and only for that -- an unsigned local assigned a non-negative int
    draws nothing. So the rule is keyed on what the compiler can see, which
    keeps it to the one site in the corpus that has it.
    """
    if not _CONST_ARITHMETIC.match(text) or not any(c.isdigit() for c in text):
        return False
    try:
        return eval(text, {"__builtins__": {}}, {}) < 0      # noqa: S307
    except Exception:
        return False


def _initialiser_declarations(fd, stmts: list[str], skip: str) -> list[str]:
    """The locals a generated global initialiser refers to and never declares.

    `Structurer.render()` emits statements; the declaration hoisting that
    gives an ordinary function its locals lives in `_body`, and a global's
    initialiser never goes through it. `cs`'s server is the cost:

        string __nvgt_global_init_64() {
            string changes;
            local_1 = (("\r\nnew in " + version) + "...");
            changes = local_1;
            return changes;
        }

    -- `Error: 'local_1' is not declared`, which is the one error that server
    had both before and after the type fixes beside this.

    A name already declared by one of the statements is skipped, because a
    second declaration is an error of its own. That is what the generated
    `__nvgt_out_*` and `__nvgt_held_*` locals are: they carry their type on
    the statement, which is the shape the pattern below looks for -- a type
    token immediately before the name.
    """
    body = "\n".join(stmts)
    out = []
    for off, dt in sorted(fd.var_types.items()):
        if off <= 0 or not fd.is_named(off):
            continue
        name = fd.name_of(off)
        if name == skip or dt is None:
            continue
        #: the same scalar test `_body` applies, for the same reason: an
        #: object local is constructed where the bytecode constructs it
        if not (dt.obj_type is None or dt.obj_type.kind == "enum"
                or dt.is_object_handle or dt.obj_type.name == "string"):
            continue
        quoted = re.escape(name)
        if not re.search(r"(?<![A-Za-z_0-9])%s\b" % quoted, body):
            continue
        #: Already declared by one of the statements -- in any of the forms
        #: a declaration takes, which is what `_local_binding` is for. The
        #: constructor form was missing here: `string local_2("");` declares
        #: `local_2`, and hoisting a second `string local_2;` above it is
        #: `'local_2' is already declared`.
        if any((_local_binding(stmt) or (None,))[0] == name
               for stmt in stmts):
            continue
        #: Without its initialiser, as `_body`'s hoist does -- and so
        #: without `const`, which a declaration that will be assigned
        #: cannot carry.
        typename = dt.format().replace("&", "").removeprefix("const ").strip()
        if typename:
            out.append("%s %s;" % (typename, name))
    return out


def _handle_comparison(pair, flagged: bool) -> bool:
    """Does this comparison want `is` rather than `==`?

    `CmpPtr` says so outright, and it is the only opcode that sets the flag.
    **A `null` operand says so too**, whatever opcode produced it: `==` on a
    handle asks the type for an `opEquals` and `null` has none, which is what
    the engine warns about --

        if (!((local_6 is local_5) || (null == local_5)))

    -- one site in the corpus, Crazy Party's `Combattant`, and one of that
    title's two remaining warnings. A warning matters here because BGT shows
    one in a modal dialog and waits on it, so an unattended compile stops.
    """
    if flagged:
        return True
    if pair is None:
        return False
    if any(getattr(a, "kind", None) == "null"
           or getattr(a, "text", None) == "null" for a in pair):
        return True
    #: **...and so do two handle-typed operands**, which is the only
    #: witness the 2010-2012 engine leaves: a handle is an ordinary
    #: four-byte slot there, so two of them are compared with `CMPi` and
    #: the `null` the source wrote has been put in a slot of its own
    #: first. BGT's own `sound_pool_item::reset` is the case, and `==` on
    #: a `sound` handle asks for an `opEquals` it does not have.
    #:
    #: Both sides, because one is not enough: a script class with an
    #: `opEquals` is compared by value through its handle, and that is
    #: rendered as a call rather than as a pair.
    types = [getattr(a, "data_type", None) for a in pair]
    return len(types) == 2 and all(
        dt is not None and dt.is_object_handle for dt in types)


def _read_slots(instrs: list[Instr]) -> set[int]:
    """Every frame slot some instruction in this body READS.

    Taken from AngelScript's own operand naming rather than from a list of
    opcodes, which is what makes it complete: `asBCTYPE_wW_rW_DW_ARG` spells
    the shape out -- a written slot, a read slot, a dword constant -- and a
    bare `W` is a plain word (a count, a stack offset, a size) and not a slot
    at all, so `asBCTYPE_wW_W_ARG` names one slot and not two. The word
    operands appear in order in `w_arg`, `w_arg2` and, for the one
    three-operand shape, the low half of `qw_arg`, exactly as the reader
    fills them.

    Every `bc_type` of the 663,023 instructions in the four titles that can
    be checked here parses -- 17 distinct shapes, none undescribed -- and the
    opcodes this is relied on for were each read out of the build's own table:
    `PSF`, `VAR`, `PshVPtr`, `LOADOBJ`, `WRTV*` and `CmpPtr` are reads, while
    `RefCpyV`, `FREE`, `ClrVPtr` and `STOREOBJ` write. `FREE` writing rather
    than reading is the one that matters: releasing a slot is not a use of
    its value, so a slot that is only ever bound and freed is read NOWHERE.
    """
    reads: set[int] = set()
    for pos, ins in enumerate(instrs):
        #: **A `PSF` that supplies a `REFCPY`'s DESTINATION is not a read**,
        #: for the same reason `FREE` is not one: it is where the value goes,
        #: not a use of the value that was there. 1.3 fuses the pair into
        #: `RefCpyV`, whose own operand nothing counts as a read, so the two
        #: forms disagreed only because one of them names its slot in a
        #: separate instruction.
        #:
        #: Counted as a read, the whole-body half of `_borrowed_handle` --
        #: *"nothing in the body reads the slot, and a `FREE` releases it"* --
        #: could never fire for the 2010-2012 generations at all: the bind's
        #: own `PSF` was the read.
        #:
        #: **Immediately** before, because with two the destination is the
        #: one pushed LAST and the earlier is a source, which really is read.
        #: `PSF a ; PSF b ; REFCPY` does not occur in the one title that has
        #: this shape -- 0 of 227 -- so nothing here rests on it, and the
        #: rule is right either way.
        if (ins.name == "PSF" and pos + 1 < len(instrs)
                and instrs[pos + 1].name == "REFCPY"):
            continue
        if ins.name == "CallPtr":
            # **The one opcode whose operands are not where `bc_type` says.**
            # BGT's generation gives `CallPtr` a single word operand, and the
            # reader normalises it into `w_arg2` with `w_arg` zeroed so that
            # both engine generations can be read by one rule downstream --
            # which is right, and leaves the shape disagreeing with the name.
            # Parsed generically this marks slot 0 as read (usually `this`,
            # so harmless) and MISSES the funcdef-holding slot, which is the
            # half that matters: a bind to it would look unread and fold.
            # Paladin's `final_heaven_scene` and `father_hologram` are the
            # two sites, both `@slot = character.affect` feeding a `CallPtr`.
            reads.add(_s16(ins.w_arg2))
            continue
        parts = ins.bc_type[len("asBCTYPE_"):].split("_")
        if parts and parts[-1] == "ARG":
            parts = parts[:-1]
        nth = 0
        for part in parts:
            if part not in ("wW", "rW", "W"):
                continue
            if nth == 0:
                raw = ins.w_arg
            elif nth == 1:
                raw = ins.w_arg2
            else:
                raw = ins.qw_arg & 0xFFFF
            nth += 1
            if part == "rW":
                reads.add(_s16(raw))
    return reads


# Jump name -> comparison operator of the taken path.  The T* instructions
# are value-register tests, not branches (see as_context.cpp).
JUMP_OPS = {"JS": "<", "JNS": ">=", "JP": ">", "JNP": "<=",
            "JZ": "==", "JNZ": "!=",
            "JLowZ": "==", "JLowNZ": "!=", "JLowS": "<", "JLowNS": ">="}
TEST_OPS = {"TS": "<", "TNS": ">=", "TP": ">", "TNP": "<=",
            "TZ": "==", "TNZ": "!="}
COMPLEMENT = {"<": ">=", ">=": "<", ">": "<=", "<=": ">",
              "==": "!=", "!=": "=="}
ASSIGN_OPS = {"opAddAssign": "+=", "opSubAssign": "-=", "opMulAssign": "*=",
              "opDivAssign": "/=", "opModAssign": "%=", "opAndAssign": "&=",
              "opOrAssign": "|=", "opXorAssign": "^=", "opShlAssign": "<<=",
              "opShrAssign": ">>=", "opUShrAssign": ">>>="}
SKIP_OPS = {"CHKREF", "ChkRefS", "ChkNullS", "ChkNullV", "SUSPEND", "ClrHi",
            "JitEntry",
            # The 2010-2012 AngelScript's prologue, reserving the frame:
            # about one per body, with the frame size as its operand, where
            # the newer generation declares `variable_space` instead. No
            # engine this reader models has an opcode of that name, so
            # skipping it cannot reach an NVGT module.
            "PUSH",
            "LINE", "LABEL", "ObjInfo", "Block", "VarDecl", "TryBlock",
            "SetListSize", "SetListType", "PshListElmnt", "AllocMem"}
CTORS = {"$beh0", "$beh1"}     # default ctor / copy ctor

#: Operators that write their receiver. `opAdd` returns a new value and
#: leaves its receiver alone, so it is deliberately absent: a `PSF` before
#: one is a receiver being read.
_ASSIGN_OPS = frozenset((
    "opAssign", "opAddAssign", "opSubAssign", "opMulAssign", "opDivAssign",
    "opModAssign", "opPowAssign", "opAndAssign", "opOrAssign", "opXorAssign",
    "opShlAssign", "opShrAssign", "opUShrAssign"))
DTORS = {"$beh2", "$beh3"}
#: Calls the ENGINE made and the source never wrote. The 2010-2012
#: AngelScript held a reference to `this` for the length of every method
#: call, so each body opens with an AddRef on it and releases it in the
#: epilogue; `bgt_asir` names that `$addref`. Like a destructor call, it
#: consumes its receiver and prints nothing. No engine registers the name,
#: so this is unreachable for a module of the newer generation.
BOOKKEEPING = {"$addref"}
#: the same two, in the spelling the disassembler prints -- the delegate
#: factory's `%delegate_factory`/`$dlgte` lesson is that a behaviour has
#: more than one name, and matching only one matches silently.
_DTOR_SPELLINGS = frozenset(DTORS | {"_beh_2_", "_beh_3_"})


def _s16(v: int) -> int:
    return v - 0x10000 if v >= 0x8000 else v


def _s32(v: int) -> int:
    return v - (1 << 32) if v >= (1 << 31) else v


def _s64(v: int) -> int:
    return v - (1 << 64) if v >= (1 << 63) else v


_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _esc(s: str) -> str:
    """Render a literal so the engine ends up with the module's exact bytes.

    The engine reads source as bytes, and a recovered literal is bytes. So the
    only property that matters is that whatever is written here, encoded the
    way the project file is written (UTF-8), is byte for byte what the module
    held. Getting that wrong fails in the worst way available: Super Egg Hunt's
    pack key is a 32-byte AES blob in a literal, every byte of it above 0x7F
    was emitted as a character, and a UTF-8 file turned each one into two. The
    project compiled, ran, and said `Decryption failed because the key was
    incorrect` -- a recovery that looks complete and has no sound.

    Two cases, and the test between them is decoding rather than taste:

    * The bytes **are** valid UTF-8. Then the characters they decode to encode
      back to exactly those bytes, so they are written as themselves: a French
      game's `caractère` stays `caractère` and stays correct.
    * They are not. Then no character spelling can be trusted, and every byte
      from 0x7F up is written `\\xNN`. BGT was asked rather than assumed --
      `"\\xac\\x71\\x96"` compiles with no warning and produces those three
      bytes, while the octal form `"\\254"` is `Warning: Invalid escape
      sequence`.

    A control character is escaped either way: it is not source anyone can read
    and `\\xNN` round-trips it.
    """
    if all(ord(character) <= 0xFF for character in s):
        raw = s.encode("latin-1")
        try:
            # Valid UTF-8: the decoded text re-encodes to these same bytes, so
            # it can be written as text without changing what the engine gets.
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            return "".join(_ESCAPES.get(chr(b), chr(b)) if 32 <= b < 0x7F
                           else "\\x%02x" % b for b in raw)
    result = []
    for character in s:
        value = ord(character)
        if character in _ESCAPES:
            result.append(_ESCAPES[character])
        elif 0xdc80 <= value <= 0xdcff:
            # A byte that was not decodable text when the module was read.
            result.append("\\x%02x" % (value - 0xdc00))
        elif value < 32 or value == 127:
            result.append("\\x%02x" % value)
        else:
            result.append(character)
    return "".join(result)


#: Every name the registered string factory goes by. BGT 1.3 and most
#: forks call it `_string_factory_`, Manamon 1's calls it `$str`, and NVGT
#: builds carry a mangled `...stringfactory`. **A registered name is a
#: per-build field like any other**, and this file records that knowing
#: only one spelling cost 24,916 diagnostics on one title -- so the
#: question is asked in one place.
STRING_FACTORIES = ("_string_factory_", "$str")


def _is_string_factory(name: str) -> bool:
    return bool(name) and (name in STRING_FACTORIES
                           or name.endswith("stringfactory"))


def _jump_target(ins: Instr) -> int:
    """Dword position a jump goes to (reader pre-computes jump_target from
    the instruction-number delta; fall back to the raw delta)."""
    if getattr(ins, "jump_target", None) is not None:
        return ins.jump_target
    return ins.pos + 2 + _s32(ins.dw_arg)


#: Scope cleanup the compiler emits at the end of an arm: releasing what the
#: arm borrowed, the loop's own suspend point, and the two markers that
#: compile to nothing. None of it can change the slot a merge stores its
#: value in, so none of it hides a merge -- see `_merge_load`.
#:
#: **Every name here is one the instruction set declares.** `LABEL` and
#: `Block` are the compiler's own pseudo-instructions and are gone before a
#: module is written, so listing them would be a claim about the stream that
#: no build supports -- the `IncVi`/`INCi` lesson, which cost a measurement
#: that measured nothing. `VarDecl` and `ObjInfo` are real, in the forks that
#: declare 203 opcodes rather than 200.
_ARM_CLEANUP = ("FREE", "ClrVPtr", "SUSPEND", "JitEntry", "VarDecl", "ObjInfo")


_FLIP = {"<=": ">", ">=": "<", "<": ">=", ">": "<=", "==": "!=", "!=": "==",
         "is": "!is", "!is": "is"}
# Longest first, so `<=` is not read as `<` and `!is` not as `is`.
_COMPARISONS = ("!is", "<=", ">=", "==", "!=", "is", "<", ">")


def _scan_depth0(text: str):
    """Yield (index, char) for characters outside brackets and string literals."""
    depth, i, n = 0, 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            yield i, ch
        i += 1


def _outer_wrapped(c: str) -> bool:
    """Is `c` one parenthesised expression -- does its first `(` close last?

    `(a - b) < (c + d)` starts with `(` and ends with `)` but is NOT wrapped;
    treating it as wrapped negated it to `!(a - b) < (c + d` -- a different
    condition, which NVGT rejects as "Illegal operation on this datatype".
    """
    if not (c.startswith("(") and c.endswith(")")):
        return False
    depth = 0
    for i, ch in enumerate(c):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i != len(c) - 1:
                return False
    return depth == 0


def _split_comparison(c: str):
    """(lhs, op, rhs) when `c` is a single top-level comparison, else None."""
    tops = "".join(ch for _, ch in _scan_depth0(c))
    if "&&" in tops or "||" in tops or "?" in tops:
        return None
    for i, _ch in _scan_depth0(c):
        for op in _COMPARISONS:
            token = " %s " % op
            if c.startswith(token, i - 1) and i > 0:
                return c[:i - 1], op, c[i - 1 + len(token):]
    return None


def _atomic(s: str) -> bool:
    """True if `s` has no top-level operator -- an identifier, member access,
    call or index -- so it needs no parentheses after a `!`. A top-level space
    (outside parens, brackets and string literals) marks a binary operator or a
    ternary; there is none in `getf(x)` or `a.b[i]`."""
    depth = 0
    i = 0
    while i < len(s):
        c = s[i]
        if c == '"' or c == "'":
            i += 1
            while i < len(s) and s[i] != c:
                i += 2 if s[i] == "\\" else 1
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == " " and depth == 0:
            return False
        i += 1
    return True


def _negate_cond(c: str) -> str:
    """Negate a condition, flipping a comparison where there is one."""
    if c in ("0", "false"):
        return "true"
    if c in ("1", "true"):
        return "false"
    if c.startswith("!"):
        rest = c[1:]                 # negating `!x` or `!(x)` gives `x`
        return rest[1:-1] if _outer_wrapped(rest) else rest
    inner = c[1:-1] if _outer_wrapped(c) else c
    parts = _split_comparison(inner)
    if parts is not None:
        a, op, b = parts
        return f"({a} {_FLIP[op]} {b})"
    return f"!{inner}" if _atomic(inner) else f"!({inner})"


def _condition(c: str) -> str:
    """AngelScript requires parentheses after if/while.

    Whether the text already has them is `_encloses`'s question, not a
    `startswith`/`endswith` one: `(0 + 2) < (x)` begins with `(` and ends
    with `)` while enclosing nothing, so the naive test added no
    parentheses and emitted `while (0 + 2) < (x) {`. That was 110 of
    Crazy Party's compiler errors, in `while` and `do while` alike.
    """
    return c if _encloses(c) else f"({c})"


def _type_stack_size(dt: DataType) -> int:
    """AngelScript frame slots used by compiler parameters."""
    if dt.is_reference or dt.is_object_handle or dt.obj_type is not None:
        return 1
    return 2 if dt.format().replace("const ", "") in ("int64", "uint64", "double") else 1


def _method_key(fn: Function) -> tuple:
    """A method's identity for overriding: name, parameter types, const-ness.

    The owner is deliberately left out -- an override and the stub it replaces
    belong to different classes but are the same method.
    """
    return (fn.name, tuple(dt.format() for dt in fn.param_types),
            tuple(fn.in_out_flags), bool(fn.flags_byte & 1))


def _parameter_layout(fn: Function) -> list[tuple[int, str]]:
    names = list(fn.param_names)
    names.extend(f"arg{i}" for i in range(len(names), len(fn.param_types)))
    pos = -1 if fn.object_type is not None else 0
    if _needs_out_ref(fn.return_type) and not (fn.object_type and fn.name == fn.object_type.name):
        pos -= 1
    result = []
    for dt, name in zip(fn.param_types, names):
        result.append((pos, name))
        pos -= _type_stack_size(dt)
    return result


def _needs_out_ref(dt: DataType) -> bool:
    """Value-object returns take a hidden caller-supplied out-ref param."""
    if dt.is_object_handle or dt.is_reference:
        return False
    if dt.obj_type and (dt.obj_type.flags & 1 or dt.obj_type.return_via_object_register
                        or dt.obj_type.return_via_value_register):
        return False
    return dt.obj_type is not None and dt.obj_type.kind not in ("enum", "typedef")


# --------------------------------------------------------------------------
# atoms: values living on the simulated stack / in variable slots
# --------------------------------------------------------------------------

#: A bare frame-slot or synthesised-local name, which an initialiser list
#: hoisted to the top of a body must not refer to.
_SLOT_NAME = re.compile(r"(?:local|arg|__nvgt)\w*")


@dataclass
class Atom:
    kind: str                    # const|var|global|prop|call|null|this|raw
    text: str = ""
    dw_size: int = 1             # stack footprint in dwords (for GETOBJ walk)
    is_ptr: bool = False         # PSF/VAR-style address atom
    offset: int | None = None    # stack offset for var-backed atoms
    data_type: DataType | None = None
    list_index: int | None = None
    constant_bits: int | None = None
    #: where this value was COMPUTED, for a call whose result gets
    #: copied from slot to slot -- see `_value_origin`
    origin: tuple[int, int] | None = None
    ternary: tuple[str, Atom, Atom] | None = None


def _alloc_arity_from_stack(stack: list) -> int:
    """How many arguments an `ALLOC` takes when its callee cannot be read.

    The destination is a slot ADDRESS, pushed before the arguments. Values
    that are not addresses, sitting above the nearest address, are the
    arguments -- a string literal arrives that way (the factory's
    `const string&` pushed by `PshRPtr`), and so does a constant. When the
    top is itself an address it is ONE argument: an object built in a temp
    slot and passed by reference, which for a registered type is the copy
    constructor. See `FuncDecompiler._alloc` for the builds this is for.

    **A global's address on top IS the destination**, with nothing above it:
    a global initialiser pushes what it will assign afterwards, then the
    global's address, then default-constructs it and calls `opAssign` --

        STR "X-Wheel" ; _string_factory_ ; PshRPtr
        PGA product ; ALLOC string ; PshGPtr product ; opAssign

    Counted as an argument, the global was popped as one and the literal
    became the destination: `"X-Wheel" = product; product = <?>;`.
    """
    if stack and stack[-1].kind == "global":
        return 0
    above = 0
    for atom in reversed(stack):
        if atom.is_ptr:
            break
        above += 1
    if above and above < len(stack):
        return above
    return 1 if len(stack) >= 2 else 0


def _null_if_zero(value: "Atom") -> "Atom":
    """A handle copied from the constant 0 is `null`.

    The 2010-2012 engines have no `ClrVPtr`, so `cb@ h = null;` is
    `PshC4 0 ; PSF 1 ; REFCPY` -- and a copy of a handle can only be a
    handle, so the one constant it can hold is the null one. Rendered as
    `@local_1 = 0;` it is "Can't implicitly convert from 'const uint' to
    'menu_callback@'", in BGT's own `dynamic_menu` as Ljudfarmen ships it.
    """
    if value.kind == "const" and value.text in ("0", "0u", "0.0"):
        return Atom("null", "null", value.dw_size)
    return value


def _alloc_destination_on_top(stack: list, instrs: list, k: int) -> bool:
    """Is the address on top of the stack this `ALLOC`'s DESTINATION?

    The 2010 engines copy a string by default-constructing it and then
    assigning: `PshRPtr ; PSF 6 ; ALLOC string ; PshV4 6 ; opAssign`. The
    sign is that the very next instruction pushes the slot the top address
    names, making the new object a receiver rather than passing it on.

    The SOURCE may also be pushed after the `ALLOC` rather than before it,
    which is how Maestro Monster's BGT 1.0 `form.bgt` copies a parameter:
    `PSF 6 ; ALLOC string ; PshV4 -1 ; PshV4 6 ; string::opAssign`. Then the
    destination is the second push, and the `opAssign` that follows is what
    says so -- a constructor argument is never immediately assigned into.
    """
    top = stack[-1] if stack else None
    if top is None or not top.is_ptr or top.offset is None:
        return False
    after = [instrs[j] for j in range(k + 1, min(k + 6, len(instrs)))
             if instrs[j].name != "SUSPEND"]
    pushes = ("PshV4", "PshVPtr")
    if after and after[0].name in pushes and _s16(after[0].w_arg) == top.offset:
        return True
    if (len(after) >= 3 and after[0].name in pushes
            and after[1].name in pushes
            and _s16(after[1].w_arg) == top.offset
            and _s16(after[0].w_arg) != top.offset
            and after[2].name.startswith("CALL")
            and getattr(after[2].func_ref, "name", None) == "opAssign"):
        return True
    return False


#: the object a call is made on, and the method: `this.terrain.getTailleX()`
#: has receiver `this.terrain`, not `this`. Taking the leading identifier
#: instead made `this` the receiver of every method call on a member, and
#: since almost every statement in a method mentions `this`, the invalidation
#: test below matched everything -- which cost Crazy Party four loops.
_CALL_RECEIVER = re.compile(
    r"((?:@?[A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)*)\.([A-Za-z_]\w*)\s*\(")

#: what an index expression indexes: `songlist` from `songlist[local_2]`,
#: `arg0.interacts` from `arg0.interacts[i]`. A read through a subscript is
#: as invalidated by a mutation of the container as a call is by one of its
#: receiver, and `_CALL_RECEIVER` cannot see it because there is no `.name(`
#: in it at all.
_INDEX_BASE = re.compile(
    r"((?:@?[A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)*)\s*\[")


def _mutates(statement: str, receiver: str) -> bool:
    """Could this statement have changed what `receiver` holds?

    Mentioning it is not enough, and that is the whole difficulty.
    `@local_7 = this.terrain;` reads `this.terrain` and cannot change it,
    while `item_list.resize(...)` changes `item_list`. So what counts is a
    call *on* the receiver, or an assignment *to* it -- not an appearance of
    its name on the right of one.

    **An assignment to one of its FIELDS counts too**, and that was the
    hole. `voice.rate++` is not a call on `voice` and not an assignment to
    `voice`, so a snapshot taken before it survived it -- and Paladin's
    `tts_selector` keeps one in each of its six settings branches:

        int old = voice.rate;
        voice.rate++;
        if (voice.rate == old) { } else { speak("Rate, " + voice.rate); }

    Folded past the increment that is `if (voice.rate == voice.rate)`,
    always true, with the empty arm taken -- so rate, pitch and volume all
    changed **silently** in both directions, and nothing in the selector
    said what they had become. An `if` with an empty arm is the signature
    this file records for a condition that has lost its value.
    """
    name = re.escape(receiver)
    #: `x`, `x[i]`, `x.f`, `x.f[i].g` -- the receiver and any path below it.
    path = r"(?:\s*\[[^\]]*\]|\s*\.\s*[A-Za-z_]\w*)*"
    return bool(
        # a method call on it, at any depth: `item_list.resize(...)`,
        # `arg0.interacts.remove_at(...)`
        re.search(r"(?<![\w.])" + name + path + r"\s*\.\s*[A-Za-z_]\w*\s*\(",
                  statement)
        # or an assignment to it or to anything under it, including
        # compound, indexed and `++`/`--`. `=(?!=)` is what keeps a
        # COMPARISON against it from counting as a write.
        or re.search(r"(?<![\w.])@?" + name + path + r"\s*"
                     r"(?:(?:[-+*/%|&^]|<<|>>)?=(?!=)|\+\+|--)", statement))


def _prop_receiver(text: str) -> str:
    """The object a property read is a property OF, for `_mutates`.

    `this` for a bare member, because a method call on the object can change
    any of its fields and a snapshot of one is stale after it. Otherwise
    everything before the last `.`, with a trailing subscript dropped:
    `arg0.interacts[i].mode` depends on `arg0.interacts`, which is what
    `remove_at` is called on by name.
    """
    head = text.rsplit(".", 1)[0] if "." in text else ""
    if not head:
        return "this"
    return re.sub(r"\s*\[[^\]]*\]\s*$", "", head).strip() or "this"


def _bare_type(dt) -> str:
    """A type without the decoration that does not change what it IS.

    `const bool&out` and `bool` are the same type for the purpose of
    asking whether a `?&` argument's declared type matches the slot's.
    """
    return (dt.format().removeprefix("const ").replace("&", "")
            .replace("in", "").replace("out", "").strip())


def _is_repeatable(a: Atom) -> bool:
    """Whether writing this value at several reads keeps the program's meaning.

    A constant, a variable, `this` or a plain property read can be repeated:
    reading it again costs nothing and yields the same thing. A call cannot --
    repeating it calls it again -- and neither can anything built out of one,
    which is why the test is on the text as well as the kind.
    """
    if a.kind in ("const", "null", "this", "typeid"):
        return True
    if a.kind in ("var", "global", "prop", "raw"):
        return "(" not in a.text
    return False


NUMERIC_TOKENS = (70, 71, 72, 73, 77, 78, 79, 80)   # int, int8/16/64, uint...

#: name -> token, as the INVERSE of the reader's own table rather than a
#: second copy of it. Two spellings of one fact is what the
#: `$beh0`/`_beh_0_` lesson in this file cost.
PRIMITIVE_TOKENS = {name: token for token, name in PRIMITIVE_NAMES.items()}


#   <type> <name> ;|=|(      -- a declaration, with or without an initialiser.
# The keyword guard matters in both directions: `return local_6;` read as a
# declaration both suppresses the declaration local_6 actually needs and makes
# every `case` arm look as though it declares something.
DECL_RE = re.compile(r"^\s*(?!(?:return|break|continue|case|default|else|goto|"
                     r"while|if|for|do|switch|super|new|delete)\b)"
                     r"(?:const\s+)?[A-Za-z_][\w:]*(?:<[^>]*>)?(?:@|\[\])*@?\s+"
                     r"([A-Za-z_]\w*)\s*[;=(]")
#: any bare identifier, for asking which of a frame's own slots an
#: expression reads. Intersecting with `var_names` is what keeps a
#: property or method name out of the answer:
#: `arg0.interacts[local_2].mode` names three things and only `local_2`
#: is a slot.
_IDENT = re.compile(r"[A-Za-z_]\w*")

#: Any call at all. A snapshot of a global is invalidated by one,
#: because any function can write any global -- the same argument
#: `_prop_receiver` makes with `this` for a bare member, one scope out.
#: A cast (`int(x)`, `double(x)`) matches too and is harmless: it only
#: ever makes the test stricter, and never about a value read at the
#: moment it was bound, which `bound[1] == self.stmt_count` has already
#: excluded.
_ANY_CALL = re.compile(r"[A-Za-z_]\w*\s*\(")
# Locals this decompiler generates. They belong to the function, never to the
# block they were written in.
GENERATED_LOCAL = re.compile(r"__nvgt_(?:out|ret|list|hold)_")

#: how many folds of one non-repeatable value make it worth promoting to a
#: variable. Promoting is not free -- a value the structurer needed as an
#: expression becomes a statement before a jump, and the loop stops being a
#: loop -- so this is a measured threshold, not a principle. At 2 it cost
#: Crazy Party **36 residual gotos and 36 compiler errors** against 0, while
#: the duplications worth catching are far worse than doubled:
#: `file_menu` reads one menu result 4 times and `play_extended_1d` read one
#: `reserve_slot()` 45 times.
#:
#: **Two for a value that CALLS something was tried, and measured, and is
#: not it either.** `_is_repeatable` rejects any text with a bracket in it,
#: so it cannot tell `do_damage(a, b)` from `(y - backward_range)`, and
#: lowering the threshold only for the former looks like exactly the
#: narrowing this comment asks for. It removes 561 duplicated calls from
#: Crazy Party and costs that title **14 residual gotos -> 30**: Paladin,
#: Super Egg Hunt and Psycho Strike all hold at their own counts and
#: compile, which is what makes it tempting. The duplications it would have
#: fixed are real and some are serious -- Paladin's four hp-drain attacks
#: each call `do_damage` twice, once to say the number and once to apply
#: it, so the damage spoken is a different roll from the damage dealt --
#: but 16 new errors on a title that compiles cleanly is not a trade this
#: file takes. What the measurement says is that the threshold is the wrong
#: lever: the folds that must stay folded are the ones inside a condition,
#: and *that* is the distinction to find.
DUPLICATE_FOLDS = 3

#: ...and TWO where the compiler itself says the source declared a local.
#:
#: The threshold is the wrong lever because counting reads cannot tell a
#: value the source NAMED from one the compiler materialised -- but the
#: engine can, and `bgt oracle` settled how: an initialiser ends in a copy
#: into the declared offset (`CpyVtoV4 dest, scratch`), while an expression
#: temporary is consumed straight out of the slot the register left it in.
#: `copy_binds` is the set of binds that arrived that way, and a value the
#: source held in a local needs no third read to be worth keeping.
#:
#: This is neither of the two rejected attempts at the same thing.
#: `DUPLICATE_CALL_FOLDS` lowered the threshold for any value whose text
#: held a bracket, which is every condition temporary, and cost Crazy
#: Party 14 -> 30 gotos; a condition temporary is not a copy destination
#: at all, so it is not reached from here. And declaration-FORCING over
#: this same set cost all four titles their goto counts, by making every
#: short-circuit merge slot a variable -- promotion here goes through
#: `_stale_fold` instead, which only promotes a declarable value and puts
#: its assignment back at the bind, so nothing is declared that was not
#: read twice to begin with.
#:
#: Paladin's `assign_song` is the case that found it. One `rand` call,
#: kept in a local, read twice:
#:
#:     CALLINTF input_recorder::rand ; CpyRtoV4 5 ; CpyVtoV4 2 5
#:     PshV4 2 -> array<string>::opIndex    song = songlist[index]
#:     PshV4 2 -> array<T>::remove_at       songlist.remove_at(index)
#:
#: Folded into both reads it drew TWO random indexes, removed one song and
#: returned a different one -- and the order came out reversed as well,
#: since the read placed at the bind is the one the source wrote first.
#: Those eight entries are the speaker songs, so a recovered build played
#: the wrong music and drained its own playlist.
DUPLICATE_COPY_FOLDS = 2

#: ...and ONE where the bind is a call's returned HANDLE. A returned object has
#: an identity, so folding the call into even a second read does not re-read the
#: first object -- it RUNS the call again and makes a second object. The guard
#: counts a read only once a statement has run since the bind, so this shape
#: (read once in the binding statement, uncounted; once after, counted 1) slips
#: under both thresholds above. `object_binds` is the set of such binds, filled
#: in the `STOREOBJ` handler and in `_refcpy`'s non-borrowed branch when the
#: stored atom is a call. Borrowed handles are left alone (#20).
DUPLICATE_OBJECT_FOLDS = 1


def _fold_limit(fd: "FuncDecompiler", key: tuple) -> int:
    """How many folds of this bind are too many."""
    if key in getattr(fd, "object_binds", ()):
        return DUPLICATE_OBJECT_FOLDS
    return (DUPLICATE_COPY_FOLDS if key in fd.copy_binds else DUPLICATE_FOLDS)


def _purity_for(module):
    """One purity analysis per module, because the fixpoint is module-wide.

    Built on the module rather than on the function: it answers "may a call
    to this be dropped?" over the whole call graph, and a body is simulated
    several times (see `_body`), so building it per simulation would run the
    fixpoint thousands of times for one answer.
    """
    cached = getattr(module, "_purity_cache", None)
    if cached is None:
        cached = Purity(module)
        try:
            module._purity_cache = cached
        except Exception:                                    # noqa: BLE001
            pass                                             # a frozen module
    return cached


def _lost_calls(fd: "FuncDecompiler", events: list) -> list:
    """Calls parked in a slot whose text reached no statement at all.

    Dropping an expression nothing reads is behaviour-preserving only while
    the expression is PURE, and a call is not. `sound_pool_item::load_sound`
    writes a `bool ok` the original never reads, so the store is dropped --
    and `handle.load(filename)` goes with it, which is a recovered Manamon 1
    whose sound pool loads nothing at all.

    The question is asked of the RENDERED BODY rather than of a read counter.
    The first attempt at this asked `fold_reads`, which is incremented in one
    read path of several, so "no entry" meant "not read through that path"
    and most of a body's call binds qualified: 7,627 changed lines on Paladin
    and two new residual gotos on Psycho Strike. Whether a call's text is in
    the output is the thing itself, and it cannot be incomplete.

    Deduplicated by the CALL's own position, not by its text: one call copied
    from the slot the register left it in to the slot a dead local owns is two
    binds of **one** call, and emitting both would be the duplication this
    file counts as a correctness defect -- while two separate calls that
    happen to read alike are two calls, and `load_sound` is exactly that
    shape with one in each arm of an `if`.

    The text test is a substring test over the whole body, so it is
    deliberately weaker in one direction: where two calls share a text and
    only one of them reached a statement, the other is not reported. That
    under-reports, which is the safe way round -- a call wrongly reported
    would be emitted twice. Manamon 1's `pause_menu` is the real instance:
    seven `menu_add_item(local_5, local_4, false)` sites, six of them
    emitted, and the seventh masked by its own identical siblings.

    **And it sees only calls that reach a slot**, so the other half of this
    defect is invisible to it: `coin::act`'s `update_sound_2d` leaves its
    result in the value register and a `Cast` overwrites it without
    flushing. Both blind spots want the same wider signal -- call SITES
    against text occurrences, which is `bgt audit --calls`'s comparison done
    per body -- and that has a hazard this does not, since a call the
    renderer spells as syntax (`opCmp` under `cmp_pair`) would never match
    its own text.
    """
    emitted = [part for e in events if isinstance(e.data, tuple)
               for part in e.data if isinstance(part, str)]
    whole = "\n".join(emitted)
    #: **Calls against OCCURRENCES, not membership.** Asking whether a text
    #: appears anywhere lets one rendering vouch for every call that reads
    #: alike, which this function's own notes record as the seventh
    #: `menu_add_item` "masked by its own identical siblings". It is also
    #: what let `int v = bump(); v = bump();` lose a call: the second renders
    #: `bump()`, so the first was judged present, and the recovery called it
    #: once and returned the wrong number.
    #:
    #: **What is counted is the CALL, not the bind.** A bind is not a call:
    #: `weaponloop`'s one `teammates(...)` is bound three times -- the
    #: register capture, then two copies on the way into a short-circuit
    #: merge -- so counting binds reported two losses and emitted the call
    #: twice over as bare statements. That is worse than the masking it was
    #: meant to fix, and it showed where this project can see such a thing:
    #: `cs`'s server fell from 194 of its author's 196 functions to 193.
    #:
    #: `origin` was tried as the identity and cannot be it, for a reason
    #: worth keeping: `_value_origin` stamps where a value was first BOUND,
    #: because its question is "has anything run since" -- so that call runs
    #: at 3621 and its origins are 3623 and 3631.
    #:
    #: A call the renderer spells as SYNTAX -- `opCmp` under `cmp_pair` --
    #: occurs zero times, so it is caught by the same rule that catches a
    #: genuinely dropped call, exactly as it was before.
    lost = []
    for text in {t for _pos, t in fd.call_binds}:
        positions = sorted(fd.invocation_sites.get(text, ()))
        #: the earliest unaccounted calls are the lost ones: a later
        #: rendering is the one that survived, which is what
        #: `int v = bump(); v = bump();` shows
        for pos in positions[:max(0, len(positions) - whole.count(text))]:
            lost.append((pos, text))
    lost.sort()
    return lost


def _declare_read_before_written(lines: list[str], fd: "FuncDecompiler",
                                 indent: int) -> list[str]:
    r"""Declare any slot the body reads but never assigns.

    A frame slot the function reads before writing holds what the frame was
    given: null for a handle, a default-constructed object. The write that
    would have declared it may not exist at all -- a constructor's generated
    member initialisation is dropped, and a slot zeroed at entry is never
    assigned -- and then the reads are "'local_19' is not declared".

    The declaration is emitted without an initialiser, which is exactly the
    state the slot was in. A slot whose type cannot be named in source is left
    alone rather than declared as something it is not.

    **The slots are found by NAME, not by a name pattern.** This looked for
    `(?:local|tmp)_?\d+`, which is every name this decompiler invents and no
    name a source ever wrote. It cost nothing for
    as long as no slot had a real one, and a DEBUG build names them all: Air
    Puck's server came out with `parsed`, `seconds`, `card` and sixty more
    assigned and never declared, which is most of the 135 errors its
    compiler reported. Any identifier, intersected with the frame's own
    names, is the question -- the same way `_stale_fold` asks which slots an
    expression reads.

    A **parameter** is excluded: the signature declares it, and declaring it
    again in the body shadows it with an uninitialised copy.

    **A reused slot renders under several names**, one per scope the source
    declared it in, so `var_names` -- which holds the name the slot ended
    the walk with -- names only the last. Air Puck's `netloop` writes
    `index`, `index2`, `rindex`, `r`, `p2` and `pwfind` for one offset, and
    five of the six were assigned and never declared. Every declaration the
    module records is taken, each with its own type.
    """
    declared = {match.group(1) for line in lines
                if (match := DECL_RE.match(line))}
    frame: dict[str, object] = {}
    for off in fd.var_names:
        if off not in fd.parameter_slots:
            frame.setdefault(fd.name_of(off), fd.var_types.get(off))
    for variable in fd.fn.variables:
        if variable.name and variable.stack_offset not in fd.parameter_slots:
            frame.setdefault(variable.name, variable.type)
    used: dict[str, int] = {}
    for line in lines:
        masked = _mask_strings(line)
        for mo in _IDENT.finditer(masked):
            #: A member access (`this.pitch`, `obj.pitch`) is not a read of a
            #: local that happens to share the property's name, so it must not
            #: force a declaration. 111tk's `vehicle::loop` has a `double
            #: pitch` member and an `int pitch` local, and the only `pitch`
            #: the body holds is inside `this.pitch`: counted, the hoisted
            #: `int pitch;` shadowed the member -- `'pitch' is not
            #: initialized`.
            if mo.start() and masked[mo.start() - 1] == ".":
                continue
            name = mo.group()
            if name in frame:
                used.setdefault(name, 0)
    missing = []
    for name in used:
        if name in declared:
            continue
        dt = frame[name]
        if dt is None:
            continue
        text = dt.format().removeprefix("const ").replace("&", "").strip()
        if (not text or "tok" in text or "$" in text
                or text.startswith("_builtin_function_")):
            continue                      # not a type source can name
        missing.append("    " * indent + "%s %s;" % (text, name))
    return missing + lines


def _hoist_escaping_declarations(lines: list[str], indent: int) -> list[str]:
    r"""Hoist a declaration whose name is used outside its own block.

    The pre-structuring hoist pulls reused *scalar* slots to the function
    top, but an OBJECT local (a `vector`, a `sound`) is declared where the
    bytecode constructs it -- so a `sound s;` keeps its place and a `const`
    initialiser is not stripped. When one object slot serves several sibling
    branches, that construction site is inside the first branch, and every
    later branch is "'local_20' is not declared". 111tk's `rotation.bgt`
    `move(string)` is four `if` arms, each `me = move(..., facing, deg)`
    through one reused `vector` slot, declared only in the first.

    Only a declaration whose name genuinely **escapes its block** is touched,
    so a single-scope object local keeps its construction-site declaration
    and its initialiser -- which is what avoids a default-constructor
    regression: a declaration that escapes must have a default constructor
    for *any* rendering to compile, so hoisting it to the top cannot break a
    case that compiled before, while a no-default-constructor object local
    used in one scope is never reached.
    """
    depth_before, d = [], 0
    for line in lines:
        depth_before.append(d)
        d += line.count("{") - line.count("}")
    masked = [_mask_strings(line) for line in lines]
    uses: dict[str, list[int]] = {}
    for k, mk in enumerate(masked):
        for name in set(_IDENT.findall(mk)):
            uses.setdefault(name, []).append(k)

    def block_end(i: int) -> int:
        di, d = depth_before[i], depth_before[i]
        for j in range(i, len(lines)):
            d += lines[j].count("{") - lines[j].count("}")
            if d < di:
                return j
        return len(lines)

    top = "    " * indent
    hoisted, seen, rewritten = [], set(), {}
    for i, line in enumerate(lines):
        if depth_before[i] <= 0:          # top-level: whole-function scope
            continue
        match = DECL_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        end = block_end(i)
        if not any(k < i or k >= end for k in uses.get(name, [])):
            continue                      # stays inside its own block
        ws = line[:len(line) - len(line.lstrip())]
        type_str = line[len(ws):match.start(1)].strip().removeprefix("const ").strip()
        if name not in seen:
            seen.add(name)
            hoisted.append("%s%s %s;" % (top, type_str, name))
        tail = line[match.end(1):].lstrip()
        if tail.startswith("="):
            rewritten[i] = "%s%s %s" % (ws, name, tail)
        elif tail.startswith("("):        # constructor form -> assignment
            rewritten[i] = "%s%s = %s%s" % (ws, name, type_str, tail)
        else:                             # bare `type name;` -- hoist covers it
            rewritten[i] = None
    if not hoisted:
        return lines
    body = [rewritten[i] if i in rewritten else line
            for i, line in enumerate(lines)]
    return hoisted + [line for line in body if line is not None]


def _mask_strings(line: str) -> str:
    """The line with string literals blanked, so a name inside one is not a use."""
    out, in_str, escape = [], False, False
    for char in line:
        if in_str:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_str = False
            out.append(" ")
            continue
        if char == '"':
            in_str = True
            out.append(" ")
            continue
        out.append(char)
    return "".join(out)


def _written_arguments(code, call_at: int, count: int, params=None):
    """The `count` arguments pushed before a call, in SOURCE order, when
    every one of them is something source can be written as.

    Arguments are pushed **last to first**, so walking backwards from the
    call yields argument 0 first -- the call-frame rule this file derives
    from the bytecode, where `random(95, 105)` is `PshC4 105 ; PshC4 95 ;
    CALLSYS random`.

    Only a literal or a **named global** qualifies, and the global matters:

        PshC4 40 ; PshC4 500 ; PshG4 KEY_BACK ; CALL key_hold

    is `key_hold back(KEY_BACK, 500, 40)`, and rendering that global as its
    *value* would compile and read as a magic number -- the key constant is
    what the author wrote. Anything else returns None rather than a guess,
    which is the whole reason this is narrow enough to apply at all.
    """
    args = []
    at = call_at - 1
    for _ in range(count):
        # `GETOBJ`/`GETREF` move an argument already pushed; they push
        # nothing themselves.
        while at >= 0 and code[at].name in ("GETOBJ", "GETOBJREF", "GETREF"):
            at -= 1
        if at < 0:
            return None
        ins = code[at]
        literal = None
        if ins.name == "VAR":
            found = (_string_literal_in_slot(code, at, ins.w_arg)
                     or _parameter_in_slot(code, at, ins.w_arg, params))
            if found is not None:
                # Resume BEFORE the slot's own construction, which sits
                # between this argument and the one pushed ahead of it.
                literal, start = found
                args.append(literal)
                at = start - 1
                continue
        elif params and ins.name in ("PshV4", "PshV8", "PshVPtr"):
            # A constructor parameter passed as it stands.
            literal = params.get(_s16(ins.w_arg))
        if literal is not None:
            args.append(literal)
        elif ins.name == "PshC4":
            args.append(str(_s32(ins.dw_arg)))
        elif ins.name == "PshG4" and getattr(ins, "global_name", None):
            args.append(ins.global_name)
        else:
            read = _global_accessor_before(code, at)
            if read is None:
                return None
            args.append(read)
        at -= 1
    return args


_RET_HOLDER = re.compile(r"__nvgt_ret_\d+")


def _drop_unread_returns(body: list[str]) -> list[str]:
    """A call's held result that nothing reads goes back to a bare call.

    `_order_out_arguments` holds a call's result in `__nvgt_ret_N` so a
    later read of its out argument cannot come before it -- and it has to
    decide when the out argument is first READ, before it can know whether
    the result is used at all. Where it is not, every save loader in the
    corpus came out with an unused `bool __nvgt_ret_178;` and
    `__nvgt_ret_178 = savedValues.get(...)`. The program is the same; the
    holder is noise, and this removes exactly that: a holder whose name
    appears only in its declaration and in one `name = call;` statement.
    """
    text = "\n".join(body)
    counts: dict[str, int] = {}
    for m in _RET_HOLDER.finditer(text):
        counts[m.group(0)] = counts.get(m.group(0), 0) + 1
    candidates = {n for n, c in counts.items() if c == 2}
    if not candidates:
        return body
    # Exactly one bare declaration and one `name = ...;`, so a declaration
    # paired with a READ is never mistaken for an unread holder.
    declared, assigned = set(), set()
    for line in body:
        stripped = line.strip()
        parts = stripped.split()
        if len(parts) == 2 and stripped.endswith(";") \
                and parts[1][:-1] in candidates:
            declared.add(parts[1][:-1])
        for n in candidates:
            if stripped.startswith(n + " = "):
                assigned.add(n)
    unread = declared & assigned
    if not unread:
        return body
    out = []
    for line in body:
        stripped = line.strip()
        parts = stripped.split()
        if len(parts) == 2 and parts[1].rstrip(";") in unread \
                and stripped.endswith(";") and "=" not in stripped:
            continue                       # the declaration
        for n in unread:
            prefix = n + " = "
            if stripped.startswith(prefix):
                line = line[:len(line) - len(stripped)] + stripped[len(prefix):]
                break
        out.append(line)
    return out


#: How far back a string literal's construction into a temp slot may sit
#: from the `VAR` that passes it: `PSF 3 ; STR "" ; _string_factory_ ;
#: PshRPtr ; PSF 1 ; $beh0 ; PSF 1 ; ALLOC string ; PSF 1 ; $beh2 ; VAR 3`
#: is ten.
_LITERAL_SLOT_WINDOW = 12


def _string_literal_in_slot(code, at: int, slot: int):
    """The literal a temp string slot was just built from, and where that
    construction starts -- or None.

    A by-value member constructed with a STRING argument does not push the
    literal: it builds a string in a temp slot and passes that by `VAR`.
    Sable's `droppable_items` is the shape --

        PSF 3 ; STR "" ; CALLSYS _string_factory_ ; PshRPtr
        PSF 1 ; CALLSYS string::$beh0 ; PSF 1 ; ALLOC string
        PSF 1 ; CALLSYS string::$beh2
        VAR 3 ; GETOBJ 0 ; CALL menu_items
        STOREOBJ 4 ; PshVPtr 4 ; PshVPtr 0 ; ADDSi droppable_menu_item ; REFCPY

    -- and refusing it left `menu_items droppable_menu_item;`, which is "No
    default constructor for object of type 'menu_items'" because its only
    constructor takes a string. Six of Sable's errors.

    Narrow by construction: the slot must be a frame temp (positive), the
    nearest earlier write naming it must be the `PSF` that opens an
    `ALLOC string` within the window, and exactly one `STR` must sit between
    that `PSF` and the `ALLOC`. Anything else is None, and the caller keeps
    refusing.
    """
    if slot is None or slot <= 0:
        return None
    lo = max(0, at - _LITERAL_SLOT_WINDOW)
    alloc = None
    for k in range(at - 1, lo - 1, -1):
        ins = code[k]
        if ins.name == "ALLOC":
            alloc = k
            break
        if ins.name in ("CALL", "CALLINTF", "CALLBND", "Thiscall1"):
            return None
    if alloc is None or code[alloc].type_ref is None \
            or code[alloc].type_ref.format_name() != "string":
        return None
    opener = None
    for k in range(alloc - 1, lo - 1, -1):
        ins = code[k]
        if ins.name == "PSF" and ins.w_arg == slot:
            opener = k
            break
    if opener is None:
        return None
    strs = [code[k] for k in range(opener + 1, alloc)
            if code[k].name == "STR"]
    if len(strs) != 1 or strs[0].string_const is None:
        return None
    return f'"{_esc(strs[0].string_const)}"', opener


def _parameter_in_slot(code, at: int, slot: int, params):
    """The constructor parameter a temp string slot was just copied from.

    Sable's `class_type` builds its by-value `player new_class` from its own
    constructor's first parameter --

        PSF 13 ; PshVPtr -1 ; ALLOC string ; VAR 13 ; ... ; CALL player

    -- and a member's initialiser is compiled INSIDE the constructor, so the
    declaration may name that parameter. BGT was asked rather than assumed:
    `needs2 n(x, 5);` beside `holder2(int x)` compiles cleanly and runs to
    `n.v == 35` for `x == 3`. `params` is None unless the class has exactly
    one constructor, because the name is resolved in every constructor and
    another one need not have it.
    """
    if not params or slot is None or slot <= 0:
        return None
    lo = max(0, at - _LITERAL_SLOT_WINDOW)
    alloc = None
    for k in range(at - 1, lo - 1, -1):
        if code[k].name == "ALLOC":
            alloc = k
            break
        if code[k].name in ("CALL", "CALLINTF", "CALLBND", "Thiscall1"):
            return None
    if alloc is None or code[alloc].type_ref is None \
            or code[alloc].type_ref.format_name() != "string":
        return None
    if alloc < 2 or code[alloc - 2].name != "PSF" \
            or code[alloc - 2].w_arg != slot \
            or code[alloc - 1].name != "PshVPtr":
        return None
    name = params.get(_s16(code[alloc - 1].w_arg))
    return None if name is None else (name, alloc - 2)


def _global_accessor_before(code, at: int):
    """`texteStatut.get_length()`, where a member's length is computed.

    A member sized from a constant is `PshC4 8 ; CALL factstub`, which the
    rule above reads. One sized from a global's own length is

        PshGPtr texteStatut ; CHKREF ; CALLSYS array<T>::get_length
        CpyRtoV4 3 ; PshV4 3 ; CALL factstub

    and refusing it lost the size altogether -- so `int[] modNivStatut;` came
    out length 0 and `modNivStatut[0] = x` threw `Index out of bounds` the
    first time a card was built, which is a recovered Crazy Party failing
    during startup.

    Deliberately this narrow: the receiver must be a *named global* and the
    call must take no arguments, so there is nothing to evaluate and nothing
    to get wrong about order. Anything else still returns None.
    """
    if at < 3:
        return None
    push = code[at]
    if push.name not in ("PshV4", "PshV8"):
        return None
    slot = push.w_arg
    capture = code[at - 1]
    if capture.name not in ("CpyRtoV4", "CpyRtoV8") or capture.w_arg != slot:
        return None
    call = code[at - 2]
    if call.name not in ("CALLSYS", "CALL", "CALLINTF") or call.func_ref is None:
        return None
    if call.func_ref.param_types:
        return None
    walk = at - 3
    while walk >= 0 and code[walk].name in ("CHKREF", "GETOBJREF", "GETREF"):
        walk -= 1
    if walk < 0:
        return None
    recv = code[walk]
    if recv.name not in ("PshGPtr", "LDG") or not getattr(recv, "global_name", None):
        return None
    return "%s.%s()" % (recv.global_name, call.func_ref.name)

def _member_array_sizes(c: TypeInfo) -> dict:
    """What a member's declaration has to carry because its store is dropped.

    `double[] down_count(256);` compiles to the length factory called in every
    constructor and stored into the member. That store is generated code and
    is dropped, so re-emitting the property declaration is what has to carry
    the length -- and it is the only place it can go.

    **And the same is true of a by-value member constructed with an
    argument**, which is the one member in the five-title corpus where this
    was losing something. Manamon 1's `piano`:

        PshC4 500 ; CALL <global>::sound_pool ; STOREOBJ 3
        PshVPtr 3 ; PshVPtr 0 ; ADDSi piano::piano_pool ; REFCPY ; FREE 3

    The whole prologue is dropped as generated code -- correctly, since no
    source statement produces it -- so the constructor recovered as
    `filepath = string(); this.reset();` and **the 500 survived nowhere**.
    The lost-call mechanism cannot help: putting `sound_pool(500);` back as a
    statement hands the pool to nobody, and assigning it would copy a
    different object into the member rather than store the one the original
    stored. The number belongs on the declaration, exactly as the array
    length does.

    Three things keep it narrow, and the corpus sweep is why each is needed:
    across the five titles there are 38 constructor bodies with a
    one-argument call feeding this shape, and only this one loses anything.
    Paladin's two are the array-length form above; all of Crazy Party's
    thirty-five are **handle** members, which are a real assignment and are
    rendered. So the member must be by VALUE, the callee must be that
    member's own type (its factory), and the argument must be a constant --
    anything else is left alone rather than guessed at.
    """
    shape = ["STOREOBJ", "PshVPtr", "PshVPtr", "ADDSi", "REFCPY"]
    out = {}
    for f in list(c.constructors) + list(c.factories):
        code = f.bytecode or []
        for k, ins in enumerate(code):
            if ins.name not in ("CALL", "CALLSYS") or ins.func_ref is None:
                continue
            if (ins.func_ref.name not in TEMPLATE_FACTORY
                    or not ins.func_ref.param_types):
                continue
            parameter = ins.func_ref.param_types[0]
            if parameter.obj_type is not None or parameter.is_reference:
                continue                       # the list factory, not a length
            if [i.name for i in code[k + 1:k + 1 + len(shape)]] != shape:
                continue
            previous = code[k - 1] if k else None
            if previous is None or previous.name not in ("PshC4", "PshV4"):
                continue
            name = (code[k + 4].prop_name or "").split(".")[-1]
            if not name:
                continue
            if previous.name == "PshC4":
                length = str(_s32(previous.dw_arg))
            else:
                #: A length that is NOT a literal.  Giving up here loses the
                #: size altogether, and a member array of length 0 is not a
                #: smaller mistake than a wrong one: Crazy Party's
                #:
                #:     int[] modNivStatut(texteStatut.length());
                #:
                #: came out `int[] modNivStatut;`, so `modNivStatut[0] = x`
                #: threw `Index out of bounds` on the first card the game
                #: built -- a recovery that compiled cleanly and died during
                #: startup.  A no-argument call on a named global is the one
                #: computed form worth reading: there is nothing to evaluate,
                #: so there is no order to get wrong.
                length = _global_accessor_before(code, k - 1)
            out.setdefault(name, length)
            if out[name] is None:
                del out[name]

    by_value = {name: dt for name, dt, _flags in c.properties
                if dt.obj_type is not None and not dt.is_object_handle}
    for f in list(c.constructors) + list(c.factories):
        code = f.bytecode or []
        for k, ins in enumerate(code):
            if ins.name not in ("CALL", "CALLSYS") or ins.func_ref is None:
                continue
            params = list(ins.func_ref.param_types or ())
            if not params:
                continue
            if [i.name for i in code[k + 1:k + 1 + len(shape)]] != shape:
                continue
            name = (code[k + 4].prop_name or "").split(".")[-1]
            dt = by_value.get(name)
            if dt is None or name in out:
                continue
            if ins.func_ref.name != dt.obj_type.name:
                continue              # not this member's own factory
            # **Any** number of arguments, not just one. This rule was
            # written for a single constant -- Manamon 1's
            # `sound_pool piano_pool(500)` -- and a class whose member
            # takes three was simply skipped, leaving `key_hold back;`
            # standing alone: "No default constructor for object of type
            # 'key_hold'", once per member, which is a class that cannot
            # compile at all.
            #
            # A member initialiser is compiled inside EACH constructor, so it
            # may name a parameter only when there is one constructor to
            # resolve it in.
            names = (dict(_parameter_layout(f))
                     if len(c.constructors) == 1 and f in c.constructors
                     else None)
            args = _written_arguments(code, k, len(params), names)
            if args is None:
                continue              # not all of them are writable
            out[name] = ", ".join(args)
    return out


# AngelScript's delegate factory, which binds an object and one of its
# methods into a funcdef handle. Its name differs between versions, and
# the call renders as `Type(object.method)` rather than as a call to it:
# left as the factory's own name, Crazy Party emitted
# `fadeOut(arg0, %delegate_factory(), arg1)` 132 times, which is not an
# expression. BGT 1.3 compiles the delegate form, asked directly.
DELEGATE_FACTORIES = ("$dlgte", "%delegate_factory")


# A statement that ends its block. `goto` is not one of these; see
# `_drop_unreachable` for why.
TERMINATOR = re.compile(r"(return\b|break;|continue;)")


#: What may sit between two jump tables of the SAME `switch`.
#:
#: The compiler emits all of one switch's guards and tables into one
#: buffer and then every arm in source order, so between two of its
#: tables there can only be the next range's bound check and
#: normalisation -- never arm code. Measured on Manamon 1's
#: `type_effectiveness`, every real chain gap is exactly
#: `CMPIi ; JS ; SUBIi` and every boundary gap is that switch's arms
#: (`SetV8 ; CpyVtoR8 ; JMP`, a `return` each). So this set is the
#: difference between merging a chain and merging two switches.
RANGE_GUARD_OPS = frozenset((
    "CMPi", "CMPu", "CMPIi", "CMPIu", "CMPd", "CMPf",
    "SUBi", "SUBu", "SUBIi", "SUBIu",
    "SetV1", "SetV2", "SetV4", "SetV8",
    "JS", "JNS", "JP", "JNP",
))


class UnstructuredSwitch(Exception):
    """A computed jump whose table neither switch matcher recognised.

    Raised rather than worked around: the alternative is emitting the arms
    with no `switch` around them, which is unparseable rather than merely
    ugly. See the `JMPP` branch of `step`.
    """


def _drop_unreachable(lines: list[str]) -> list[str]:
    """Remove statements that follow a terminator in the same block.

    A `return`, `break` or `continue` ends its block, so anything after it at
    the same indentation cannot run. The compiler says so -- "Unreachable
    code" -- and a warning is not harmless in practice: BGT shows a modal
    report for warnings as well as errors and waits on it, which stops an
    unattended compile from ever writing its executable.

    Dropping them cannot change behaviour, because nothing reaches them. It
    can change the *source* from what the original said, which is why it is
    the last pass and nothing else depends on it.
    """
    out: list[str] = []
    dead: int | None = None
    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if dead is not None:
            if (indent < dead or stripped.startswith(("}", "case ", "default:", "else"))
                    or indent > dead):
                dead = None            # the block ended, or a label made it live
            else:
                continue
        out.append(line)
        # `goto` is deliberately NOT a terminator. A `return`, `break` or
        # `continue` ends its block; a `goto` only leaves, and what follows
        # it is a jump target reached from somewhere else -- labels this
        # decompiler does not even emit, so nothing here could prove
        # otherwise. Counting it dropped seven live lines from Manamon 2
        # `character::cure_all_statuses`, the `if (...) {` among them, which
        # left `} else {` with no `if` and a file that cannot parse.
        if TERMINATOR.match(stripped):
            dead = indent
    return out


BOOL_WRAP = re.compile(r"^\((.*) \? 1 : 0\)$", re.S)


def _unwrap_bool(text: str) -> str:
    """`(X ? 1 : 0)` is X wherever only its truth matters.

    One slot serves several source locals, so a bool-valued operand stored in
    a slot typed numeric renders with that wrapper (`_normalize_arg`). The
    bool-literal simplification below then stopped matching, and `x == false`
    came back as `(!getf(arg0) ? 1 : 0) == (false ? 1 : 0)` -- correct, and
    saying nothing.

    The balance check is not decoration: `"(a ? 1 : 0) + (b ? 1 : 0)"` also
    begins with `(` and ends with `)`, and a greedy match would hand back the
    unbalanced middle.
    """
    match = BOOL_WRAP.match(text)
    if match is None:
        return text
    inner = match.group(1)
    depth = 0
    for char in inner:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            return text
    return text if depth else inner




def _ends_in_terminator(lines) -> bool:
    """Whether this arm cannot fall through into the next one."""
    for _, text in reversed(lines):
        if text.strip() in ("", "}", "{"):
            continue
        return bool(TERMINATOR.match(text.strip()))
    return False


def _default_last(arms):
    """Move the `default:` arm to the end, when that changes nothing.

    AngelScript rejects a `default` that is not last ("The default case must
    be the last one"), and the arms come out in bytecode order, where a dense
    jump table's default target is the code immediately after the table --
    physically *before* every case body. So the default is often first, and
    the switch does not compile.

    Reordering is only safe when the default arm neither falls through nor is
    fallen into: its own statements must end in a `return`, `break` or
    `continue`, and the arm above it (if any) must too. Both hold for the
    common shape, where every arm returns. When they do not, the arms are left
    in the order the bytecode gives them -- a switch that does not compile is
    better than one that compiles and runs the wrong arm.
    """
    index = next((k for k, (names, _) in enumerate(arms) if "default:" in names), None)
    if index is None or index == len(arms) - 1:
        return arms
    names, lines = arms[index]
    if not _ends_in_terminator(lines):
        return arms
    if index > 0 and not _ends_in_terminator(arms[index - 1][1]):
        return arms
    return arms[:index] + arms[index + 1:] + [(names, lines)]


#: The generated template factory stub, in both spellings a BGT build gives
#: it. `GenerateTemplateFactoryStub` calls it `factstub` in BGT 1.3 and in
#: every build up to The Gate; VGStorm's 2017 fork calls it `$fact`, in the
#: same move that renamed `_string_factory_` to `$str`, the list factory to
#: `$list` and `%delegate_factory` to `$dlgte`.
#:
#: **Matching one spelling matches silently**, which is the fourth time this
#: project has paid for that. Manamon 1 reaches this stub 85 times, and with
#: only `factstub` known every one fell through to the generic call
#: rendering -- which names the type the way a DECLARATION does, so
#: `character@[]()` went into the source. That is a parse error ("Expected
#: ';', instead found '@'"), 124 of them in the one title, and it went
#: unreported because Manamon 1 had never been put to a compiler.
TEMPLATE_FACTORY = ("factstub", "$fact")

#: Every binary operator a class may overload, and the token the source
#: wrote -- `(name, reflected)`, where a reflected form is the one the
#: engine registers for `<value> op <object>` and so prints its operand on
#: the left.
#:
#: **Only three of these were rendered as operators**, so a class that
#: overloads `*` came out as `a.opMul(b)`. The names come from BGT's own
#: language tutorial, which prints the whole set in four tables, and the
#: list is the same one `bgt_libcheck.OPERATOR_METHODS` keeps for dropping
#: an operator out of a call comparison -- so there is one authority for
#: what the overloadable operators are rather than two. `opPow` is
#: deliberately absent: the tutorial does not list one, and `**` is an
#: opcode in this engine rather than an overload.
#:
#: The shift spellings are the AngelScript names, not a judgement about
#: which shift is logical: `opShr` is `>>` and `opUshr` is `>>>` whatever
#: those two do, and what they do is recorded elsewhere in this file.
#: `op_Ushr_r` is the tutorial's own typo for `opUshr_r`, carried here for
#: the same reason it is carried there.
BINARY_OPERATORS = {
    "opAdd": ("+", False), "opAdd_r": ("+", True),
    "opSub": ("-", False), "opSub_r": ("-", True),
    "opMul": ("*", False), "opMul_r": ("*", True),
    "opDiv": ("/", False), "opDiv_r": ("/", True),
    "opMod": ("%", False), "opMod_r": ("%", True),
    "opAnd": ("&", False), "opAnd_r": ("&", True),
    "opOr": ("|", False), "opOr_r": ("|", True),
    "opXor": ("^", False), "opXor_r": ("^", True),
    "opShl": ("<<", False), "opShl_r": ("<<", True),
    "opShr": (">>", False), "opShr_r": (">>", True),
    "opUshr": (">>>", False), "opUshr_r": (">>>", True),
    "op_Ushr_r": (">>>", True),
}


def _constructor_type(dt: DataType) -> str:
    """The type as a *constructor expression* can name it.

    BGT writes an array as `T[]` in a declaration, and that form is a
    declaration and nothing else: `weapon@[]()` is a parse error ("Expected
    ';', instead found '@'"), because the parser takes `weapon@[]` as the start
    of one. The template's own name works as an expression -- `array<weapon@>()`
    compiles -- so a constructor uses that form while declarations keep the
    idiomatic one. Both were checked against the compiler.
    """
    if (dt.obj_type is not None and dt.obj_type.template_syntax == "suffix"
            and dt.template_subtypes):
        inner = ", ".join(sub.format() for sub in dt.template_subtypes)
        #: The 2010 beta names its array template `_builtin_array_`, which
        #: that engine accepts in an expression and every later one does
        #: not. The suffix form is the one both take -- `string[]()` was put
        #: to the beta and to BGT 1.3 and compiles in each -- so it is used
        #: wherever it parses, which is whenever no subtype is a handle.
        if (dt.obj_type.name != "array"
                and not any(sub.is_object_handle for sub in dt.template_subtypes)):
            return dt.format().removeprefix("const ").rstrip("&").rstrip("@")
        return "%s<%s>" % (dt.obj_type.name, inner)
    return dt.format().removeprefix("const ").rstrip("&").rstrip("@")


def _construction_args(dt: DataType, expr: str) -> str | None:
    """`T(a, b)` of the DECLARED type -> `"a, b"`, else None.

    `T x = T(a, b);` is not valid AngelScript for a class whose only
    constructor takes arguments: that form needs a **default constructor**
    to make `x` and an **opAssign** to copy the temporary into it, and such
    a class has neither. The compiler says both outright --

        key_hold left = key_hold(KEY_LEFT, 500, 50);
        No default constructor for object of type 'key_hold'
        No appropriate opAssign method found in 'key_hold'

    -- while the form source actually wrote needs neither:
    `key_hold left(KEY_LEFT, 500, 50);`, which constructs in place.

    This is the defect already recorded for a *member* declared by value
    with a constructor argument, reaching **globals** -- which that fix
    could not have covered, because it accepts only a constant argument
    and a global's are routinely computed.

    The bracket balance is what makes this a reading rather than a guess:
    `key_hold(1) + key_hold(2)` also begins with the type name and ends
    with a paren, and its inner text does not balance.
    """
    bare = dt.format().removeprefix("const ").strip()
    for name in (bare, _constructor_type(dt)):
        if not name or not expr.startswith(name + "(") or not expr.endswith(")"):
            continue
        args = expr[len(name) + 1:-1]
        if not args.strip():
            return None            # no arguments: the declaration IS it
        depth = 0
        for ch in args:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    return None
        if depth == 0:
            return args
    return None


_TYPE_AND_NAME = r"^\s*(?:const\s+)?([A-Za-z_][\w:]*(?:\s*[@&\[\]]+)?)\s+([A-Za-z_]\w*)\s*"
_SIMPLE_BINDING = re.compile(_TYPE_AND_NAME + r"=\s*(.+);\s*$")
#: `string local_2("");` -- a declaration whose initialiser is the
#: constructor's own argument list rather than an `=`.
_CONSTRUCTED_BINDING = re.compile(_TYPE_AND_NAME + r"\((.*)\);\s*$")
#: Words that can stand where a type does and are not one. `return f(x);`
#: matches the constructor form exactly, and taking it for a declaration of
#: `f` would both refuse a fold and skip a declaration that is needed.
_STATEMENT_WORDS = frozenset((
    "return", "if", "else", "for", "while", "do", "switch", "case",
    "default", "break", "continue", "goto",
))
_LEFTOVER_LOCAL = re.compile(r"(?<![A-Za-z_0-9])local_\d+(?![A-Za-z_0-9])")


def _local_binding(stmt: str):
    """`(name, value)` for a statement that declares one local, else None.

    The one answer to "is this a plain local declaration?", which three
    places ask. Both initialiser forms count -- `string s = "";` and
    `string s("");` -- because the compiler emits whichever the construction
    needs and the question is about the declaration, not its spelling.
    `value` is None for a bare `string s;`, which declares without binding.
    """
    hit = _SIMPLE_BINDING.match(stmt)
    if hit is not None:
        if hit.group(1).strip() in _STATEMENT_WORDS:
            return None
        return hit.group(2), hit.group(3).strip()
    hit = _CONSTRUCTED_BINDING.match(stmt)
    if hit is not None:
        typename = hit.group(1).strip()
        if typename in _STATEMENT_WORDS:
            return None
        return hit.group(2), "%s(%s)" % (typename, hit.group(3).strip())
    hit = re.match(_TYPE_AND_NAME + r";\s*$", stmt)
    if hit is not None and hit.group(1).strip() not in _STATEMENT_WORDS:
        return hit.group(2), None
    return None


def _drop_redundant_construction(dt: DataType, name: str, stmts, namespace=""):
    """Drop `name = T();` where the declaration already constructs it.

    Only where the NEXT statement overwrites the same name without reading
    it, which is what makes the dropped value unreachable rather than merely
    uninteresting -- `gameMode = string(); gameMode = "";` is a dead store
    and `gameMode = string(); gameMode += "x";` is not.

    `T()` of the global's own type is the only value dropped. Anything else
    could have something to run, and a default construction is what the
    declaration performs anyway.
    """
    if len(stmts) < 2:
        return stmts
    tname = dt.format().replace("&", "").removeprefix("const ").strip()
    if not tname:
        return stmts
    names = [name] + ([namespace + "::" + name] if namespace else [])
    dead = {"%s = %s();" % (n, tname) for n in names}
    out = list(stmts)
    while len(out) >= 2 and out[0].strip() in dead:
        nxt = out[1].strip()
        target = next((n for n in names if nxt.startswith(n + " = ")), None)
        if target is None:
            break
        value = nxt[len(target) + 3:]
        if re.search(r"(?<![A-Za-z_0-9])" + re.escape(name) + r"(?![A-Za-z_0-9])",
                     value):
            break              # the next statement READS it: not a dead store
        out.pop(0)
    return out


_LIST_LITERAL = re.compile(
    r'^(?:"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?[fu]?|true|false)$')


def _fold_element_list(stmts, name: str) -> str | None:
    """An initialiser list the 2010-2012 engines compiled element by element.

    Those engines have no initialisation-list protocol: Ljudfarmen's
    `string[] bull_objects = {"coffee", "hen_house", ...};` compiles to a
    sized array and one store per element, so it came back as

        string[] bull_objects = __nvgt_global_init_47();
        string[] __nvgt_global_init_47() {
            string[] bull_objects;
            bull_objects = array<string>(6);
            bull_objects[0] = "coffee";
            ...

    -- which BGT 1.3 accepts and Ljudfarmen's own engine refuses outright:
    "Function calls are not allowed in global expressions", and every use
    of the global after it "Use of uninitialized global variable". The
    engine was asked, by building a probe with that game's own runtime:
    `string[] w = {"coffee", "mud"};` compiles to exactly that shape, and
    both engines accept the list form.

    Only the exact shape: the size, then every index from 0 to N-1 once and
    in order, each a literal. Anything else is real work and keeps its
    helper.
    """
    if len(stmts) < 2:
        return None
    head = stmts[0].strip()
    m = re.match(r"^" + re.escape(name) + r" = array<[^>]+>\((\d+)\);$", head)
    if not m:
        return None
    count = int(m.group(1))
    if count == 0 or count != len(stmts) - 1:
        return None
    values = []
    for i, stmt in enumerate(stmts[1:]):
        prefix = "%s[%d] = " % (name, i)
        text = stmt.strip()
        if not (text.startswith(prefix) and text.endswith(";")):
            return None
        value = text[len(prefix):-1].strip()
        if not _LIST_LITERAL.match(value):
            return None
        values.append(value)
    return "{" + ", ".join(values) + "}"


def _fold_to_construction(dt: DataType, stmts, name: str) -> str | None:
    """Collapse a generated global initialiser back into one construction.

    BGT compiles `savedata sd(path, key)` at global scope into an
    initialiser that computes the arguments into locals, constructs, and
    stores. Rendered straight back out that becomes a helper function which
    cannot compile at all, because it declares the class by value and so
    needs the default constructor again:

        savedata sd = __nvgt_global_init_95();
        savedata __nvgt_global_init_95() {
            savedata sd;                                // no default ctor
            string local_6 = (get_DIRECTORY_APPDATA() + "/.../data.dat");
            savedata@ local_7 = savedata(local_6, "wolves111");
            sd = local_7;                               // no opAssign
            return sd;
        }

    So where the whole body amounts to "construct this type and store it",
    the arguments go on the declaration and no helper is emitted.

    A local is substituted only when it is declared once and **read exactly
    once**: substituting one read twice would duplicate whatever computed
    it, which this file counts as a correctness defect rather than an
    untidiness. Anything in the body that is not a plain local declaration
    means the initialiser does real work, and the fold is refused.
    """
    if not stmts:
        return None
    last = stmts[-1].strip()
    if not last.startswith(name + " = ") or not last.endswith(";"):
        return None
    expr = last[len(name) + 3:-1].strip()
    bindings = {}
    order = []
    for stmt in stmts[:-1]:
        hit = _local_binding(stmt)
        if hit is None or hit[1] is None:
            return None
        if hit[0] in bindings:
            return None
        bindings[hit[0]] = hit[1]
        order.append(hit[0])
    # innermost first, so a binding that uses an earlier one is resolved
    # before that earlier one is looked for
    for local in reversed(order):
        value = bindings[local]
        token = re.compile(r"(?<![A-Za-z_0-9])" + re.escape(local)
                           + r"(?![A-Za-z_0-9])")
        seen = len(token.findall(expr))
        if seen == 0:
            continue           # a local the initialiser never read
        if seen != 1:
            return None        # folding would run its value twice
        # already parenthesised, a bare token or a literal needs no wrapper;
        # adding one anyway gives `((expr))`, which is valid and reads badly
        value = _unparen(value) if value.startswith("(") else value
        plain = re.match(r"^[\w.]+$", value) or (
            value.startswith(chr(34)) and value.endswith(chr(34)))
        expr = token.sub(lambda _m: value if plain else "(" + value + ")", expr)
    if _LEFTOVER_LOCAL.search(expr):
        return None            # something was left unsubstituted
    return _construction_args(dt, _unparen(expr))


def _unparen(expr: str) -> str:
    """Drop parentheses that wrap the whole expression.

    Substituting a local parenthesises its value, which is right everywhere
    except on the outermost one: `(savedata(path, key))` no longer *begins*
    with the type name, so the construction goes unrecognised and a global
    that could be declared properly is emitted in the form that cannot
    compile. The brackets have to be matched as the outer pair, or `(a) + (b)`
    would lose its meaning.
    """
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        for index, ch in enumerate(expr):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and index != len(expr) - 1:
                    return expr        # the first bracket closes early
        expr = expr[1:-1].strip()
    return expr

def _initialiser(dt: DataType, expr: str) -> str | None:
    """How source writes this initialiser, or None if the declaration IS it.

    Two shapes cannot be written as an assignment:

    * A reference type registered with a factory -- `sound`, `timer` and
      `tts_voice` in BGT -- is created by being declared. `sound music =
      sound();` is "No appropriate opAssign method found in 'sound'", because
      creating one and assigning one are different things and only the first
      exists here.
    * An array made by the template factory stub is rendered as its own
      construction (`character@[]()`), which the first rule then reduces to
      the declaration: `character@[] fighters;`.

    And a one-byte value reads as a bool where the declared type is an
    integer, which will not take one: `uint8 game_diff = true;`.
    """
    bare = dt.format().removeprefix("const ").strip()
    if expr in (f"{bare}()", f"{_constructor_type(dt)}()"):
        return None
    if dt.token_type in NUMERIC_TOKENS and expr in ("true", "false"):
        return "1" if expr == "true" else "0"
    if dt.token_type == 67 and expr in ("0", "1"):
        return "true" if expr == "1" else "false"
    return expr


def _deref_ptr(mod: Module, a: Atom) -> Atom:
    """Turn a PSF/VAR address atom into the value it points at (var only;
    temp resolution happens in FuncDecompiler._deref which knows the temps)."""
    if a.is_ptr and a.offset is not None:
        return Atom("var", str(a.text), 1)
    return a


# --------------------------------------------------------------------------
# per-function simulation
# --------------------------------------------------------------------------

@dataclass
class Event:
    kind: str                    # stmt|branch|jump|label|nop
    pos: int                     # dword position of the instruction
    data: object = None


class FuncDecompiler:
    """Simulates one function body and produces structured source lines."""

    #: `_slot_io` and `_successors` walk the whole body and are pure functions
    #: of it, so they are memoised per instance -- `slot_webs` is asked per
    #: SLOT and would otherwise rebuild both every time, which on a
    #: 30,000-instruction body is the difference between seconds and minutes.
    #: Class-level so an object built without `__init__`, which the analysis
    #: tests do to keep a fixture down to ten instructions, gets the unwalked
    #: state rather than an AttributeError.
    _io_cache = None
    _succ_cache = None

    def __init__(self, module: Module, fn: Function, comments: bool = False):
        self.m = module
        self.fn = fn
        self.comments = comments
        self.instrs = fn.bytecode
        self.pos_of = {i.pos: k for k, i in enumerate(self.instrs)}
        #: Every slot some instruction reads. A slot NOTHING reads is not a
        #: variable, whatever `objVariableTypes` says about it -- see
        #: `_borrowed_handle`, which asks this before its window.
        self.read_slots = _read_slots(self.instrs)
        #: Every slot a `FREE` releases. A handle the compiler materialised
        #: to keep an object alive is always released; a slot with no `FREE`
        #: anywhere is not one of those, so the whole-body rule in
        #: `_borrowed_handle` requires this as well as the slot being unread.
        self.freed_slots = {_s16(i.w_arg) for i in self.instrs
                            if i.name == "FREE"}
        #: (branch position, join position) for every forward conditional
        #: jump. A value computed between the two is computed on only one
        #: path, so once the join is passed it can no longer be folded into a
        #: read -- see `_conditionally_bound`.
        self.cond_spans = [(i.pos, _jump_target(i)) for i in self.instrs
                           if i.name in JUMP_OPS and _jump_target(i) > i.pos]
        #: ...and the same for a forward **unconditional** jump, which is how
        #: the *second* arm of a diamond gets skipped. `if (c) { x = 0; }
        #: else { x = 26; } f(x);` compiles to
        #:
        #:     JNZ else ; SetV4 x,0 ; JMP join ; else: SetV4 x,26 ; join: f(x)
        #:
        #: The conditional jump lands *at* the first store, not after it, so
        #: only the `JMP` says the second store is skipped on the other path.
        #: To a linear walk a diamond looks like an ordinary reassignment, and
        #: the read then folds whichever arm came last in the bytecode:
        #: Paladin's `create_room` emitted `if (arg6 == 14) { } else { }` and
        #: `add_clock(26, 6, -2, -2)`, the else arm's constants, so every
        #: layout_2 cabin put its clock where the other layout's goes.
        #: `back_edges` has always counted `JMP` for the loop case; this is
        #: the same instruction mattering for the same reason.
        #:
        #: **Treating every forward `JMP` as a conditional span is too
        #: broad** -- every `break`, `continue` and guard tail is one, and
        #: measured against BGT's shipped library it promoted enough extra
        #: slots to cost 8 of 149 functions their exact call sequence and 3
        #: their literals. So this list stays separate, and the diamond test
        #: that uses it also demands the same slot be written on the path
        #: that skips the bind -- which is what makes it a diamond rather
        #: than an ordinary jump over an assignment.
        self.jmp_spans = [(i.pos, _jump_target(i)) for i in self.instrs
                          if i.name == "JMP" and _jump_target(i) > i.pos]
        #: Where each frame slot is written, by bytecode position.
        self.slot_writes: dict[int, list[int]] = {}
        #: slot -> the `const` declaration event emitted for it, until a
        #: later assignment proves the `const` wrong and removes it.
        self.const_declarations: dict[int, Event] = {}
        #: Handle assignments by slot, built on first use. Only
        #: `_written_inside_this_loop` reads it, so widening what counts as a
        #: write here cannot reach the fold rules that share `slot_writes`.
        self._handle_writes: dict[int, list[int]] | None = None
        #: Writes through a behaviour, kept apart from the opcode ones
        #: because they answer a narrower question -- see below.
        self.behaviour_writes: dict[int, list[int]] = {}
        #: Slot -> the positions a CONSTRUCTOR behaviour wrote it, which is a
        #: narrower question than `behaviour_writes` answers and a different
        #: one -- see `_reused_object_slot`. This half is the `PSF v ;
        #: CALLSYS $beh0` form, which can be read off the instruction stream.
        self.construct_sites: dict[int, list[int]] = {}
        #: The same thing for the `ALLOC` form, which CANNOT be: its
        #: destination is on the stack, so only the simulation knows it.
        #: Filled as we go, and carried into the next pass by `_body`.
        self.alloc_sites: dict[int, list[int]] = {}
        #: What a previous pass found in `alloc_sites`. Empty on pass one,
        #: which is why `_body` runs another pass when this is not.
        self.known_construct_sites: dict[int, list[int]] = {}
        #: Slots the engine re-assigns with `opAssign` or a compound form.
        #: Such a slot was already constructed, so the source named it --
        #: see `_reused_object_slot`.
        self.assigned_slots: set[int] = set()
        #: **A slot written through the reference register**, which no
        #: operand names -- see `_ref_register_writes`. Recorded into
        #: `slot_writes` rather than kept apart, because it is the same
        #: question that record already answers: has this slot been written
        #: since? The behaviour writes are separate for a reason that does
        #: not apply here -- they are narrowed to NAMED slots, where this is
        #: an ordinary write by an ordinary opcode that happens to address
        #: its target indirectly.
        self.slot_writes.update(_ref_register_writes(self.instrs))

        for index, op in enumerate(self.instrs):
            if op.name in _SLOT_WRITE_OPS:
                self.slot_writes.setdefault(_s16(op.w_arg), []).append(op.pos)
                continue
            #: **...and the 2010 to 2011-02 engines' string factory hands its
            #: string back in the OBJECT REGISTER**, so a literal reaches its
            #: slot by `STOREOBJ` rather than through a pushed address:
            #:
            #:     STR "music" ; CALLSYS _string_factory_ ; STOREOBJ 1
            #:     VAR 1 ; GETOBJREF 0 ; CALLSYS directory_exists ; FREE 1
            #:
            #: That is a construction of slot 1 as much as the later
            #: engines' `PSF 1 ; _string_factory_` is, and unseen here the
            #: slot looked declared once -- so every literal in BGT 1.0's
            #: Power Player, Palace Punch-up and Ljudfarmen came out routed
            #: through a named local. Only the factory: a script function
            #: returning a class by value is `STOREOBJ` too, and that is a
            #: real value rather than a scratch literal.
            if op.name == "STOREOBJ":
                prev = next((self.instrs[j] for j in range(index - 1,
                                                           max(index - 3, -1), -1)
                             if self.instrs[j].name != "SUSPEND"), None)
                callee = getattr(getattr(prev, "func_ref", None), "name", "") or ""
                if _is_string_factory(callee):
                    self.construct_sites.setdefault(
                        _s16(op.w_arg), []).append(op.pos)
                    self.behaviour_writes.setdefault(
                        _s16(op.w_arg), []).append(op.pos)
                continue
            #: **An object slot is written by a BEHAVIOUR, not by an opcode
            #: that names it**, and this set was built from opcodes alone --
            #: so the question "has this slot been written since?" could not
            #: be asked about a string at all. `_short_circuit_slots` already
            #: knows this, one place over; two places answering one question
            #: with one of them blind is the shape this file keeps recording.
            #:
            #: Manamon 1's `skill::will_fail` is the cost:
            #:
            #:     CALLINTF character::special_immunity   ; fills slot 1
            #:     PSF 3 ; PSF 1 ; CALLSYS string::opAssign     ; slot1 = slot3
            #:     STR "" ; $str ; PSF 3 ; CALLSYS string::$beh0   ; slot3 = ""
            #:     PSF 3 ; PSF 1 ; CALLSYS string::opEquals     ; slot1 == slot3
            #:
            #: -- `if (reason != "")`, where slot 1 took the out string by
            #: value. The copy left slot 1's atom reading `local_3`, and
            #: nothing could see slot 3 being rewritten to `""` in between,
            #: so it rendered `if (local_3 != local_3)`: always false. The
            #: skill's failure reason was never spoken, and
            #: `unknown_gift::give` took its `else` arm for the same reason.
            #:
            #: The receiver of a behaviour is the address pushed LAST, which
            #: is why only a `PSF` immediately before the call counts: in
            #: `PSF 3 ; PSF 1 ; opAssign` slot 1 is assigned and slot 3 is
            #: merely read.
            if op.name != "PSF" or _s16(op.w_arg) <= 0:
                continue
            nxt = next((self.instrs[j] for j in range(index + 1,
                                                      min(index + 4, len(self.instrs)))
                        if self.instrs[j].name != "SUSPEND"), None)
            callee = getattr(getattr(nxt, "func_ref", None), "name", "") or ""
            #: A behaviour has two spellings (`$beh0` in the module, printed
            #: `_beh_0_`), and an operator only counts when it ASSIGNS: a
            #: `PSF` before `opAdd` is a receiver that is read, not written.
            #: **...but a DESTRUCTOR is not a write.** Every object local
            #: is destructed in the epilogue, so counting `$beh2` made a
            #: value copied out of a slot stale at every read past that
            #: slot's end of life -- and the commonest such read is the
            #: `return`. `cs`'s `list_members` and six more bodies gained a
            #: generated local holding `local_1` for nothing. This file
            #: already says the dual of it one place over: "destructing a
            #: value is not reading it".
            #: **...and the 2010-2012 engine's string factory is this
            #: shape too.** It returns a `string` BY VALUE, so a literal is
            #: constructed into the slot the hidden return address names:
            #: `STR "x" ; PSF 7 ; CALLSYS _string_factory_`. Unseen here,
            #: every literal in those five games came out routed through a
            #: named local -- `local_7 = "Grodan Gun"; show_game_window(
            #: local_7);` -- which is exactly what `_reused_object_slot`
            #: exists to fold. It cannot reach a later engine, whose
            #: factory returns a reference and whose shape puts the `STR`
            #: between the `PSF` and the call.
            #: **...and ANY call that returns a value object constructs into
            #: the slot pushed before it**, which is the general case the two
            #: tests above are each one instance of. `_needs_out_ref` is the
            #: engine's own protocol: a value-object return takes a hidden
            #: caller-supplied out-ref, so `PSF v ; CALL string f()` fills v.
            #:
            #: Unrecorded, that write is invisible to every "has this slot been
            #: written since?" question, and a value copied out of the slot
            #: stays readable past the call that overwrote it. A small NVGT
            #: game written for this measurement is the shape:
            #:
            #:     string line = n >= 0 ? enemies[n].describe() : "nothing";
            #:     string blob = save_blob();
            #:     f.write("nearest=" + line);
            #:
            #: The compiler puts the ternary and `save_blob()`'s result in ONE
            #: scratch slot and copies each out to its own -- so `line` and
            #: `blob` are two slots -- and with the second write unseen both
            #: copies folded back to the scratch slot's name. The recovered
            #: game ran, and printed `blob` where `line` belonged: the
            #: dictionary keys of the save file in place of the enemy's
            #: description.
            #:
            #: The string factory is kept as its own test rather than folded
            #: into this one: the 2010-2012 factory is registered as returning
            #: a `string` by value and so is caught here, but the later one
            #: returns a reference, and that spelling is what `STRING_FACTORIES`
            #: is for.
            #: **Only a call with no receiver**, because the `PSF` immediately
            #: before a call is the receiver when there is one: the frame is
            #: `this` on top, then the hidden return address, then the
            #: arguments. So for `a + b` -- `opAdd`, a method returning a
            #: value object -- the slot this sees is `a`, which the call
            #: READS. Counted as a write it made every string concatenation
            #: decompose into one statement per `+`:
            #:
            #:     local_8 = ("loop_fire" + random(1, 2));
            #:     local_7 = (local_8 + ".ogg");
            #:
            #: -- the same program, three lines for one, on every title with
            #: string-building code. A global function has no receiver, so
            #: there the `PSF` really is the return address, and that is the
            #: case the record was missing.
            #:
            #: **And the arguments narrow it further, by construction rather
            #: than by measurement**: the frame is the return address and THEN
            #: the arguments, so a `PSF` immediately before the call is the
            #: return address only when the call takes none. So this reaches
            #: zero-argument receiver-less calls returning a value object --
            #: `save_blob()`, `get_sound_storage()` -- and nothing else, which
            #: is why both BGT titles measured came out byte-identical.
            returns_value_object = False
            ref = getattr(nxt, "func_ref", None)
            if (ref is not None and getattr(ref, "return_type", None) is not None
                    and getattr(ref, "object_type", None) is None):
                returns_value_object = _needs_out_ref(ref.return_type)
            constructs = (callee.startswith(("$beh", "_beh_"))
                          or _is_string_factory(callee)
                          or returns_value_object)
            if ((constructs and callee not in _DTOR_SPELLINGS)
                    or callee in _ASSIGN_OPS):
                self.behaviour_writes.setdefault(
                    _s16(op.w_arg), []).append(op.pos)
            if constructs:
                self.construct_sites.setdefault(
                    _s16(op.w_arg), []).append(op.pos)
            #: **A slot the engine RE-ASSIGNS was already constructed, so the
            #: source declared it.** `opAssign` and its compound family only
            #: apply to a live object; a temporary is constructed with the
            #: value it is to hold and destroyed after its use. This is the
            #: half of `_reused_object_slot` that keeps a real variable out
            #: of it, and it is the engine's own distinction rather than a
            #: threshold.
            if callee in _ASSIGN_OPS:
                self.assigned_slots.add(_s16(op.w_arg))
        #: The reference-register pass above runs first, so a slot's writes
        #: can arrive out of order. Every caller compares them against a
        #: range, so sort rather than leave that to luck.
        for writes in self.slot_writes.values():
            writes.sort()
        #: (loop head, back edge) for every backward jump. A read inside the
        #: loop runs once per iteration, so a value computed before the loop
        #: cannot be folded into it -- the loop body may assign the slot, and
        #: the next iteration would then read something else.
        self.back_edges = [(_jump_target(i), i.pos) for i in self.instrs
                           if i.name in (*JUMP_OPS, "JMP")
                           and _jump_target(i) < i.pos]
        self.var_names = {v.stack_offset: v.name for v in fn.variables if v.name}
        self.var_types = {v.stack_offset: v.type for v in fn.variables}
        #: Names the source declared UNSIGNED in some scope. A debug build
        #: reuses one slot for several source locals and hoists ONE
        #: declaration per name, so a name declared `uint` anywhere is
        #: declared `uint` in the output -- and `var_types[off]` does not say
        #: so, because it tracks the value momentarily in the slot (111tk's
        #: server reuses slot 16 for `uint i_2` and the `int` of
        #: `get_player_index`, and the assignment retypes it `int` right
        #: before `if (i_2 > -1)`). So `_as_signed` keys the cast on the NAME,
        #: not the live slot type. A release build carries no variable list,
        #: so this is empty and the existing release-build reasoning stands.
        self._unsigned_decl_names = {
            v.name for v in fn.variables
            if v.name and v.type is not None and not v.type.obj_type
            and v.type.format().startswith("uint")}
        #: Every name the source declares as a local or parameter ANYWHERE in
        #: the body. A member access is written bare (`pitch`) and qualified
        #: `this.pitch` only when a local of that name would shadow it -- and
        #: that test read the LIVE `var_names`, which holds the one name each
        #: slot ended the walk with, so a local live only in another scope was
        #: missing from it. `_declare_read_before_written` declares that local
        #: from this same `fn.variables` list, so the two disagreed: 111tk's
        #: `vehicle::loop` has a `double pitch` member and an `int pitch`
        #: local, the member read came out bare `pitch`, and the hoisted
        #: `int pitch;` shadowed it -- `'pitch' is not initialized`. A release
        #: build carries no variable list, so this is empty and member
        #: accesses render exactly as before.
        self._local_names = {v.name for v in fn.variables if v.name}
        self.var_names.update(_parameter_layout(fn))
        self.parameter_slots = {off for off, _ in _parameter_layout(fn)}
        self.var_types.update({off: dt for (off, _), dt in
                               zip(_parameter_layout(fn), fn.param_types)})
        self.mixed_boolean_slots = set()
        slot_types = {}
        for variable in fn.variables:
            slot_types.setdefault(variable.stack_offset, []).append(variable.type)
        for off, types in slot_types.items():
            tokens = {t.token_type for t in types}
            # A slot a stripped build shares between a bool and a number. With
            # no debug positions there is no telling which declaration is
            # live where, so the slot takes the numeric type and bools are
            # written as 1/0 and read back as `!= 0`. Floats and doubles
            # included: touch.nvgt reuses one slot for `bool in_bounds` and
            # `float dist_sq_start`.
            numeric = (70, 77, 94, 81)                   # int, uint, double, float
            if off > 0 and 67 in tokens and tokens & set(numeric) and all(
                    t.obj_type is None and t.token_type in (67,) + numeric for t in types):
                chosen = next(tok for tok in numeric if tok in tokens)
                self.var_types[off] = DataType(token_type=chosen)
                self.mixed_boolean_slots.add(off)
        self.global_types = {(g.namespace_ + "::" if g.namespace_ else "") + g.name: g.type
                             for g in module.globals + module.used_globals}
        self.property_types = {f"{c.name}.{name}": dt
                               for c in module.classes + module.used_types if c
                               for name, dt, _ in c.properties}
        # Stripped bytecode keeps types and slots but loses names.  Slots used
        # as mutable scalar locals or stored object locals must remain lvalues;
        # folding them into temporary expressions changes the program.
        forced = set()
        prefix_types = {}
        highest = 0
        prefix_forced: set[int] = set()
        for variable in fn.variables:
            off = variable.stack_offset
            if off <= 0:
                continue
            # Source locals from separate scopes can reuse a counter slot
            # before later locals appear. Repeated slots of the same type
            # don't mark the start of compiler scratch variables.
            repeated_local = prefix_types.get(off) == variable.type.format()
            if off < highest and not repeated_local:
                prefix_forced.update(prefix_types)
                break
            prefix_types[off] = variable.type.format()
            highest = max(highest, off)
        # **That rule reads declaration ORDER, and a short-circuit's scratch
        # slot must not be caught by it.** The newer engine writes one
        # declaration per local in the order the builder declared them, which
        # is what makes "the prefix before the first backward step is the
        # source's own locals" mean anything. BGT records no scalar local at
        # all, so `bgt_asir` synthesises the list and appends each slot the
        # first time a typed opcode mentions it -- bytecode order, with no
        # scope in it -- and the rule then finds a backward step wherever the
        # bytecode happens to touch a lower slot later.
        #
        # That is how `use_screen_reader` lost two thirds of its condition.
        # `screen_reader && voice.reader > -2 && voice.sapi_only == false`
        # compiles to two merges over three scratch slots, and the compiler
        # reuses them: slot 3 carries `screen_reader` and then `sapi_only`,
        # slot 1 carries `reader > -2` and then a literal. Forced to be
        # variables, each arm's computation is emitted as an *unconditional*
        # statement, so every term is overwritten before the `if` reads it and
        # the whole condition collapses to `!sapi_only`. It returned true
        # where the source returns false, so every `speak` went to
        # `screen_reader_speak_interrupt(-1, ...)`, which fails:
        # `run_extended` returns -1 when it cannot speak its intro,
        # `file_menu` turns that into "", and Paladin's main loop reads that
        # as "no TTS" and reopens the voice selector. Selecting a voice fixed
        # nothing, because the selector's own `speak_sapi_only()` is what made
        # speech work while it was open -- so it asked again, forever.
        #
        # **Dropping the rule outright is the wrong cure, and measuring says
        # so: Crazy Party went from 0 residual gotos to 44**, which is 44
        # compiler errors, because the rule is load-bearing for the mutable
        # scalars it was written for. Only the slots a short-circuit carries
        # its value through are excluded, and those are recognisable from the
        # bytecode alone -- a slot that holds an `&&` is never one of the
        # source's own locals.
        #: `slot_webs` is a fixpoint per slot, so the answer is kept.
        #: **Per slot**, not one answer for all of them: an earlier version
        #: cached a single verdict built from whichever slots the simulation
        #: happened to ask about first, so `cs`'s slot 57 came out unnamed
        #: while a standalone probe of the same body said it was named.
        self._web_cache: dict[int, list] = {}
        self.short_circuit_slots = self._short_circuit_slots()
        #: The OPERAND slots: what an arm writes, with the merge
        #: destinations taken out. The fold rules exempt these and not the
        #: destinations -- see `_short_circuit_slots`, which fills
        #: `merge_dests` as it goes.
        self.merge_operands = self.short_circuit_slots - self.merge_dests
        forced |= prefix_forced - self.short_circuit_slots
        #: branch instructions a merged switch chain consumed, which the
        #: simulation must not emit. Filled by `_dense_switch_pattern`,
        #: so it has to exist before the patterns are computed.
        self.merged_switch_guards: set[int] = set()
        self.sparse_switches = {index: pattern for index in range(len(self.instrs))
                               if (pattern := self._sparse_switch_pattern(index)) is not None}
        # The dense form -- a jump table -- yields the same tuple, so the rest
        # of the pipeline does not care which one it was.
        for index in range(len(self.instrs)):
            if index in self.sparse_switches:
                continue
            pattern = self._dense_switch_pattern(index)
            if pattern is not None:
                self.sparse_switches[index] = pattern
        self.stored_const_types = self._stored_constant_types()
        #: instruction index of a dropped list factory -> (member, buffer).
        #: Keyed by INDEX because one buffer slot serves every member list in
        #: a constructor, so the only moment it holds a given member's list is
        #: while the simulation is stepping over that call.
        self.member_list_slots: dict[int, tuple[str, int]] = {}
        #: member name -> the braced list, snapshotted at that moment.
        self.member_list_text: dict[str, str] = {}
        self.generated_member_init = self._generated_member_initialisers()
        for index, (_, cases, default, join, _) in self.sparse_switches.items():
            first_case = min([target for _, target in cases] + [default])
            for op in self.instrs:
                off = _s16(op.w_arg)
                # A scalar updated in several cases is one mutable local,
                # rather than an expression composed by walking every arm.
                if (first_case <= op.pos < join and op.name in IMM_BINARY
                        and op.w_arg == op.w_arg2 and off > 0
                        and off in self.var_types
                        and self.var_types[off].token_type == _numeric_type(op.name).token_type
                        and any(prev.pos < self.instrs[index].pos
                                and prev.name.startswith("SetV") and prev.w_arg == op.w_arg
                                for prev in self.instrs)):
                    forced.add(off)
        for op in self.instrs:
            if op.name in ("LoadRObjR", "LoadVObjR"):
                off = _s16(op.w_arg)
                if off > 0 and off in self.var_types and self.var_types[off].obj_type:
                    forced.add(off)
            persists_into_try = (op.name in IMM_BINARY and op.w_arg == op.w_arg2
                and any(start <= op.pos and any(prev.pos < start and prev.w_arg == op.w_arg
                        and prev.name.startswith("SetV") for prev in self.instrs)
                        for start, _, _ in fn.try_catch_info))
            if op.name in ("IncVi", "DecVi", "LDV") or persists_into_try:
                off = _s16(op.w_arg)
                if off > 0 and off in self.var_types:
                    forced.add(off)
        for off in forced:
            self.var_names.setdefault(off, f"local_{off}")
        self.declared: set[int] = {off for off, _ in _parameter_layout(fn)}
        # simulation state
        self.stack: list[Atom] = []
        self.temps: dict[int, Atom] = {}       # temp offset -> value atom
        self.value_reg: Atom = Atom("raw", "<?reg>")
        self.obj_reg: Atom | None = None
        self.pending_global: str | None = None  # LdGRdR4 target for WRTV4
        self.cmp_pair: tuple[Atom, Atom] | None = None
        self.cmp_is_handle = False
        rt = fn.return_type.format() if fn.return_type else "void"
        self.returns_value = rt not in ("", "void")
        self.return_slot = -1 if fn.object_type and _needs_out_ref(fn.return_type) else 0
        # output events
        self.events: list[Event] = []
        self.skip_indexes: set[int] = set()
        self.bool_merges: list[dict] = []
        self.pending_value_call: str | None = None
        # deferred call text -> (return type, its out-argument locals, position)
        self.deferred_out_calls: dict[str, tuple] = {}
        self.pending_value_call_pos: int = 0
        self.consumed_temps: set[int] = set()
        # slots this simulation promoted from temporary to variable
        self.forced_slots: set[int] = set()
        #: {slot: (bytecode position, statements emitted)} when its temp was
        #: bound, so `_stale_fold` can tell an immediate read from a later one
        #: and put the variable's assignment back where the value was computed.
        self.temp_bound: dict[int, tuple[int, int]] = {}
        #: value-returning calls made for their effect, written out by
        #: `_flush_pending_call`, as (position, statement text)
        self.flushed_calls: list[tuple[int, str]] = []
        #: the last value assigned to each NAMED slot, so a pushed value
        #: that merely IS the slot can be written as what it held
        self.slot_values: dict[int, Atom] = {}
        #: generated locals holding a pushed value whose slot was about
        #: to be rewritten, by name
        self.held_pushed: set[str] = set()
        #: every rendered call's text -> the position it ran at, for
        #: `_value_origin`. `invocations` is the impure subset of it.
        self.call_sites: dict[str, int] = {}
        #: statements emitted so far, and their text. Events are sorted by
        #: position at the end, not kept in append order, which is what lets a
        #: promotion insert its assignment where it belongs rather than here.
        self.stmt_count = 0
        self.stmt_texts: list[str] = []
        #: {(slot, bind position): folds} for a value that is not repeatable.
        #: Counted so the *next* simulation of this function can promote the
        #: ones folded more than once -- see `_body`.
        self.fold_reads: dict[tuple[int, int], int] = {}
        #: (slot, bind position) for every bind that arrived through
        #: `CpyVtoV4`/`CpyVtoV8` -- the compiler's own declaration idiom.
        self.copy_binds: set[tuple[int, int]] = set()
        #: (slot, bind position) for a bind of a call's returned HANDLE --
        #: `STOREOBJ`, or a `RefCpyV` handle-copy of it -- whose fold limit is
        #: one, because re-folding the call makes a second object (#20).
        self.object_binds: set[tuple[int, int]] = set()
        #: Handle/object slots a `@&out` argument filled. The callee wrote a
        #: value there, so a later unbound read is NOT null -- but the named
        #: out-argument branch records no atom for the slot, so `_deref`'s
        #: null fallback answered `null` where `_slot_atom` answered the
        #: variable, and a handle copied straight out came back null (#32).
        #: Consulted in `_deref`'s fallback and cleared by `FREE`.
        self.out_filled: set[int] = set()
        #: {call text: bytecode position} for every IMPURE call the
        #: simulation rendered. `Atom("call", ...)` is the kind for any
        #: computed expression -- `!active`, `(count - 6)` -- so the atom
        #: cannot say whether a value was produced by calling something, and
        #: only an impure call has to survive into the output. See
        #: `_record_call` and `_lost_calls`.
        self.invocations: dict[str, int] = {}
        #: May a call to this be dropped? Module-wide, so it is built once.
        self.purity = _purity_for(module)
        #: (slot, bind position) pairs a previous pass found folded more than
        #: once. Promoted on sight here, which is the only way to get the
        #: assignment in before the first read rather than after it.
        self.duplicate_binds: set[tuple[int, int]] = set()
        #: (slot, bind position) pairs PROMOTED after a read had already
        #: folded them. The promotion puts the assignment back at the bind,
        #: and the read before it has already written the call -- so the
        #: call runs twice. The Gate's `main_menu` is the shape:
        #:
        #:     local_10 = menu.run_extended("...welcome_to_gate.wav", ...);
        #:     if (menu.run_extended("...welcome_to_gate.wav", ...) == -1)
        #:
        #: The `CMPIi` folded the result (one read, so never "folded more
        #: than once"), and the next read found it stale -- `menu_error` may
        #: have run -- and promoted it. Every menu in that game had to be
        #: answered TWICE. Carried into the next pass like a duplicate, so
        #: the value is promoted before its first read.
        self.promoted_after_fold: set[tuple[int, int]] = set()
        #: [(bind position, call text)] for every call parked in a slot.
        #: A call is not a value, it is something the program did, so one
        #: whose text reaches no statement was not simplified away -- it was
        #: LOST. Asked of the rendered body rather than of a read counter,
        #: because `fold_reads` is incremented in one read path of several
        #: and "no entry" there is not "never read" -- the measurement that
        #: rejected the first attempt at this.
        self.call_binds: list[tuple[int, str]] = []
        #: text -> every instruction position that call was rendered at. The
        #: census counts these against the output, because a call bound three
        #: times is still one call -- see `_lost_calls`.
        self.invocation_sites: dict[str, set[int]] = {}
        #: Where an impure call with no result was written out as a
        #: statement. See `_reorders_side_effects`.
        self.effect_sites: set[int] = set()
        self.list_values: dict[int, dict[int, Atom]] = {}
        self.list_sizes: dict[int, int] = {}
        self.list_types: dict[int, dict[int, DataType]] = {}
        #: The constant the last `SetV*` put in a slot, live only across
        #: the `PshListElmnt`/`PopRPtr` pair that follows it. See the
        #: WRTV* handler.
        self.last_set: tuple[int, Atom] | None = None
        self.object_branch_snapshots: dict[int, dict[int, Atom]] = {}

    # -- variable helpers ---------------------------------------------------

    def _generated_member_initialisers(self) -> set[int]:
        """Instructions of the member initialisation a constructor is given.

        A member declared by value but held by reference -- `timer movement;`,
        `weapon@[] temporary_weapons;` -- is created by code the compiler puts
        at the top of every constructor, which source never wrote:

            CALLSYS $beh3()          create one
            STOREOBJ v               keep it
            PshVPtr v / PshVPtr 0    the new object, then `this`
            ADDSi character.movement the member's address
            REFCPY                   store it
            PopPtr / FREE v          drop the temporary

        `_refcpy` already drops the store itself, for exactly this reason, and
        re-emitting the property declarations reproduces the whole prologue on
        the way back in. What was left behind was the creation -- `@local_3 =
        weapon@[]();` -- which is both noise and, for an array of handles,
        not even expressible: BGT's parser takes `weapon@[]` as a declaration
        and nothing else, so there is no constructor call to write.

        The shape alone is not enough to call it generated, because
        `@this.handle_member = timer();` compiles to the same eight
        instructions. What settles it is the member being declared *by value*:
        then no source statement can produce this, and the prologue is the
        only explanation.

        **A member declared with an initialiser list is the same idiom with a
        list factory in front of it**, and dropping the span drops the list:

            AllocMem 7 ; SetListSize 7 0 5 ; <five elements written>
            PshVPtr 7 ; CALL factstub ; STOREOBJ 8
            PshVPtr 8 ; PshVPtr 0 ; ADDSi dogbot::text1 ; REFCPY ; FREE 8

        `string[] text1 = {"is here", ...};` at class scope compiles to
        exactly that, and the engine was asked rather than assumed: a member
        initialiser list compiles cleanly and keeps its values. So the
        elements belong on the declaration, where the array length and a
        by-value member's constructor arguments already go -- and the buffer
        slot is recorded here, because this is the one place that knows which
        member the dropped store was for.
        """
        out: set[int] = set()
        if self.fn.object_type is None:
            return out
        shape = ["STOREOBJ", "PshVPtr", "PshVPtr", "ADDSi", "REFCPY",
                 "PopPtr", "FREE"]
        for k in range(len(self.instrs) - len(shape)):
            if self.instrs[k].name not in ("CALL", "CALLSYS"):
                continue
            if [i.name for i in self.instrs[k + 1:k + 1 + len(shape)]] != shape:
                continue
            slot = _s16(self.instrs[k + 1].w_arg)
            if slot <= 0 or _s16(self.instrs[k + 2].w_arg) != slot:
                continue
            if _s16(self.instrs[k + 7].w_arg) != slot:
                continue
            if _s16(self.instrs[k + 3].w_arg) != 0:      # not `this`
                continue
            dt = self.property_types.get(self.instrs[k + 4].prop_name)
            if dt is None or dt.is_object_handle:
                continue                                  # a real assignment
            out.update(range(k, k + 1 + len(shape)))
            # A list factory takes the buffer by reference, where the length
            # factory takes a `uint` by value -- which is what tells the two
            # apart, and the length already survives on the declaration.
            ref = self.instrs[k].func_ref
            params = list(getattr(ref, "param_types", None) or ())
            if not params or (params[0].obj_type is None
                              and not params[0].is_reference):
                continue
            if k and self.instrs[k - 1].name == "PshVPtr":
                name = (self.instrs[k + 4].prop_name or "").split(".")[-1]
                if name:
                    self.member_list_slots[k] = (
                        name, _s16(self.instrs[k - 1].w_arg))
        return out

    def name_of(self, off: int) -> str:
        n = self.var_names.get(off)
        if n:
            return n
        if off == 0 and self.fn.object_type is not None:
            return "this"           # slot 0 is `this` inside methods
        return f"tmp{off}" if off >= 0 else f"tmp_{-off}"

    def is_named(self, off: int) -> bool:
        """Did the source name this slot ANYWHERE in the body?

        The whole-body question, and the right one for two callers: whether a
        behaviour write counts (`_stale_fold`) and what to declare. Everything
        that runs at a position wants `is_named_here` instead.
        """
        return off in self.var_names

    def _webs_of(self, off: int) -> list:
        if off not in self._web_cache:
            self._web_cache[off] = self.slot_webs(off)
        return self._web_cache[off]

    def _web_is_a_variable(self, web) -> bool:
        """Is this group of writes a variable the source declared?

        **More than one definition reaching one read** is what a declared
        local looks like once the compiler has laid it out: two paths write
        it and a read sees both. A single definition is what a temporary
        looks like.

        A short-circuit's destination has two definitions as well -- the
        `SetV dest,0|1` and the arm's store -- and must still fold or the
        structurer loses the condition, so `sc_defs` is excluded. That is a
        recorded fact about the merges this body contains and not another
        guess at a shape.

        A web holds instruction **positions**, which `slot_webs` converts to
        before returning them; indexing `instrs` with one is out of range.
        """
        return len([pos for pos in web if pos not in self.sc_defs]) >= 2

    def _value_pushed_temp(self) -> Optional[int]:
        """The unnamed slot whose VALUE was pushed just before this call.

        A receiver pushed with `PshV4 n` / `PshVPtr n` reaches the call as
        whatever atom the slot held, so the slot itself is lost. Only an
        unnamed temp qualifies: a named slot is a variable, and an assignment
        to it is a statement.
        """
        for j in range(self.k - 1, max(self.k - 4, -1), -1):
            ins = self.instrs[j]
            if ins.name == "SUSPEND":
                continue
            if ins.name in ("PshV4", "PshVPtr"):
                off = _s16(ins.w_arg)
                if off > 0 and not self.is_named_here(off):
                    return off
            return None
        return None

    def is_named_here(self, off: int) -> bool:
        """Is the value in this slot AT THIS POSITION a named variable?

        One slot can serve several source variables -- the compiler reuses an
        offset for locals that are live at different times, and the module
        records no declaration for a scalar at all. Answered for the whole
        body, that single answer is wrong in both directions at once, and
        this file has paid for each:

        * **Named, once, for the body.** A chain like `a && b && c && d` is
          four merges over three recycled slots, so two of them are a
          destination twice -- and one unrelated promotion 2,000
          instructions away names the slot for good. Every arm's
          computation then becomes an unconditional statement and the later
          merges overwrite the earlier terms: Field Wars' movement
          conditions lost their timer, the `cs` server's command dispatcher
          lost its `admin` check, and `/godmode` became `godmode = true`.
        * **A fresh name per promotion.** `dynamic_menu`'s joystick edge
          flag came apart into two names, the UP arm wrote one and only the
          DOWN arm read it, so pressing up disarmed down.

        Webs are what lets both be right: a definition's own group is asked,
        and a group is only split from another when no read sees both.

        Falls back to the whole-body answer wherever there is nothing to
        split -- one web, a slot with a single write, or a body over
        `WEB_ANALYSIS_BUDGET` -- so nothing moves for a slot that really is
        one variable.
        """
        if not self.is_named(off):
            return False
        webs = self._webs_of(off)
        if len(webs) < 2:
            return True
        here = self._pos()
        #: the definition governing this position is the latest one at or
        #: before it, which is how the simulation walks the body. A web holds
        #: POSITIONS, so they compare directly.
        best, best_pos = None, None
        for web in webs:
            for pos in web:
                if pos <= here and (best_pos is None or pos > best_pos):
                    best, best_pos = web, pos
        if best is None:
            #: before every write -- keep the whole-body answer rather than
            #: guess, since there is no definition to ask about
            return True
        return self._web_is_a_variable(best)

    def var_atom(self, off: int) -> Atom:
        return Atom("var", self.name_of(off), 1, data_type=self.var_types.get(off))

    def _written_inside_this_loop(self, off: int) -> bool:
        """Is this slot assigned inside a loop that encloses the read?

        The question `_deref`'s null fallback has to ask before answering,
        and it is deliberately narrow: the read must be inside a loop and the
        slot must be written inside that same loop. A write ANYWHERE else
        leaves the fallback alone, so a handle slot the frame merely zeroed --
        a member's initialisation, an omitted handle argument -- still reads
        as the null it holds.

        The write may be before the read or after it. After is the case worth
        having, because that is the back edge; before is a slot already
        carrying a value, which is not null either.

        **`RefCpyV` is a write and `slot_writes` does not hold it**, which is
        why this asks for itself rather than reading that record alone. A
        handle assignment is exactly the shape that carries a value round a
        loop, so without it this rule could never fire. That makes three
        kinds of write that record has never seen -- a behaviour through a
        pushed address, a store through the reference register, and this --
        and the widening is kept local on purpose: `slot_writes` feeds several
        fold rules, and this file records what happened the last time one of
        their inputs was widened for everybody at once.

        **A `ClrVPtr` does not count**, because nulling a handle is a write
        whose value IS null, so the fallback's answer is already right for
        it: only a write that carries a VALUE makes null the wrong answer.

        That exclusion is **inert on every title measured** -- the trees come
        out byte-identical with it and without it -- and it is kept for the
        reason the `FREE`-must-exist condition beside it is: counting a null
        store as a value is a wrong claim, waiting for the first title whose
        only write inside a loop is one. It was first written up here as
        fixing two Manamon 1 rows, and the measurement refuted that: those
        rows are `RefCpyV` writes and are the rule working, not its cost.
        """
        if self._handle_writes is None:
            self._handle_writes = {}
            for op in self.instrs:
                if op.name == "RefCpyV":
                    self._handle_writes.setdefault(
                        _s16(op.w_arg), []).append(op.pos)
        writes = (list(self.slot_writes.get(off, ()))
                  + self._handle_writes.get(off, []))
        if not writes:
            return False
        now = self._pos()
        return any(head <= now <= back
                   and any(head <= write <= back for write in writes)
                   for head, back in self.back_edges)

    def _deref(self, a: Atom) -> Atom:
        """Resolve an address atom to the value it points at, preferring
        the expression bound to a temp slot over the placeholder name."""
        if a.kind == "list_elem":
            return self.list_values.get(a.offset, {}).get(a.list_index, Atom("raw", "<?>"))
        if a.is_ptr and a.offset is not None:
            if a.offset in self.temps:
                value = self._read_temp(a.offset)
                # A slot whose value is read twice is a variable, not a
                # temporary. Twice means the SAME value twice: a slot written
                # again between the reads is an ordinary reused temporary, and
                # folding each value into its one read is both correct and
                # what lets the structurer see a loop condition as an
                # expression rather than as a statement before the jump. Folding an expression into every read writes --
                # and runs -- it once per read: a stripped build with no
                # declaration for the slot turned one `enemies_in_range()`
                # call into fourteen, in a 21,000-character expression. Only
                # an impure value forces this; a constant or another variable
                # can be repeated without changing what the program does.
                return value
            # An object slot the frame zeroed and nothing wrote holds null:
            # a handle member's initialisation, and the default for an omitted
            # handle argument, both read it. Rendered as the variable it is
            # not, the reads are "'local_6' is not declared" -- 204 of
            # Paladin's errors -- and the call then looks as though it passed
            # an int. Only where null is what it would hold: a numeric slot
            # read before it is written reads as 0, not null.
            # A slot under list construction has been written -- its values
            # live in `list_values`, not in `temps` -- so it is not one of
            # these: `array<string>(null)` for an initialiser list is "No
            # matching signatures to 'string[](<null handle>)'".
            # **...unless the write is the back edge, below this read.** The
            # rule above is a LINEAR reading of "nothing wrote it", and a
            # loop-carried handle is written at the bottom of the loop and
            # read at the top: on the simulation's one pass down the body
            # nothing has written it yet, and the honest answer for iteration
            # one is also the wrong answer for every other one.
            #
            # Crazy Party's `Combattant::switchType` is the instance. It
            # re-rolls an element type until it differs from the current one,
            # and its loop condition is `chosen is null || chosen == <the
            # current type>` -- where `chosen` is written by the `RefCpyV` at
            # the bottom. Folded to null, the receiver of the second operand
            # became the constant, so the guard asked the wrong question and
            # the re-roll was decided by it.
            #
            # It also made one slot read two ways three instructions apart --
            # `CmpPtr` renders it `local_6` through `_slot_atom`, which asks
            # whether the slot is named, while `_deref` answered `null` -- so
            # one condition said both. Two read paths with one of them
            # stricter is the recurring shape here.
            # A handle a `@&out` argument filled holds what the callee wrote,
            # so this read is the variable, not the null an unbound handle
            # slot otherwise falls to below. The named out-argument branch
            # records no atom for the slot, so `PshVPtr`/`_deref` answered
            # `null` here while `CmpPtr`/`_slot_atom` answered the variable --
            # two read paths, one stricter, which is the recurring shape in
            # this file. `getattr` guards the bare FuncDecompilers that focused
            # tests build without `__init__` (see `object_binds` in
            # `_fold_limit`). #32.
            if a.offset in getattr(self, "out_filled", ()):
                return self.var_atom(a.offset)
            if (a.offset is not None
                    and self._written_inside_this_loop(a.offset)):
                return self.var_atom(a.offset)
            if (a.offset > 0 and a.offset not in self.declared
                    and a.offset not in self.parameter_slots
                    and a.offset not in self.list_values
                    and a.offset not in self.list_sizes
                    and a.offset not in self.list_types):
                dt = self.var_types.get(a.offset)
                if dt is None or dt.is_object_handle or dt.obj_type is not None:
                    return Atom("null", "null")
            return self.var_atom(a.offset)
        if a.is_ptr:
            # pointer into an object (property, global): reading through it
            # yields the member itself as a value
            value = copy.copy(a)
            value.dw_size, value.is_ptr = 1, False
            return value
        return a

    def _record_call(self, ins: Instr, calltxt: str, fr, ret) -> None:
        """Remember that the program called something IMPURE here.

        `Atom("call", ...)` is the kind for any computed expression -- a
        negation, a comparison, an addition -- so an atom cannot say whether
        a value was produced by calling something, and only a call that can
        affect something has to survive into the output. See `_lost_calls`.

        **Dropping a value nothing reads is faithful only if computing it is
        pure**, and `purity.py` is what answers that: an engine function from
        a checked list, or a script function whose body writes nothing and
        calls nothing impure. It answers conservatively -- a virtual dispatch
        is never pure, because the owner the module records is the class that
        *declared* the method rather than the one that runs -- so the cost of
        being wrong is a statement in the output and never a lost call.

        Crazy Party is what makes the gate necessary rather than tidy. Its
        minigames compute two centre coordinates with
        `int(round(double((w - 1) / 2), 0))` and never read either, in 100
        bodies: `round` is pure and those are the original's own dead locals,
        so putting the call back would add two hundred statements that do
        nothing. The same body's `random(8, 15)` is a roll that must come
        back, because the RNG it advances is read by every later roll.

        **A class factory is a construction, not a call.** A member declared
        by value but held by reference is created by code the compiler puts
        at the top of every constructor, through the generated
        `<global>::<class>` factory, and `_refcpy` already drops the store
        for exactly that reason. Emitting the construction on its own would
        add a statement that hands the new object to nobody. The factory is
        identified by its own declaration rather than by its spelling: a
        global function whose name is its return type's.
        """
        if (fr is not None and ret is not None and ret.obj_type is not None
                and fr.name == ret.obj_type.name):
            return
        #: **Every rendered call, pure or not**, because a second question
        #: is asked of this record: WHEN did the value this text stands for
        #: run? `_value_origin` needs that for any call, and purity has
        #: nothing to do with it -- `stn`'s result still depends on the slot
        #: it read, so a copy of it must keep the position it ran at. Gated
        #: on `invocations` instead, `cs`'s `load_bases` shuffled its four
        #: `stn` values back into one slot.
        self.call_sites.setdefault(calltxt, self._pos())
        if self.purity.is_pure_call(ins):
            return
        self.invocations[calltxt] = self._pos()
        #: **Every position this text was called from**, which is what
        #: identifies a call -- `invocations` keeps only the last, so
        #: `bump(); bump();` is one entry and the census could not tell one
        #: call from two. A SET, because `_body` re-simulates a function once
        #: per pass and a list would count each call once per pass.
        self.invocation_sites.setdefault(calltxt, set()).add(self._pos())

    def _reorders_side_effects(self, value: Atom, ran) -> bool:
        """Would folding this call past what has run since swap two effects?

        The receiver tests ask whether something since has changed what the
        value READS. A value that is itself an impure call has a second
        question, and nothing asked it: folding it moves the CALL, so every
        impure call written out in between now runs before it instead of
        after. ASE's compiler is the shape:

            bool ok = compilation.add_file(manifest, "manifest.bin");
            file_delete(manifest);
            if (!ok) ...

        `file_delete` touches no receiver of `compilation.add_file(...)`, so
        the fold went ahead and the recovery deleted the manifest BEFORE
        adding it to the pack -- a compiler that could never compile.

        Only calls already WRITTEN OUT count: a flushed call, or one inside a
        statement emitted since the value was bound. A call still on the
        stack is part of the expression being built, so a loop condition
        such as `f() < g()` is untouched by construction -- that is the
        guard this file records two broad attempts breaking.
        """
        all_sites = getattr(self, "invocation_sites", {})
        sites = all_sites.get(value.text)
        # `ran` is where the value was first BOUND, just past the call.
        if not sites or not any(p <= ran[0] for p in sites):
            return False
        now = self._pos()
        written = [text for pos, text in getattr(self, "flushed_calls", ())
                   if ran[0] < pos <= now and text != value.text
                   and any(pos in s for s in all_sites.values())]
        if written:
            return True
        if any(ran[0] < p <= now for p in getattr(self, "effect_sites", ())):
            return True
        if ran[1] == self.stmt_count:
            return False
        between = [t for t, ps in all_sites.items()
                   if t != value.text and any(ran[0] < p <= now for p in ps)]
        return any(t in stmt for stmt in self.stmt_texts[ran[1]:]
                   for t in between)

    def _discarded_call(self, off: int) -> None:
        """A call whose result nothing reads still ran: emit it where it ran.

        `_bind` parks a value in `temps[off]` and emits nothing, on the
        assumption that some later read will fold it in. A call that nothing
        reads has no such read -- so the call itself disappears, and a call
        is not a value, it is something the program did.

        BGT's own `audio_form::create_window` is the clearest case. Stock
        `form.bgt` opens

            if(!active)
            {
            get_characters();
            }

        where `get_characters` returns a string nobody wants, because the
        point of calling it is to drain the keyboard buffer. The bytecode is
        `PSF 2 ; CALLSYS get_characters ; PSF 2 ; CALLSYS $beh2`, and the
        recovered source was `if (!active) { }` -- so a recovered form never
        drains the buffer and stale keystrokes leak into the first field. It
        compiles, it runs, and nothing reports it.

        `FREE` has handled this since the value-register work; these are the
        other three ends of a temp's life, and the statement is emitted at
        the position the value was *bound* rather than here, because events
        are sorted by bytecode position at the end of the simulation.
        """
        value = self.temps.get(off)
        if (value is None or value.kind != "call"
                or off in self.consumed_temps):
            return
        bound = self.temp_bound.get(off)
        if bound is None:
            return
        self.stmt_count += 1
        self.stmt_texts.append("")
        self.events.append(Event("stmt", bound[0], ("", f"{value.text};")))
        self.consumed_temps.add(off)

    def _bind(self, off: int, a: Atom, constructed: bool = False) -> None:
        """Store a value into frame slot `off` (statement or temp alias).

        `constructed` says the slot was CONSTRUCTED here rather than
        assigned, which brings in one more question: `_reused_object_slot`,
        asking whether the compiler materialised the slot or the source
        named it. The constructor branch of `_call` asks it in its own path
        for the same reason; this is for the 2010-2012 string factory, which
        constructs a slot because it returns a `string` by value.

        **Flushing a discarded call here was tried and is wrong**, and the
        measurement is why: a rebind is not proof that the previous value
        went unread. A short-circuit merge binds its condition slot, the
        branch reads it, and the slot is written again -- and every
        intermediate of a built-up expression does the same, so Paladin's
        `clock::reset` came out as

            get_time(false);
            ("The time is " + get_time(false));
            (("The time is " + get_time(false)) + "[/]Today's date is ");
            this.speeches[this.mode] = ((((...)));

        with each partial expression emitted *and* folded into the final
        statement. That is not recovering a dropped call, it is running
        `recorder.rand(...)` five extra times. The ends of a temp's life
        that really are ends -- `FREE`, a destructor, the end of the body --
        are handled where they happen.
        """
        a = self._deref(a) if a.is_ptr else a
        #: **Reading an out argument means its call has run.** A copy-back
        #: is bound here straight after the call, while the call is still
        #: pending -- and if the slot is later PROMOTED, `_promote_temp`
        #: writes the assignment at this position without asking
        #: `_order_out_arguments`, so the call, folded into a later `if`,
        #: came out after the copies that read what it fills:
        #:
        #:     local_33 = __nvgt_out_2_3372;
        #:     if (!map_dimensions(__nvgt_out_3_3372, ..., true)) {
        #:
        #: -- "'__nvgt_out_2_3372' is not initialized", three times in
        #: Sable's `edit_menu`, and the map size taken from nothing.
        self._order_out_arguments(a.text)
        if (a.kind == "const" and off in self.var_types
                # ...unless this constant was typed from where it is stored
                # rather than from the slot it passes through. Re-normalising
                # to the slot's type is what turned 1.5f back into `true`:
                # `_typed_constant` drops the bits for a bool, so nothing
                # downstream could recover the value.
                and self.k not in self.stored_const_types):
            a = self._normalize_arg(a, self.var_types[off])
        if off == self.return_slot and self.returns_value and off not in self.parameter_slots:
            if _needs_out_ref(self.fn.return_type):
                self.consumed_temps.discard(off)
                self.temps[off] = a
                #: No bind position, deliberately. Recording one here, and
                #: asking `_stale_fold` at the `return`, were two of the four
                #: layers this file's notes prescribed for the file-close
                #: bug; all four are inert, because the value is copied OUT
                #: of another slot and the question belongs at that slot's
                #: own read. `_value_origin` is where it is answered.
                return
        if self.is_named_here(off) and not (
                constructed and self._reused_object_slot(off, a)):
            self._emit_assign(off, a)
        else:
            self.consumed_temps.discard(off)
            self.temps[off] = a
            # Where this slot was STORED, and how much had been emitted by
            # then. Two different questions are asked of a bind and they want
            # two different positions: whether the store is conditional, and
            # where a promoted assignment goes, are about the store -- so
            # this stays the store's own position. Whether anything has RUN
            # since the value was computed is about the value, and
            # `_value_origin` answers that one; `_stale_fold` reads it as
            # `ran`.
            self.temp_bound[off] = (self._pos(), self.stmt_count)
            # ...and stamp the value with where it ran, unless it carries a
            # position already, so a later copy of it keeps that one.
            self._value_origin(a)
            if a.text in self.invocations:
                #: **Only that it WAS bound**, which is the census's guard:
                #: a call rendered inline as an argument, or spelled as
                #: syntax, never reaches a slot and is not its business. The
                #: position here is the store's, and it is deliberately not
                #: used to identify the call -- `invocation_sites` is, because
                #: a bind is not a call. `weaponloop`'s one `teammates(...)`
                #: is bound three times, once at the register capture and
                #: twice more on the way into a short-circuit merge.
                self.call_binds.append((self._pos(), a.text))

    def _emit_declare(self, off: int) -> None:
        """Emit a bare declaration for a named variable (default-constructed)."""
        if off in self.declared:
            return
        self.declared.add(off)
        dt = self.var_types.get(off)
        tn = (dt.format() if dt else "").replace("&", "").strip()
        self.events.append(Event("stmt", self._pos(), (tn, f"{self.name_of(off)};")))

    def _snapshot_pushed(self, off: int) -> None:
        """A value already pushed must not read this slot after it is written.

        The compiler builds each argument of a call through one scratch slot
        and pushes as it goes, so the writes and the pushes interleave:

            local_17 = parts[6] ; CALL stn ; push
            local_17 = parts[5] ; CALL stn ; push
            ... six times ...
            CALL safezone

        Each pushed value is `stn(local_17)`, a call whose TEXT names the
        slot, so by the call every argument reads whatever the slot held
        last: `safezone(stn(local_17), stn(local_17), ...)`, six bounds that
        are one number. `cs`'s map loader does it for every safe zone and
        every platform in every map.

        It is `_stale_fold`'s question asked of a value that never reached a
        slot at all. No rule in this file reached it: `_stale_fold` is asked
        at a READ of a temp, and these values are read by the call, which
        pops them off the stack and renders them there.

        **Only a value still waiting on the stack can be affected**, which is
        what keeps this narrow -- by the time the call has consumed its
        arguments there is nothing to snapshot, so an ordinary reused scratch
        slot is untouched.
        """
        if not self.stack:
            return
        name = self.name_of(off)
        for i, at in enumerate(self.stack):
            if at.is_ptr or at.kind in ("const", "typeid", "null", "this"):
                continue
            if name not in _IDENT.findall(_mask_strings(at.text)):
                continue
            self.stack[i] = self._hold_pushed(off, at)

    def _hold_pushed(self, off: int, at: Atom) -> Atom:
        """Take a pushed value into a local of its own, before the write.

        A value that IS the slot can be written as whatever the slot held --
        usually another slot's name -- and the recursion is free, because if
        that slot is written while this value still waits the same rule fires
        again. Anything computed needs a local: writing the expression at the
        call would RUN it there, which is the fold defect this file spends
        twelve rules on.

        A value whose type is not known is left alone rather than declared
        wrongly: an undeclared name does not compile at all, where a stale
        read does.

        **And the type comes from the VALUE, never from the slot being
        invalidated.** Those are different variables by construction -- that
        is the whole reason a hold exists -- so falling back to the slot's
        type declares one variable with another's. `cs`'s server is the
        case: the held value is an `int` computed from a string slot,

            VAR 14 ; CALL stn ; CpyRtoV8 9 ; NEGd 9 ; dTOi 19 9
            PshV4 19                          ; push int(-stn(local_14))
            PSF 14 ; ... ALLOC string         ; slot 14 REBUILT

        and it came out `string __nvgt_held_14_24133`, which the engine
        rejects: *No matching signatures to `player::give(string, string)`*,
        against a candidate taking `(string, int)`. Eight on that server and
        three on its client, so the project did not compile at all -- which
        is worse than the stale read this is fixing.
        """
        held = self.slot_values.get(off)
        if at.kind == "var" and held is not None and _is_repeatable(held):
            return held
        dt = at.data_type
        tn = (dt.format() if dt else "").replace("&", "").strip()
        if not tn:
            return at
        name = "__nvgt_held_%d_%d" % (off, self._pos())
        while name in self.held_pushed:
            name += "b"
        self.held_pushed.add(name)
        self._append_stmt(tn, f"{name} = {at.text};")
        return Atom("var", name, at.dw_size, data_type=dt)

    def _emit_assign(self, off: int, a: Atom) -> None:
        #: A value pushed from this slot has to be taken before the write.
        self._snapshot_pushed(off)
        # The statement supersedes any expression still aliased to this slot.
        # A folded short-circuit is bound to its slot so later reads see the
        # whole value; left there after the slot is assigned again, every
        # later read came back as that stale `(A && B)` -- 104 of Psycho
        # Strike's errors were one `clear_pathway` temporary read six times.
        self.temps.pop(off, None)
        self.consumed_temps.discard(off)
        if off in self.var_types:
            a = self._normalize_arg(a, self.var_types[off])
        if off in self.mixed_boolean_slots:
            if a.text in ("true", "false"):
                a = Atom("const", "1" if a.text == "true" else "0")
            elif a.data_type and a.data_type.token_type == 67:
                a = Atom("call", f"({a.text} ? 1 : 0)")
        #: **A negative constant into an unsigned local needs the cast.** The
        #: engine warns `Implicit conversion changed sign of value`, and a
        #: warning stops an unattended compile on its modal dialog. The bits
        #: are the same either way -- `uint(0 - 1)` and `4294967295` were both
        #: put to the compiler, and both give 4294967295 -- so this is the
        #: spelling and not the value. One site in the corpus, The Gate's
        #: `find_attack_point`, whose slot really is unsigned: the comparison
        #: that reads it is `CMPu`.
        declared_type = self.var_types.get(off)
        if (declared_type is not None and declared_type.obj_type is None
                and declared_type.format().replace("&", "").strip()
                in _UNSIGNED_NAMES
                and _negative_constant(a.text)):
            a = Atom("call", "%s(%s)"
                     % (declared_type.format().replace("&", "").strip(),
                        a.text), data_type=declared_type)
        name = self.name_of(off)
        if off not in self.declared:
            self.declared.add(off)
            dt = self.var_types.get(off)
            tn = dt.format() if dt else ""
            tn = tn.replace("&", "").strip()
            if dt and dt.obj_type and not dt.is_object_handle and a.text.startswith(tn + "(") and a.text.endswith(")"):
                # `sound s(500);` constructs in place, which is what the
                # source wrote and the only form a class with no default
                # constructor accepts. **With no arguments there is nothing
                # to construct with, and the parentheses stop being an
                # argument list**: `sound s();` reads as a function
                # declaration to a parser that has to decide, where
                # `sound s;` is unambiguous and means the same thing. Two
                # sites in Screaming Strike -- `sound intro();` and
                # `file logData();` -- are where this first showed up,
                # because a plain default construction is how that game
                # opens a sound.
                args = a.text[len(tn) + 1:-1].strip()
                text = f"{name}({args});" if args else f"{name};"
            else:
                text = f"{name} = {a.text};"
            self._append_stmt(tn, text)
            if tn.startswith("const "):
                self.const_declarations[off] = self.events[-1]
        else:
            # **The value arrives by assignment, so the declaration above is
            # not `const`.** The module records what the author wrote --
            # `const string[] dirs = find_files(...)` is legal, because the
            # value is in the declaration -- and this decompiler splits that
            # into an empty construction plus this statement, which the
            # engine refuses with "Reference is read-only". The hoisting path
            # drops `const` for the same reason; an object local is not
            # hoisted, so it needs it here.
            event = self.const_declarations.pop(off, None)
            if event is not None:
                typename, declaration = event.data
                event.data = (typename.removeprefix("const "), declaration)
            # A handle variable is REASSIGNED with `@`. Without it the statement
            # is a value copy into the object the handle points at, which
            # `sound` and every funcdef type refuse: "No appropriate opAssign
            # method found in 'sound' for value assignment".
            dt = self.var_types.get(off)
            prefix = "@" if dt is not None and dt.is_object_handle else ""
            self._append_stmt("", f"{prefix}{name} = {a.text};")
        self.slot_values[off] = a

    def _pos(self) -> int:
        return self.instrs[self.k].pos

    def _stmt(self, text: str) -> None:
        self._append_stmt("", text)

    def _append_stmt(self, type_name: str, text: str) -> None:
        text = self._order_out_arguments(text)
        self.stmt_count += 1
        self.stmt_texts.append(text)
        self.events.append(Event("stmt", self._pos(), (type_name, text)))

    def _order_out_arguments(self, text: str) -> str:
        """Run a deferred call before the first statement that reads its output.

        A call whose value is used later -- typically as a condition -- is
        deferred and folded into that later expression. When it also writes an
        `out` argument, the compiler copies the output into its destination
        straight after the call, *before* the condition is tested:

            if (!d.get("item", @fetched)) return -4;

        compiles to call; copy output into `fetched`; test. Folding the call
        into the condition put the copy first, reading `fetched` before `get`
        had written it. So when a statement mentions a deferred call's output
        local, the call is declared into a local of its own here, and every
        pending expression that embedded it reads that local instead.
        """
        for calltxt, (ret, locals_, pos) in list(self.deferred_out_calls.items()):
            if not any(re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text)
                       for name in locals_):
                continue
            del self.deferred_out_calls[calltxt]
            holders = [a for a in [self.value_reg, *self.temps.values()]
                       if a is not None and calltxt in a.text]
            if not holders:
                continue                     # already consumed, in order
            local = f"__nvgt_ret_{pos}"
            dt = copy.copy(ret)
            dt.is_reference = dt.is_readonly = False
            #: **The call may already have been written out**, as the bare
            #: statement a pending value call is flushed to, and the guard
            #: below only catches it while it is still pending. Flushed
            #: first and captured here, it was emitted TWICE --
            #:
            #:     arg0.get("voice.pitch", __nvgt_out_2_37);
            #:     __nvgt_ret_37 = arg0.get("voice.pitch", __nvgt_out_2_37);
            #:
            #: -- in every save-loading body in the corpus, 218 `.get(`
            #: lines in Paladin's `load_event_flags` where the bytecode has
            #: one call per flag. `dictionary::get` is a pure read, so
            #: nothing observable changed and nothing reported it; it is
            #: still a duplicated call, which this file counts as a
            #: correctness number. Rewriting the statement that is already
            #: there keeps the call where the bytecode put it, which
            #: appending a second one does not.
            bare = calltxt + ";"
            already = [e for e in self.events
                       if e.kind == "stmt" and isinstance(e.data, tuple)
                       and e.data[1] == bare]
            if already:
                already[-1].data = (dt.format(), f"{local} = {calltxt};")
            else:
                self.events.append(
                    Event("stmt", pos, (dt.format(), f"{local} = {calltxt};")))
            for a in holders:
                a.text = a.text.replace(calltxt, local)
            # ...and the statement that TRIGGERED the capture can hold the call
            # itself -- the call's own argument list names its out locals -- so
            # it is rewritten too, or the call comes out twice: once here and
            # once in that statement (#23).
            text = text.replace(calltxt, local)
            # The call has been emitted here; if its own return value was never
            # consumed it is still pending as a bare statement, and flushing that
            # would emit the call a second time (`d.get(...)` twice).
            if self.pending_value_call == calltxt:
                self.pending_value_call = None
        return text

    # -- main loop ------------------------------------------------------------

    def run(self) -> list[Event]:
        n = len(self.instrs)
        self.k = 0
        # temp-lifetime ends from objVariableInfo (option 0): clear the alias
        # so stale expressions don't leak into later statements
        self.objvar_ends: dict[int, int] = {}
        for pos, off, opt in self.fn.obj_variable_info:
            if opt == 0 and off:
                self.objvar_ends[pos] = off
        # Sibling scopes reuse a slot: form.bgt declares `dictionary args =
        # {...}` in several blocks, all at one offset. Declaring a slot only on
        # its first assignment left every later block writing `args = ...`
        # with no declaration in scope ("No matching symbol 'args'"). Debug
        # info records each declaration separately, so each one starts a new
        # declaration here.
        redeclare: dict[int, list] = {}
        if self.fn.has_debug_info:
            by_slot: dict[int, list] = {}
            for v in self.fn.variables:
                if v.name and v.stack_offset > 0:
                    by_slot.setdefault(v.stack_offset, []).append(v)
            for off, decls in by_slot.items():
                if len({v.declared_at for v in decls}) > 1:
                    for v in decls:
                        redeclare.setdefault(v.declared_at, []).append(v)
        self.skip_indexes.update(self.generated_member_init)
        self.skip_indexes.update(self.merged_switch_guards)
        while self.k < n:
            if self.k in self.skip_indexes:
                # A dropped list factory: the buffer holds this member's
                # list now and another member's a few instructions later.
                if self.k in self.member_list_slots:
                    self._snapshot_member_list(self.k)
                self.k += 1
                continue
            ins = self.instrs[self.k]
            for v in redeclare.pop(ins.pos, ()):
                off = v.stack_offset
                self.declared.discard(off)
                # The declaration's own name and type -- touch.nvgt's `bool
                # in_bounds` and `float dist_sq_start` share a slot in sibling
                # blocks, and one type per slot assigned a bool to a float.
                # Not for the bool/int slots merged deliberately above, and
                # without `const`: the slot is still written more than once.
                if off not in self.mixed_boolean_slots:
                    self.var_names[off] = v.name
                    vt = copy.copy(v.type)
                    vt.is_readonly = False
                    self.var_types[off] = vt
            # Linear simulation visits cleanup on a returning then-path before
            # the else-path. That cleanup cannot erase an object still alive
            # on the branch which jumps over it.
            for off, value in self.object_branch_snapshots.pop(ins.pos, {}).items():
                current = self.temps.get(off)
                if current and current.kind == "null":
                    self.consumed_temps.discard(off)
                    self.temps[off] = value
            # Object lifetime metadata can precede the instruction consuming
            # its last value. FREE and explicit stores maintain aliases.
            self.step(ins)
            self.k += 1
        # **Sweeping the leftover temps here was tried and is unsound.** A
        # call still parked in `temps` at the end of the body has not
        # necessarily gone unread -- a value consumed inside a loop is still
        # sitting there afterwards -- and emitting those put spurious
        # `key_down()`, `key_pressed()` and `length()` statements into
        # `audio_form::check_shortcuts` and `get_list_selections`. Measured
        # against BGT's own shipped source it cost two functions their exact
        # call sequence and bought one real recovery, so it is not here.
        # `RET` flushes the value register, which is where the cases that
        # *are* provable arrive.
        # Ignored non-void calls can be recognized only after later opcodes
        # overwrite their result. Keep their original location in the CFG.
        return sorted(self.events, key=lambda event: event.pos)

    def _is_reference_type(self, dt: DataType) -> bool:
        """Is this a reference type -- one that is only ever held by handle?

        Every script class is (script objects are ref types). A registered
        type is when its values were seen coming back through the object
        register (asreader infers that from STOREOBJ after a call).
        """
        ti = dt.obj_type
        if ti is None or ti.kind in ("enum", "typedef"):
            return False
        ids, names = self._script_class_index()
        if id(ti) in ids or (ti.name, ti.namespace_) in names:
            return True
        return bool(ti.flags & 1 or ti.return_via_object_register)

    def _script_class_index(self):
        """`(identities, (name, namespace) pairs)` of the module's classes.

        Memoised on the MODULE, because both callers run per instruction and
        the list runs to four figures: Manamon 2 declares 1,604 classes, and
        `_normalize_arg` scanning them for every argument it normalises was
        **47.5 million comparisons in one body** -- 40 of the 128 seconds
        `create_kiarre` took, which is the body that made that title look
        like a hang. A `FuncDecompiler` is built five times per body by the
        re-simulation, so the cache cannot live on `self`.

        Identity is the primary key and the index is keyed on `id()`, which
        is safe because the module holds every class for its own lifetime --
        so no id can be reused while this cache exists.
        """
        index = getattr(self.m, "_script_class_index_cache", None)
        if index is None or index[2] != len(self.m.classes):
            index = ({id(c) for c in self.m.classes},
                     {(c.name, c.namespace_) for c in self.m.classes},
                     len(self.m.classes))
            self.m._script_class_index_cache = index
        return index[0], index[1]

    def _inherited_property(self, name: str) -> bool:
        """Is `name` a property this class inherits rather than declares?

        AngelScript accepts an inherited PRIVATE property through `this.` and
        rejects the bare name ("Illegal access to inherited private property"),
        which the owned test `this.secret = true;` vs `secret = true;` shows.
        `this.` is always valid for an inherited member, so it is always used.
        """
        cls = self.fn.object_type
        if cls is None:
            return False
        return any(prop == name and flags & 4 for prop, _dt, flags in cls.properties)

    def _is_base_of_current(self, ti) -> bool:
        cls = self.fn.object_type
        base = cls.derived_from if cls is not None else None
        while base is not None:
            if base is ti or base.format_name() == ti.format_name():
                return True
            base = base.derived_from
        return False

    def _short_prop(self, prop_name: str | None, w: int) -> str:
        """Reader-side prop names are 'Class.member'; inside a method the
        class prefix is redundant."""
        if prop_name and "." in prop_name:
            return prop_name.split(".", 1)[1]
        return prop_name or f"<?prop{w}>"

    def step(self, ins: Instr) -> None:
        name = ins.name
        # A scalar initialiser-list element is written
        #     SetV4 s, K ; PshListElmnt ; PopRPtr ; WRTV4 s
        # so the value is in the slot rather than on the stack. Remember
        # it for exactly that window and for nothing else: any other
        # instruction invalidates it, so a stale constant can never be
        # read back as an element.
        if name not in ("PshListElmnt", "PopRPtr") \
                and not name.startswith(("SetV", "WRTV")):
            self.last_set = None
        if self.k in self.sparse_switches:
            end, cases, default, join, offset = self.sparse_switches[self.k]
            self._flush_pending_call()
            self.events.append(Event("switch", ins.pos,
                                     (self._slot_atom(offset).text, cases, default, join)))
            self.skip_indexes.update(range(self.k + 1, end))
            return
        if name == "SUSPEND":
            self._flush_pending_call()
            return
        if name == "AllocMem":
            self.list_values[_s16(ins.w_arg)] = {}
            self.temps.pop(_s16(ins.w_arg), None)
            return
        if name == "SetListSize":
            self.list_sizes[_s16(ins.w_arg)] = ins.qw_arg
            return
        if name == "SetListType":
            if ins.data_type:
                self.list_types.setdefault(_s16(ins.w_arg), {})[ins.dw_arg + 1] = ins.data_type
            return
        if name == "PshListElmnt":
            self.stack.append(Atom("list_elem", "<?list>", 1, is_ptr=True,
                                   offset=_s16(ins.w_arg), list_index=ins.dw_arg))
            return
        if name in SKIP_OPS:
            return

        if name == "SwapPtr":
            # Exchanges the two pointers on top of the stack (asBC_SwapPtr).
            # The compiler uses it to put an object back on top as the
            # receiver after pushing a hidden result address:
            # `ADDSi val / PSF 7 / SwapPtr / CALLSYS var::opImplConv`. As a
            # no-op the receiver and the result slot traded places, and the
            # converted value was lost ("No matching symbol 'tmp7'").
            if len(self.stack) >= 2:
                self.stack[-1], self.stack[-2] = self.stack[-2], self.stack[-1]
            return

        if name == "ClrVPtr":
            self._bind(_s16(ins.w_arg), Atom("const", "null", 2))
            return

        # ---- register-style arithmetic / moves --------------------------
        if name in BINARY:
            d, s1, s2 = _s16(ins.w_arg), _s16(ins.w_arg2), _s16(ins.qw_arg & 0xFFFF)
            self._binop_vars(d, s1, BINARY[name], s2, numeric_type=_numeric_type(name))
            return
        if name in IMM_BINARY:
            d, s = _s16(ins.w_arg), _s16(ins.w_arg2)
            self._binop_vars(d, s, IMM_BINARY[name], None, _s32(ins.dw_arg), _numeric_type(name))
            return
        if name in CONV_OPS:
            d = _s16(ins.w_arg)
            # Many conversions (iTOf, fTOi, etc.) operate in place. Reading
            # their absent second argument used to substitute slot 0 / this.
            s = d if ins.bc_type == "asBCTYPE_rW_ARG" else _s16(ins.w_arg2)
            src = self._slot_atom(s)
            target = name.split("TO", 1)[1]
            target = {"i": "int", "u": "uint", "f": "float", "d": "double",
                      "i64": "int64", "u64": "uint64", "b": "int8",
                      "w": "int16"}.get(target, "int")
            #: ...carrying the source's `origin`, because a conversion is
            #: not a computation: `int(stn(local_16))` ran when `stn` ran.
            #: Without it, `cs`'s `load_bases` shuffled four converted
            #: values back through one slot, so a base's three coordinates
            #: and its health were one number.
            #: **And what it produced**, which is known exactly. Left
            #: untyped, everything downstream that asks what the value is
            #: got nothing -- `_hold_pushed` then fell back to the type of
            #: the slot it was invalidating, a different variable by
            #: construction, and `cs`'s server declared an `int` hold
            #: `string` and would not compile.
            token = PRIMITIVE_TOKENS.get(target)
            self._bind(d, Atom("call", f"{target}({src.text})",
                               origin=src.origin,
                               data_type=(DataType(token_type=token)
                                          if token is not None else None)))
            return
        if name in ("NEGf", "NEGi", "NEGi64", "NEGd"):
            s = _s16(ins.w_arg)
            neg = self._slot_atom(s)
            #: a negation does not change the type, so it carries the
            #: operand's -- the same reason it carries the origin
            self._bind(s, Atom("call", f"-({neg.text})", origin=neg.origin,
                               data_type=neg.data_type))
            return
        if name in ("CpyVtoR4", "CpyVtoR8"):
            # Any earlier call still in the value register was intentionally
            # ignored; preserve its side effect before the register is reused.
            self._flush_pending_call()
            off = _s16(ins.w_arg)
            value = self._slot_atom(off)
            while self.bool_merges and self.bool_merges[-1]["dest"] == off \
                    and ins.pos >= self.bool_merges[-1]["merge"]:
                merge = self.bool_merges.pop()
                # Both sides of `&&` / `||` are bools, and the compiler reuses
                # int temporaries for them, so the slot's declared type is
                # often int: `(c) && local_1` is "No conversion from 'int' to
                # 'bool' available".
                operand = self._normalize_arg(value, DataType(token_type=67))
                value = Atom("call",
                             f"({merge['first'].text} {merge['op']} {operand.text})",
                             data_type=DataType(token_type=67))
                if not self.is_named_here(off):
                    # Only a temporary carries the merged value onward; a
                    # named variable keeps its own identity, and its later
                    # writes are statements that this alias would outlive.
                    self.consumed_temps.discard(off)
                    self.temps[off] = value
            self.value_reg = value
            return
        if name in ("CpyRtoV4", "CpyRtoV8"):
            self._bind(_s16(ins.w_arg), self.value_reg)
            self.pending_value_call = None
            return
        if name in ("CpyVtoV4", "CpyVtoV8"):
            src = _s16(ins.w_arg2)
            value = self._slot_atom(src)
            # A stored short-circuit result: `bool b = A && B` copies the merged
            # slot into b here. Fold (A op B) into b so its later reads -- in an
            # if, a ternary or an expression -- get the whole value, not just B.
            while self.bool_merges and self.bool_merges[-1]["dest"] == src \
                    and ins.pos >= self.bool_merges[-1]["merge"]:
                merge = self.bool_merges.pop()
                operand = self._normalize_arg(value, DataType(token_type=67))
                value = Atom("call",
                             f"({merge['first'].text} {merge['op']} {operand.text})",
                             data_type=DataType(token_type=67))
            # The destination of this copy is a slot the SOURCE named,
            # which is what the engine's own output says; record the bind
            # so a second read of it counts as a duplication.
            dest = _s16(ins.w_arg)
            self._bind(dest, value)
            if dest in self.temp_bound:
                self.copy_binds.add((dest, self.temp_bound[dest][0]))
            return
        if name in ("SetV4", "SetV8", "SetV2", "SetV1"):
            if ins.string_const is not None:
                a = Atom("const", f'"{_esc(ins.string_const)}"', 2)
            else:
                off = _s16(ins.w_arg)
                v = ins.qw_arg if name == "SetV8" else _s32(ins.dw_arg)
                a = self._typed_constant(
                    v, self.stored_const_types.get(self.k) or self.var_types.get(off),
                    name == "SetV8")
            self.last_set = (_s16(ins.w_arg), a)
            self._bind(_s16(ins.w_arg), a)
            return
        if name == "LdGRdR4":
            g = ins.global_name or "<?global>"
            self._bind(_s16(ins.w_arg),
                       Atom("global", g, data_type=self.global_types.get(g)))
            self.pending_global = g
            # the value register now holds &global (WRTV4 writes through it)
            self.value_reg = Atom("global", g, 1, is_ptr=True,
                                  data_type=self.global_types.get(g))
            return
        if name in ("WRTV1", "WRTV2", "WRTV4", "WRTV8"):
            source = _s16(ins.w_arg)
            v = self._slot_atom(source)
            g = self.pending_global
            self.pending_global = None
            if self.value_reg.kind == "list_elem":
                ptr = self.value_reg
                # The constant the compiler just parked in this slot is
                # the element. Reading the slot instead gives its NAME
                # wherever the slot is a named variable elsewhere in the
                # body, which is a different value and an undeclared one.
                if self.last_set is not None and self.last_set[0] == source:
                    v = self.last_set[1]
                self.last_set = None
                dt = self.list_types.get(ptr.offset, {}).get(ptr.list_index)
                self.list_values.setdefault(ptr.offset, {})[ptr.list_index] = self._normalize_arg(v, dt) if dt else v
            elif self.value_reg.kind == "global" and self.value_reg.is_ptr:
                self._emit_global_write(self.value_reg.text, v)
            elif self.value_reg.is_ptr:
                # write through a pointer held in the value register
                # (LoadThisR: `this.prop = value`)
                if self.value_reg.data_type:
                    v = self._normalize_arg(v, self.value_reg.data_type)
                self._stmt(f"{self.value_reg.text} = {self._deref(v).text};")
            return
        if name == "CpyGtoV4":
            # value register -> frame slot (the reverse of CpyVtoG4). With the
            # global's declared type: a bool global copied into a slot the
            # bytecode uses as an int is "Can't implicitly convert from 'bool'
            # to 'int'" without it, where the conversion is what the compiler
            # itself would have written.
            self._bind(_s16(ins.w_arg),
                       Atom("global", ins.global_name or "<?global>",
                            data_type=self.global_types.get(ins.global_name)))
            self.value_reg = Atom("raw", "<?reg>")
            return
        if name == "CpyVtoG4":
            self._emit_global_write(ins.global_name or "<?global>",
                                    self._slot_atom(_s16(ins.w_arg)))
            return
        if name == "SetG4":
            self._emit_global_write(ins.global_name or "<?global>",
                                    Atom("const", str(_s32(ins.dw_arg))))
            return
        if name == "LDG":
            g = ins.global_name or "<?global>"
            self.pending_global = g
            # With the global's type: a `bool` global read through this
            # pointer into a slot the bytecode also uses as an int needs the
            # conversion the compiler would have written (`RDR1` reads one
            # byte, and the slot is declared from the wider use).
            self.value_reg = Atom("global", g, 1, is_ptr=True,
                                  data_type=self.global_types.get(g))
            return
        if name in ("RDR1", "RDR2", "RDR4", "RDR8"):
            # RDR* reads *through* the pointer in the value register into a
            # frame slot: `off = *ptr` (e.g. LoadThisR + RDR4 = read this.prop)
            a = self._deref(self.value_reg) if self.value_reg.is_ptr \
                else self.value_reg
            self._bind(_s16(ins.w_arg), a)
            return
        if name == "LDV":
            off = _s16(ins.w_arg)
            self.value_reg = Atom("ptr", self.name_of(off), 1, is_ptr=True, offset=off)
            self.pending_global = None
            return
        if name in ("IncVi", "DecVi"):
            #: **The increment reads the slot, so a value pending in it has
            #: to be written out first.** `i += 1; i++;` compiles to
            #: `ADDIi i i 1 ; IncVi i`, and the ADDIi's definition reaches
            #: only the IncVi -- one definition, so its web looks like a
            #: temporary and the value is parked in `temps`. Rendering the
            #: increment by name then dropped it: Perilous Hearts'
            #: `load_level` walks its level file two lines at a time, and
            #: with the `+= 1` gone it read every parameter line as an event,
            #: found one field where it wants three, and no level loaded.
            #:
            #: **Only a value nothing has read yet.** One that a read has
            #: already folded -- Sable's `n = string_contains(...); if (n < 0)
            #: ...; n++;` -- is in the output already, and promoting it here
            #: wrote the call out a second time.
            inc_off = _s16(ins.w_arg)
            if inc_off > 0 and inc_off in self.temps \
                    and inc_off in self.temp_bound \
                    and inc_off not in self.consumed_temps:
                self._promote_temp(inc_off)
            self._stmt(f"{self.name_of(_s16(ins.w_arg))}"
                       f"{'++' if name == 'IncVi' else '--'};")
            return
        if name.startswith("INC"):
            self._stmt(f"{self._ptr_target_text()} += 1;" if self.value_reg.is_ptr
                       else "// INC (unsupported target)")
            return
        if name.startswith("DEC") and not name.startswith("DECi"):
            self._stmt(f"{self._ptr_target_text()} -= 1;" if self.value_reg.is_ptr
                       else "// DEC (unsupported target)")
            return
        if name in ("DECi", "DECi8", "DECi16", "DECi64"):
            self._stmt(f"{self._ptr_target_text()} -= 1;" if self.value_reg.is_ptr
                       else "// DEC (unsupported target)")
            return
        if name == "ADDProp":
            self._stmt(f"{self._ptr_target_text()} += {ins.prop_name};")
            return

        # ---- comparisons & jumps ----------------------------------------
        if name in ("CMPi", "CMPi64", "CMPu", "CMPu64", "CMPf", "CMPd"):
            self._flush_pending_call()
            dt = _numeric_type(name)
            #: **Two handles compared as integers are compared as handles.**
            #: The 2010-2012 engines have no `CmpPtr`, so BGT's own
            #: `@handle == null` is `SetV4 5, 0 ; CMPi 4, 5` -- and the null
            #: in slot 5 folds into the comparison, where normalising it to
            #: `int` turned it back into `0`: `local_4 == 0`, "No conversion
            #: from 'sound@&' to 'uint'", in Ljudfarmen's `sound_pool`.
            a_dt = self.var_types.get(_s16(ins.w_arg))
            b_dt = self.var_types.get(_s16(ins.w_arg2))
            if name == "CMPi" and any(t is not None and t.is_object_handle
                                      for t in (a_dt, b_dt)):
                def handle_side(atom):
                    return (Atom("null", "null", atom.dw_size)
                            if atom.kind == "const" and atom.text == "0"
                            else atom)
                self.cmp_pair = (handle_side(self._compared(_s16(ins.w_arg))),
                                 handle_side(self._compared(_s16(ins.w_arg2))))
                self.cmp_is_handle = True
                return
            self.cmp_pair = (self._normalize_arg(self._compared(_s16(ins.w_arg)), dt),
                             self._normalize_arg(self._compared(_s16(ins.w_arg2)), dt))
            return
        if name == "CmpPtr" and self._begin_ref_cast(ins):
            return
        if name == "CmpPtr":
            self._flush_pending_call()
            self.cmp_pair = (self._compared(_s16(ins.w_arg)),
                             self._compared(_s16(ins.w_arg2)))
            # Handle identity: `a !is b`, not `a != b`, which asks the type
            # for an opEquals -- "No matching operator that takes the types
            # 'music_track@&' and 'music_track@&'".
            self.cmp_is_handle = True
            return
        if name in ("CMPIi", "CMPIi64", "CMPIu", "CMPIu64", "CMPIf", "CMPIf64"):
            self._flush_pending_call()
            off = _s16(ins.w_arg)
            left = self._compared(off)
            if name in ("CMPIi", "CMPIi64") and _s32(ins.dw_arg) < 0:
                left = self._as_signed(left, off, name)
            #: A handle compared with the immediate 0 is compared with
            #: `null`: the 2011 engine writes BGT's own
            #: `if (!looping && @handle == null)` as `CMPIi 4, 0` on a
            #: `sound@` slot, and typed as a number it came out
            #: `local_4 == 0` -- "No conversion from 'sound@&' to 'uint'".
            slot_dt = self.var_types.get(off)
            if (name == "CMPIi" and not ins.dw_arg and slot_dt is not None
                    and slot_dt.is_object_handle):
                self.cmp_pair = (left, self._typed_constant(0, slot_dt))
                return
            self.cmp_pair = (left,
                             self._typed_constant(_s32(ins.dw_arg), _numeric_type(name)))
            return
        if name in ("EQi", "EQf", "EQu", "EQi64", "EQu64", "EQd", "EQPtr"):
            self.cmp_pair = (self._slot_atom(_s16(ins.w_arg)),
                             self._slot_atom(_s16(ins.w_arg2)))
            return
        if name in TEST_OPS:
            op = TEST_OPS[name]
            if op in ("==", "!=") and _handle_comparison(
                    self.cmp_pair, self.cmp_is_handle):
                op = "is" if op == "==" else "!is"       # handle identity
            self.cmp_is_handle = False
            if self.cmp_pair is not None:
                a, b = self.cmp_pair
                self.cmp_pair = None
                text = f"({a.text} {op} {b.text})"
                # `x == true` is `x`, `x == false` is `!x`, ... -- the same
                # simplification _taken_condition does, but for a comparison
                # used as a value inside a larger `&&` / `||`.
                if op in ("==", "!="):
                    left, right = _unwrap_bool(a.text), _unwrap_bool(b.text)
                    for lit, other in ((right, left), (left, right)):
                        if lit in ("true", "false"):
                            keep = (op == "==") == (lit == "true")
                            text = other if keep else _negate_cond(other)
                            break
                self.value_reg = Atom("call", text, data_type=DataType(token_type=67))
            else:
                self.value_reg = Atom("call", f"({self.value_reg.text} {op} 0)", data_type=DataType(token_type=67))
            return
        if name == "NOT":
            off = _s16(ins.w_arg)
            value = self._normalize_arg(self._slot_atom(off), DataType(token_type=67))
            self._bind(off, Atom("call", _negate_cond(value.text), data_type=DataType(token_type=67)))
            return
        if name in ("BNOT", "BNOT64"):
            off = _s16(ins.w_arg)
            self._bind(off, Atom("call", f"~({self._slot_atom(off).text})"))
            return
        if name in JUMP_OPS:
            if self._begin_bool_merge(ins):
                return
            if self._begin_value_merge(ins):
                return
            self._branch(ins)
            return
        if name == "JMP":
            self._flush_pending_call()
            target = _jump_target(ins)
            if self._is_void_return_target(target):
                self.events.append(Event("stmt", self._pos(), ("", "return;")))
            elif self.returns_value and self._is_return_target(target):
                if _needs_out_ref(self.fn.return_type):
                    value = self.temps.get(self.return_slot)
                elif self.fn.return_type.obj_type and self.obj_reg is not None:
                    value = self.obj_reg
                else:
                    value = self.value_reg
                if value is not None and value.kind != "raw":
                    value = self._normalize_arg(value, self.fn.return_type)
                    self._stmt(f"return {value.text};")
                else:
                    self.events.append(Event("jump", self._pos(), target))
            else:
                self.events.append(Event("jump", self._pos(), target))
            return
        if name == "JMPP":
            if self._begin_switch(ins):
                return
            # Neither matcher claimed this table, so its entries are not
            # skipped: each becomes a `goto` and each arm is emitted as an
            # ordinary block, closing braces and all, with nothing that
            # opened them. Manamon 2's `number_key_pressed` came out with ten
            # unmatched `}` -- which does not parse, and which the compiler
            # blames on a declaration hundreds of lines later.
            #
            # A counted failure is worth more than that. The whole body is
            # given up on rather than half-emitted, which `_body` turns into a
            # `// [decompiler error: ...]` line and `bgt recover` counts under
            # "bodies that failed".
            raise UnstructuredSwitch(
                "jump table at 0x%X claimed by neither switch matcher" % ins.pos)

        # ---- stack ops ----------------------------------------------------
        if name == "LoadThisR":
            # PshVPtr 0 + ADDSi + PopRPtr fused: value register = &this.prop.
            # w_arg is the property index (resolved to a name by the reader).
            pname = self._short_prop(ins.prop_name, ins.w_arg)
            if self.fn.object_type is None:
                pname = f"{self._slot_atom(0).text}.{pname}"
            elif (pname in self.var_names.values() or pname in self._local_names
                  or self._inherited_property(pname)):
                pname = f"this.{pname}"
            self.value_reg = Atom("prop", pname, 1, is_ptr=True,
                                  data_type=self.property_types.get(ins.prop_name))
            return
        if name in ("LoadRObjR", "LoadVObjR"):
            base = self._slot_atom(_s16(ins.w_arg))
            pname = self._short_prop(ins.prop_name, ins.w_arg2)
            self.value_reg = Atom("prop", f"{base.text}.{pname}", 1, is_ptr=True,
                                  data_type=self.property_types.get(ins.prop_name))
            return
        if name == "ADDSi":
            # add a member offset to the pointer on top of the stack
            if self.stack and not ins.prop_name:
                #: **...and the 2010-2012 BGT beta names the property by
                #: its OFFSET**, having no `usedObjectProperties` table
                #: for an index to point into. The base pointer's own type
                #: says which class, and that class's property record
                #: carries each offset -- see
                #: `bgt_asir.Builder.property_offsets`, which only answers
                #: for a module whose offsets check out against the class
                #: size. Unresolved, every member access in that whole
                #: game rendered as the base pointer: `this = this;`.
                base = self._deref(self.stack[-1])
                base_dt = base.data_type
                owner = base_dt.obj_type if base_dt is not None else None
                if owner is None and base.text == "this":
                    #: Slot 0 is `this` and is not in `objVariableTypes`,
                    #: so it has no declared type -- and `this` is the
                    #: commonest base there is, which is why the lookup
                    #: never ran at all. The enclosing class is what it is.
                    owner = self.fn.object_type if self.fn is not None else None
                here = getattr(owner, "property_offsets", None)
                if here:
                    found = here.get(ins.w_arg)
                    if found is not None:
                        ins.prop_name = "%s.%s" % (owner.name, found)
            if self.stack and ins.prop_name:
                pname = self._short_prop(ins.prop_name, ins.w_arg)
                base = self._deref(self.stack[-1]).text
                #: `this` elides, but a base whose text merely EQUALS the
                #: property name is a different object with the same name --
                #: a global, or a `this` member with a member of its own
                #: named alike -- so it must keep its base (#21).
                text = pname if base == "this" else f"{base}.{pname}"
                if base == "this" and (pname in self.var_names.values()
                                       or pname in self._local_names
                                       or self._inherited_property(pname)):
                    text = f"this.{pname}"
                self.stack[-1] = Atom("prop", text, 1, is_ptr=True,
                                       data_type=self.property_types.get(ins.prop_name))
            return
        if name in ("PSF", "PshVPtr", "VAR"):
            off = _s16(ins.w_arg)
            label = self.name_of(off)
            # With the slot's declared type: a write THROUGH this pointer is
            # the only thing that says what the destination is, and without it
            # an int slot written to a `bool&out` parameter came out as
            # `arg0 = local_1;` -- "Can't implicitly convert from 'int' to
            # 'bool&'" -- instead of the conversion the compiler would have
            # made itself.
            self.stack.append(Atom("ptr", label, 2, is_ptr=True, offset=off,
                                   data_type=self.var_types.get(off)))
            return
        if name in ("PshV4", "PshV8"):
            a = self._slot_atom(_s16(ins.w_arg))
            a = copy.copy(a)
            a.dw_size = 2 if name == "PshV8" else 1
            self.stack.append(a)
            return
        if name == "PshC4":
            self.stack.append(Atom("const", str(_s32(ins.dw_arg)), 1))
            return
        if name == "PshC8":
            self.stack.append(Atom("const", str(_s64(ins.qw_arg)), 2))
            return
        if name == "PshNull":
            self.stack.append(Atom("null", "null", 2))
            return
        if name == "PshRPtr":
            self.stack.append(self.value_reg)
            self.pending_value_call = None
            return
        if name == "PopRPtr":
            self.value_reg = self.stack.pop() if self.stack else Atom("raw", "<?reg>")
            return
        if name == "RDSPtr":
            if self.stack:
                self.stack[-1] = self._deref(self.stack[-1])
            return
        if name == "STR":
            # The older engine (BGT's AngelScript) has a dedicated opcode for a
            # string literal: STR pushes the constant's address and then its
            # length, and the registered string factory pops both to build the
            # string. stackInc is 2 there for exactly that reason, so pushing
            # one slot makes the factory's arity over-pop and the literal
            # disappears into a neighbouring call.
            self.stack.append(Atom("const", f'"{_esc(ins.string_const)}"', 1)
                              if ins.string_const is not None
                              else Atom("raw", f"<?str#{ins.dw_arg}>"))
            self.stack.append(Atom("const", "<strlen>", 1))
            return
        if name in ("PshG4", "PshGPtr", "PGA"):
            if ins.string_const is not None and name in ("PGA", "PshGPtr"):
                self.stack.append(Atom("const", f'"{_esc(ins.string_const)}"', 1))
            else:
                gname = ins.global_name or "<?global>"
                # A global read inside a method that has a PROPERTY of the same
                # name reads as the property unless the global scope is said out
                # loud: `@this.pack = ::pack;` came out `@pack = pack;` (#30.1).
                if ins.global_name and self._property_of_enclosing_class(gname):
                    gname = "::" + gname
                self.stack.append(Atom("global", gname, 1,
                                       is_ptr=name != "PshG4",
                                       data_type=self.global_types.get(ins.global_name)))
            return
        if name == "PopPtr":
            if self.stack:
                self.stack.pop()          # statement boundary
            return
        if name == "COPY":
            dest = self.stack.pop() if self.stack else None
            src = self.stack[-1] if self.stack else Atom("raw", "<?>")
            if dest is not None:
                value = self._deref(src)
                if dest.offset is not None:
                    self._bind(dest.offset, value)
                else:
                    self._stmt(f"{dest.text} = {value.text};")
                if self.stack:
                    self.stack[-1] = dest
            return
        if name == "GETREF":
            # VAR already represents the frame-slot address in our model.
            # GETREF turns an encoded slot index into that address, whereas
            # GETOBJ/GETOBJREF read the object pointer held in the slot.
            return
        if name in ("GETOBJ", "GETOBJREF"):
            self._getobj(ins)
            return
        if name == "LOADOBJ":
            off = _s16(ins.w_arg)
            self.obj_reg = self._slot_atom(off)
            self.consumed_temps.add(off)
            if not self.is_named_here(off):
                self.consumed_temps.discard(off)
                self.temps[off] = Atom("null", "null", 2)
            return
        if name == "STOREOBJ":
            src = self.obj_reg or (self.value_reg
                                   if not self.value_reg.is_ptr else None)
            dest = _s16(ins.w_arg)
            stored = src or Atom("raw", "<?objreg>")
            #: The pre-pass counts a factory literal stored this way as a
            #: construction of the slot; the bind has to say so too, or
            #: `_reused_object_slot` is never asked about it.
            prev = next((self.instrs[j] for j in range(self.k - 1,
                                                       max(self.k - 3, -1), -1)
                         if self.instrs[j].name != "SUSPEND"), None)
            from_factory = _is_string_factory(
                getattr(getattr(prev, "func_ref", None), "name", "") or "")
            self._bind(dest, stored, constructed=from_factory)
            # A call's returned handle has an identity, so re-folding the call
            # makes a SECOND object rather than re-reading the first. Cap its
            # fold at one (#20).
            if (stored.kind == "call" and stored.text in self.call_sites
                    and dest in self.temp_bound):
                self.object_binds.add((dest, self.temp_bound[dest][0]))
            self.obj_reg = None
            self.value_reg = Atom("raw", "<?reg>")
            self.pending_value_call = None
            # STOREOBJ consumes the object register, not the evaluation
            # stack. Outer call arguments may remain below this result.
            return

        # ---- calls / allocation / cleanup --------------------------------
        if name in ("CALL", "CALLSYS", "CALLBND", "CALLINTF", "Thiscall1"):
            self._call(ins)
            return
        if name == "CallPtr":
            self._call_ptr(ins)
            return
        if name == "ALLOC":
            self._alloc(ins)
            return
        if name == "FREE":
            off = _s16(ins.w_arg)
            # The handle is dead once freed, so a later unbound read of this
            # slot is null again -- drop it from the out-filled set (#32).
            getattr(self, "out_filled", set()).discard(off)
            value = self.temps.pop(off, None)
            if value is not None and value.kind == "call" and off not in self.consumed_temps:
                self._stmt(f"{value.text};")
            self.consumed_temps.discard(off)
            # **FREE ends the handle's life, so the slot holds `null` until the
            # next write.** For an UNNAMED slot, binding null folds a later
            # straight-line read to null -- the compiler's idiom for passing a
            # null handle with no `ClrVPtr`.
            #
            # For a NAMED slot, nulling unconditionally is NOT safe: the
            # behavioural round-trip proved it (`handles()` throws a runtime
            # null), because a slot can be FREE'd while its object lives on
            # through another handle, or the slot is reused. So the named case
            # is restricted to the one pattern that is unambiguous and has
            # nothing reading the slot afterwards: `FREE v ; LOADOBJ v` is
            # `return null`, which otherwise came out `return local_4` for a
            # loop-carried handle the web analysis calls a variable (#26, shape
            # 1). The broader named straight-line and loop-carried cases
            # (shapes 2 and 3) need flow analysis and are left as the
            # reporter's documented direction.
            nxt = next((self.instrs[j]
                        for j in range(self.k + 1, len(self.instrs))
                        if self.instrs[j].name != "SUSPEND"), None)
            returns_null = (nxt is not None and nxt.name == "LOADOBJ"
                            and _s16(nxt.w_arg) == off)
            if not self.is_named_here(off) or returns_null:
                self.temps[off] = Atom("null", "null", 2)
                self.temp_bound.pop(off, None)
            return                       # end of a temp lifetime: no source
        if name in ("RefCpyV", "REFCPY"):
            self._refcpy(ins)
            return
        if name == "Cast":
            #: **A call still waiting in the value register has RUN**, and a
            #: `Cast` takes its own operand off the STACK -- so the register's
            #: pending call is unrelated to it and was simply dropped.
            #: `CpyVtoR4`'s handler has flushed for this reason since the
            #: value-register work, with the comment "preserve its side
            #: effect before the register is reused"; this is the same rule
            #: at the branch that did not have it.
            #:
            #: Manamon 1's `coin::act` is the instance: it moves the coin,
            #: calls `pool.update_sound_2d(slot, x, y)` without reading the
            #: result, and then casts its owner -- so a coin's 2D position
            #: was never updated as it moved.
            self._flush_pending_call()
            # Cast's operand is the target handle type (`sword@`); the result
            # is always a handle, so write it as one.
            t = (ins.type_ref.format_name() + "@") if ins.type_ref else f"type#{ins.dw_arg}"
            src = self.stack.pop() if self.stack else Atom("raw", "<?>")
            self.value_reg = Atom("call", f"cast<{t}>({self._deref(src).text})")
            return
        if name == "TYPEID":
            t = ins.data_type.format() if ins.data_type else str(ins.dw_arg)
            self.stack.append(Atom("typeid", t, 1, data_type=ins.data_type))
            return
        if name == "FuncPtr":
            fr = ins.func_ref
            name = ((fr.namespace_ + "::" if fr.namespace_ else "") + fr.name) if fr else "<?fn>"
            self.stack.append(Atom("const", f"@{name}", 2))
            return
        if name == "RET":
            if self.returns_value:
                # **Only the branch that actually returns the value register
                # may discard the pending call**, because only there is the
                # call already written -- inside the `return`. Discarding it
                # unconditionally loses a *different*, unrelated call that
                # merely happened to be the last one to touch that register:
                # `character::find_target` ends
                # `CALLINTF set_target_x ; LOADOBJ 8 ; RET`, returns the
                # OBJECT register, and lost the setter entirely, leaving the
                # arm it sat in empty. Same shape in `create_character`,
                # which ends `CALL create_person ; LOADOBJ 1 ; RET`.
                returned_the_register = False
                if _needs_out_ref(self.fn.return_type):
                    if self.return_slot in self.temps:
                        self._stmt(f"return {self.temps[self.return_slot].text};")
                elif self.fn.return_type.obj_type is not None and self.obj_reg is not None:
                    self._stmt(f"return {self.obj_reg.text};")
                elif self.value_reg.kind != "raw" and not self.value_reg.is_ptr:
                    value = self._normalize_arg(self.value_reg, self.fn.return_type)
                    self._stmt(f"return {value.text};")
                    returned_the_register = True
                elif 0 in self.temps:
                    # value was copy-constructed into the hidden return slot
                    self._stmt(f"return {self.temps[0].text};")
                if returned_the_register:
                    self.pending_value_call = None
                else:
                    self._flush_pending_call()
            else:
                self._flush_pending_call()
            self.stack.clear()
            return

        self._stmt(f"// {name} (unhandled)")

    # -- helpers ------------------------------------------------------------

    def _as_signed(self, a: Atom, off: int, opcode: str) -> Atom:
        """A signed comparison against a negative number, through a slot the
        recovery had to declare unsigned.

        One slot serves several source locals, so a slot may carry a `uint`
        loop counter *and* a signed index, and only one of them can be the
        declaration. The engine was asked rather than assumed:

            uint b = 5;  b > -1   is FALSE
            int  s = 5;  s > -1   is TRUE

        -- the signed literal converts to unsigned, and BGT says so with
        `Implicit conversion changed sign of value`. So declaring the slot
        unsigned turns a guard that passes into one that never can, and the
        warning stops an unattended compile at its modal dialog as well.

        `cs`'s server is the instance, in ground-truth code:
        `int b = get_base_index(map); if (b > -1)` shares slot 2 with the
        `uint i` of the loop above it, so **the vault dispenser report could
        never run**. `CMPIi` has a `CMPIu` spelling, which is what makes it
        authoritative about signedness -- the compiler had to choose.

        **The cast is the COMPARISON's width, never the slot's own signed
        sibling**, and the engine is what settled that. A `uint8` slot holds
        its value zero-extended in four bytes, so `CMPIi` sees 0..255 -- but
        `int8(200)` is -56, so an `int8` cast would answer the opposite:

            uint8 c = 200;   c > -1   is FALSE   (the recovery's defect)
            int8(c) > -1              is FALSE   (a cast that is width-matched)
            int(c)  > -1              is TRUE    (what the original computes)

        The narrow-sibling mapping was written first and is wrong for exactly
        the values that reach the top bit.

        Emitted only where the two disagree, and only for a NEGATIVE
        immediate, which is the shape measured. A signed comparison against a
        positive constant reads the same either way, and the two-slot `CMPi`
        form is the same question with no literal to key on: recorded, not
        done.
        """
        #: A debug build names the source's own local and hoists ONE
        #: declaration per name, so a name declared `uint` in some scope is
        #: `uint` in the output whatever value momentarily occupies the slot
        #: -- which is what the two narrowings below read, and here they are
        #: both wrong. 111tk's server reuses one slot for `uint i_2` and the
        #: `int` of `get_player_index`, so `i_2 = get_player_index(...)`
        #: retypes the slot `int` an instruction before `if (i_2 > -1)`, and
        #: the slot is still DECLARED `uint`. Keyed on the name, the cast is
        #: emitted; release builds carry no variable list, so the set is empty
        #: and the measured release-build narrowings stand.
        #: Empty on a release build (no variable list) and absent for an
        #: `fd` built in isolation, and either way the name check is skipped
        #: so the measured release-build narrowings below decide alone.
        unsigned_names = getattr(self, "_unsigned_decl_names", None)
        if not unsigned_names or self.name_of(off) not in unsigned_names:
            #: A value whose own type is already signed needs nothing: the
            #: slot is declared `uint` for another local's sake, and what is
            #: in it here is, say, `array<T>::find`'s `int`. Without this the
            #: cast is emitted around it -- harmless, and noise.
            if a.data_type is not None and not a.data_type.obj_type:
                own = a.data_type.format()
                if own.startswith("int"):
                    return a
            dt = self.var_types.get(off)
            if dt is None or dt.obj_type or not dt.format().startswith("uint"):
                return a
        signed = "int64" if opcode.endswith("64") else "int"
        return Atom(a.kind, "%s(%s)" % (signed, a.text), a.dw_size,
                    data_type=DataType(token_type=NUMERIC_TYPES[
                        "i64" if opcode.endswith("64") else "i"]),
                    offset=a.offset, origin=a.origin)

    def _compared(self, off: int) -> Atom:
        """A slot's value as read by a comparison -- which USES it.

        A call result held in a temp and then compared is consumed by the
        condition. Unmarked, the FREE that ends the temp's life emitted the call
        again as a statement, so `if (get_sound_default_pack() is null)` came
        out preceded by a second, standalone `get_sound_default_pack();`.
        """
        if off in self.temps:
            self.consumed_temps.add(off)
        return self._slot_atom(off)

    def _slot_atom(self, off: int) -> Atom:
        """Value of a frame slot: temp alias if bound, else the variable.

        A value *pushed from a slot* reads through here, and this used to fold
        unconditionally -- promoting these to variables once cost 400
        diagnostics against 93, from declarations landing in the wrong scope.
        The duplication it would have caught was measured instead and left.

        It is not only duplication. `dynamic_menu::add_item_extended` keeps
        `item_list.length()` in a local **before** resizing, and folding that
        call into its four later reads re-evaluates it *after* the resize:

            int new_index = item_list.length();      // the source
            item_list.resize(new_index + 1);
            item_list[new_index].option = filename;

            item_list.resize(item_list.length() + 1);          // folded
            item_list[item_list.length()].option = arg0;       // out of bounds

        That compiles, and Crazy Party's recovered menu dies on the first item
        with `A runtime error occurred.` -- so this is a wrong *program*, not
        only a duplicated call.

        **Routing every non-repeatable read through `_read_temp` was tried and
        is wrong**, and the number that says so is not the diagnostic count:
        Super Egg Hunt went from **0 residual gotos to 182**, and from 0
        compiler errors to 187, while still verifying its split. `_read_temp`
        promotes the slot to a variable, and a loop condition the structurer
        could read as an expression becomes a statement before a jump, so the
        loop stops being a loop. The fold is load-bearing for structuring.

        `_stale_fold` is the distinction those two cases turn on, and it is
        the one the bug is actually about: whether anything has *run* between
        the value being computed and this read.
        """
        if off in self.temps:
            if self._stale_fold(off):
                return self._promote_temp(off)
            bound = self.temp_bound.get(off)
            if bound is not None and not _is_repeatable(self.temps[off]):
                # Counted, not acted on: a call folded into two reads runs
                # twice, and the only place to fix that is before the first
                # read. `_body` re-simulates with these marked.
                #
                # **Only a fold with a statement between it and the bind**,
                # and that is what lets the threshold be two. Several folds
                # inside ONE expression are the case the fold exists for --
                # a loop condition the structurer can read as an expression
                # -- and promoting those is what took Super Egg Hunt from 0
                # residual gotos to 182. Once a statement has run there is no
                # expression left to preserve and the duplication is the
                # whole of what is there.
                #
                # Paladin's `add_event` is the shape this was blind to. The
                # value is a BARE call, so there is no receiver for
                # `_stale_fold` to be invalidated through, and the source
                # kept it in a local precisely because the statement in
                # between makes it unaskable twice:
                #
                #     int gslot = get_global_slot(old);
                #     global_interacts.remove_at(gslot);
                #     slot = arg0.add_event(..., gslot);
                #
                # Folded into both reads, the second `get_global_slot(old)`
                # searched a list the line above had just removed `old` from
                # and returned -1, so the replacement event was given the
                # wrong global slot.
                key = (off, bound[0])
                self.fold_reads[key] = self.fold_reads.get(key, 0) + 1
            self.consumed_temps.add(off)
            return self.temps[off]
        return self.var_atom(off)

    def _value_origin(self, a: "Atom") -> tuple[int, int]:
        """When this value was COMPUTED, which a copy of it must not reset.

        A folded temp copied into another slot carries its text and was given
        a fresh bind position, so everything that ran between the two became
        invisible to `_stale_fold`. `cs`'s `file_get_contents` is that
        defect, and the four lines of its source are in the bytecode in the
        right order the whole time:

            PSF 2 ; CALLSYS file::read       ; 25  -- the value
            PSF 4 ; PSF 2 ; opAssign         ; 33  -- string r = f.read();
            PshVPtr ; CALLSYS file::close    ; 39  -- f.close();
            PSF 0 ; PSF 4 ; opAssign         ; 43  -- return r;

        Asked at the `RET`, the bind was 43 and the close ran at 39, so
        nothing had run since the bind and the read folded past the close --
        a closed file reads empty, so that server's every load read nothing.

        **Only a value that really is a CALL carries its origin**, and
        `a.kind == "call"` is not that test: that kind is what any computed
        expression gets, `(registered ? 1 : 0)` and `(count - 6)` among
        them. Gated on the kind alone this reached every bool merge in the
        corpus, and Super Egg Hunt's `reward` came out with `if (registered)`
        as three statements and a `for` header as a `while (true)` -- 151
        lines of slot traffic for a question that cannot apply to a value
        nothing ran to get. `call_sites` is the record of every call this
        body rendered; `invocations`, which `_lost_calls` reads, holds only
        the IMPURE ones, and purity has nothing to do with when a value ran.
        """
        here = (self._pos(), self.stmt_count)
        #: An origin already on the atom wins outright -- that is the whole
        #: inheritance, and the gate below decides only whether to STAMP a
        #: value that has none. Asking the gate first threw away an origin a
        #: conversion had carried: `int(stn(local_16))` is not itself a call
        #: site, so a copy of it reset the position the `stn` ran at.
        if a.origin is not None:
            return a.origin
        if a.kind != "call" or a.text not in self.call_sites:
            return here
        a.origin = here
        return here

    def _stale_fold(self, off: int) -> bool:
        """Would folding this temp here re-evaluate it after something ran?

        A fold writes the temp's expression at the read instead of where the
        value was computed, so it is faithful only while those are the same
        moment. They stop being the same moment as soon as a statement is
        emitted in between -- and a value built out of a call can be a
        different value by then, which is how `item_list.length()` came to be
        read after the `resize` that changed it.

        A repeatable value -- a constant, a plain variable, `this` -- is the
        same at both moments by definition, so it still folds.

        "Something ran" is still too broad, and the measurement says so:
        taking it literally cost Super Egg Hunt 46 residual gotos against 0,
        because a value computed before a loop body and read at the latch had
        statements in between and had not changed. So what is required is that
        something ran **that touched what this value reads** -- an intervening
        statement naming the call's own receiver. `item_list.length()` is
        invalidated by `item_list.resize(...)` and by nothing else in that
        function, which is exactly the dependency the source expressed by
        keeping the result in a local.
        """
        value = self.temps[off]
        if off <= 0:
            return False
        bound = self.temp_bound.get(off)
        if bound is None:
            return False
        #: **Where the value RAN, which is not always where this slot was
        #: stored.** A copy carries the text, so a value computed at 25 and
        #: copied into this slot at 43 has run everything in between -- and
        #: asked at the store, `cs`'s `file_get_contents` could not see the
        #: `close()` at 39 and read a closed file.
        #:
        #: It is used for the invalidation window ONLY. `_conditionally_bound`
        #: asks whether the STORE is skipped on another path, and
        #: `duplicate_binds` and `_promote_temp` are keyed on the store's own
        #: position, so those keep `bound`: answering them with the earlier
        #: position made Paladin's `other_stuff` see two unconditional stores
        #: as conditional and collapsed a `||` chain into a dead guard.
        ran = value.origin or bound
        if (off, bound[0]) in self.duplicate_binds:
            # A previous pass folded this exact value into more than one read.
            # It is a call, so each fold *runs* it again: Paladin's `file_menu`
            # came out running its menu four times --
            # `if (menu.run_extended(...) == -1)`, then twice more in the next
            # condition, then once in the return -- where the source ran it
            # once and kept the result. The menu reappeared after every
            # selection, which is what that looks like from the inside.
            return True
        declarable = (value.data_type or self.var_types.get(off)) is not None
        # **Only a REPEATABLE value**, which is a constant, a plain variable,
        # `this` or a bare property read. Promoting a *computed* value the
        # same way is a different question (duplication, not a dead branch)
        # and far too broad: on Paladin it emitted a hold for binds the source
        # never held at all, `__nvgt_hold_7_116 = __nvgt_out_7_215;` among
        # them, and took 0 compiler errors to 16.
        #
        # This said "only a constant" until a parameter copy proved the line
        # was in the wrong place. `dynamic_menu::run_extended` opens with
        # `bool initial = auto_speak_first;` and clears it at five sites once
        # the first item has been announced. A parameter is repeatable, so the
        # fold took it before this test could run, every read became `arg3`
        # -- which never changes -- and all five `initial = false;` stores
        # went with it. The block then re-armed `speak_item` on every
        # iteration: arrow to an item, stop, and the menu says its name again
        # and again, forever. It is the same defect as `|| true` and
        # `if (false)`, and what decides it is whether the slot is written
        # again on another path, not what kind of value it happened to start
        # with.
        if declarable and self._conditionally_bound(bound[0], off):
            # Computed on one path and read past the join: the read is
            # reachable without that path, so folding is wrong whatever the
            # value is -- a constant most of all. This is how
            # `dynamic_menu::run_extended` came out with
            # `if (key_pressed(KEY_UP) || key_pressed(KEY_I) || true)`: the
            # joystick term is a slot set to false inside a branch, folded
            # into a read after it. The menu's arrow keys did nothing,
            # because that arm is always taken.
            return True
        # **Which slots does this value READ, and has one been written
        # since?** That question has nothing to do with whether the value
        # is repeatable, and it used to be asked only of values that were
        # -- so an expression BUILT OUT OF a reassigned slot was never
        # asked at all. A cast is kind `call`, so it fell through to the
        # receiver test, and `_CALL_RECEIVER` finds no `name.method(` in
        # `double(local_3)`.
        #
        # Paladin's `get_percent_of_range` is the cost. Its source is one
        # expression --
        #
        #     int((double)a0 - (double)(a0 - a1) * ((double)a2 / 100.0))
        #
        # -- and the compiler parks each operand in slot 3 in turn,
        # converting each to double as it goes. All three `double(local_3)`
        # temps outlived the next write to slot 3, so all three rendered
        # the same name and the recovery computed `a0 - a0 * (a0 / 100)`,
        # with `a1` and `a2` gone. All three of its callers scale something
        # by the player's level, so the scaling stopped above level 1.
        #
        # **A computed value is only asked once a statement has run**, the
        # guard the non-repeatable path below already carries: within one
        # statement the bind and the read are the same moment. Asked
        # without it, a loop condition built out of the loop variable --
        # `(local_4 < local_2)`, with the latch writing `local_4` -- is
        # "stale" too, gets promoted to a statement before a jump, and
        # stops being a loop condition: Egg Hunt 0 residual gotos -> 2, and
        # a Paladin body given up on.
        if _is_repeatable(value) or ran[1] != self.stmt_count:
            slot_of = {n: s for s, n in self.var_names.items()}
            if value.kind == "var":
                names = {value.text.lstrip("@")}
            else:
                names = set(_IDENT.findall(_mask_strings(value.text)))
            #: **A behaviour write always counts for a value that IS a
            #: slot.** An object slot is filled by a constructor through a
            #: pushed address, so `behaviour_writes` is the only record of
            #: it -- and a string copied out of one keeps that slot's NAME,
            #: which is exactly the value that goes stale when the slot is
            #: rebuilt (`skill::will_fail`, where `if (reason != "")` became
            #: `if (local_3 != local_3)`).
            #:
            #: For a COMPUTED value it counts where the slot is NAMED, and
            #: both halves of that are measured. Counting every slot is much
            #: too broad: every string literal in a body is constructed into
            #: a scratch slot, so `(arg1 + local_1)` -- which merely mentions
            #: one -- stopped folding, and Paladin's `map::deserialize`
            #: gained 56 lines of literals pushed into slots for no
            #: correctness at all. Counting none of them is the defect below.
            if value.kind == "var":
                behaviour = self.behaviour_writes
            else:
                #: ...and for a COMPUTED value, only a behaviour write into
                #: a NAMED slot. The 56 lines that measurement rejected were
                #: every string literal's scratch slot, and those are
                #: unnamed temps. A named slot is one the source declared,
                #: and a value whose text reads it goes stale when it is
                #: rebuilt: `cs`'s `load_bases` passed a base's three
                #: coordinates as its health value, because `local_16` had
                #: been rewritten five times by the call. This is the
                #: narrowing this file prescribed twice and nobody tried.
                behaviour = {slot: writes
                             for slot, writes in self.behaviour_writes.items()
                             if self.is_named(slot)}
            if any(any(ran[0] < write <= self._pos()
                       for write in (tuple(self.slot_writes.get(slot_of[name], ()))
                                     + tuple(behaviour.get(slot_of[name], ()))))
                   for name in names if name in slot_of):
                # A repeatable value answers True whatever its type, which
                # is what this did before it was hoisted. A computed one
                # answers `declarable`, because the only thing to do with a
                # stale fold is promote the slot, and a slot with no type
                # cannot be declared -- an undeclared name does not compile
                # at all, where a duplicated expression does.
                return True if _is_repeatable(value) else declarable
        if _is_repeatable(value):
            # **...but a plain VARIABLE is only repeatable while it still
            # holds the same value.** `_is_repeatable` says a variable can be
            # written at several reads because reading it again costs nothing
            # and yields the same thing -- which stops being true the moment
            # something assigns it in between.
            #
            # Paladin's `get_percent` is the whole bug in six instructions:
            #
            #     SetV8 v4, 0.0        local_4 = 0.0
            #     v2 = v4 ; v2 = arg1 ; DIVd v4, v2
            #                          local_4 = arg1 / arg0
            #     v2 = v4              <- the temp captures the RATIO
            #     SetV8 v4, 100.0      local_4 = 100.0
            #     MULd  v4, v2         100.0 * <the ratio>
            #
            # The temp holds the plain variable `local_4`, so the fold was
            # taken and the read wrote `local_4` -- by which time it was
            # 100.0. The recovered function computed `100.0 * 100.0`, and
            # pressing G in a battle to hear the enemy's health said
            # **10000 percent**. Every percentage in the game was that.
            # **...and an expression BUILT OUT OF a variable is no more
            # repeatable than that variable is.** This asked whether the
            # whole value *was* one variable, which a property read through
            # it is not: `arg0.interacts[local_2].mode` is kind `prop` with
            # no call in its text, so it satisfies both halves of
            # `_is_repeatable` while depending on a slot that gets
            # reassigned.
            #
            # Paladin's `add_event` is the whole bug in five lines. Replacing
            # an event has to keep the old interact's mode *before* removing
            # it, because afterwards there is nothing left to read it from:
            #
            #     int mode = arg0.interacts[slot].mode;   // slot 12
            #     arg0.interacts.remove_at(slot);
            #     slot = arg0.add_event(..., gslot);      // slot 2 rewritten
            #     global_interacts[slot].set_mode(mode);
            #
            # Folded, that last line read `arg0.interacts[local_2].mode` with
            # `local_2` now holding the *new* event's index and the element
            # it named already removed. Loading a save runs `init_events`,
            # so every save that had ever replaced an event died there.
            # (the slot-write test is hoisted above, because it is the same
            # question for a computed value.)
            # **...and a MEMBER read goes stale through a call on its own
            # object, which no slot write can show.** The test above asks
            # which of the frame's slots the expression reads; `level` reads
            # none, so a snapshot of a member folded straight through
            # whatever ran in between.
            #
            # Paladin's `calculate_experience` is four of them:
            #
            #     int old_level = level;          LoadThisR ; RDR4 2 ; CpyVtoV4 N 2
            #     int old_strength = strength;    ...three more like it
            #     while (...) gain_level();
            #     if (old_level == level) return; // nothing to report
            #     "...Strength has increased by " + (strength - old_strength)
            #
            # Folded, every snapshot was re-read *after* the loop, so the
            # guard became `if (level == level)` -- always true -- and the
            # message said `+0` to everything. A level-up was therefore
            # silent, which is what "the math is very broken" looked like
            # from inside the game.
            #
            # `this` is the receiver for a bare member, and deliberately so:
            # a method can change any field, so any call on the object
            # invalidates the snapshot. That is only broad-sounding --
            # `bound[1] == self.stmt_count` has already excluded every read
            # that happens at the moment of the bind, which is what an
            # ordinary expression temporary is. What is left is a value the
            # compiler parked in a slot and read later, and the compiler does
            # that where the source declared a local.
            if value.kind == "prop" and ran[1] != self.stmt_count:
                owner = _prop_receiver(value.text)
                #: **...and an assignment to the member ITSELF**, which the
                #: receiver test cannot see when the member is written bare.
                #: `_prop_receiver` gives `this` for a bare member -- a
                #: method call on the object can change any field -- and
                #: `curseur += arg0;` names no `this` at all, so a snapshot
                #: of `curseur` survived the statement that moved it.
                #:
                #: Crazy Party's `CodexOmbre::moveCurseur` is the shape, and
                #: six more of its classes have it:
                #:
                #:     int old = curseur;
                #:     curseur += arg0;
                #:     if (curseur < 0) curseur = 0;
                #:     else if (curseur >= liste.length()) curseur = ...;
                #:     if (curseur != old) joueSon("item", ...);
                #:
                #: -- the cursor sound, played only when the clamp did not
                #: eat the move. Folded, that guard is `curseur != curseur`,
                #: always false, so **arrowing through those menus made no
                #: sound at all**. `audio_form`'s type-to-search is worse,
                #: because it snapshots the position for two guards: the
                #: `==` one always fires, so the wrap-around search
                #: overwrites a successful find with the first match from
                #: the top, and the `!=` one never fires, so the item found
                #: is never spoken.
                #:
                #: If you assign to X, a snapshot of X is stale, which is
                #: about as narrow as a fold rule gets -- `_mutates` wants
                #: an assignment or an increment to that exact path.
                if any(_mutates(text, owner) or _mutates(text, value.text)
                       for text in self.stmt_texts[ran[1]:]):
                    return declarable
                #: EXPERIMENT: ...and through ANY call, the way a global's
                #: does. What moves the object may be a method on something
                #: ELSE that holds a handle to it, which no receiver test can
                #: see.
                for text in self.stmt_texts[ran[1]:]:
                    if _ANY_CALL.search(_mask_strings(text)):
                        return declarable
            # **...and so does a GLOBAL, which has no receiver at all.**
            # `pause_menu` keeps `current_bgm` across the menu music and
            # restores it on the way out; folded, the restore read the
            # global `change_music` had just overwritten. See
            # `_stale_global`.
            if self._stale_global(value, ran):
                return declarable
            return False
        masked = _mask_strings(value.text)
        receivers = [m.group(1) for m in _CALL_RECEIVER.finditer(masked)]
        # **...and what the value INDEXES, which has no receiver syntax.**
        # Paladin's `assign_song` keeps the song before removing it, because
        # afterwards the index names a different element:
        #
        #     int index = recorder.rand(0, songlist.length() - 1);
        #     string song = songlist[index];
        #     songlist.remove_at(index);
        #     return song;
        #
        # `songlist[index]` is a call -- `opIndex` -- so it is not
        # repeatable and reaches this test, and then `_CALL_RECEIVER` finds
        # nothing, because a subscript is not a `.name(`. Folded into the
        # return, the read happened AFTER `remove_at` and the function
        # returned the next song rather than the one it had just taken out
        # of the list. Those eight entries are the speaker songs.
        receivers += [m.group(1) for m in _INDEX_BASE.finditer(masked)]
        #: A call whose return value nothing consumes is parked in
        #: `pending_value_call` and not written out until later, and the
        #: flush does not touch `stmt_count` -- so between the call and
        #: the flush it is invisible to the guard below, which is how
        #: `cs`'s `get_file_size` came to close its file BEFORE reading
        #: it: `bool file::close() const` returns a bool nobody reads.
        #:
        #: It is admitted through that guard ONLY when it demonstrably
        #: touches a receiver of this value. Counting it as "something
        #: ran" in general was measured twice and rejected twice --
        #: Paladin lost 1 body and 20 calls one way, 2 bodies and 156
        #: calls the other -- because the guard it bypasses is
        #: load-bearing: within one statement the bind and the read are
        #: the same moment.
        pending = []
        if (self.pending_value_call is not None
                and self.pending_value_call_pos > ran[0]):
            pending = ["%s;" % self.pending_value_call]
        #: ...and the ones already flushed, which are statements in the
        #: output and were invisible here for the same reason: the flush
        #: does not advance the counter the guard below reads. Taken by
        #: POSITION, between where this value ran and where it is read.
        pending += [text for pos, text in self.flushed_calls
                    if ran[0] < pos <= self._pos()]
        if self._reorders_side_effects(value, ran):
            return declarable
        if ran[1] == self.stmt_count and not any(
                _mutates(text, receiver)
                for text in pending for receiver in receivers):
            return False        # nothing has run since: the same moment
        # **A GLOBAL is asked about whether or not it also has a receiver**,
        # and this used to be asked only where there was none -- which left
        # the commonest shape a global takes in these games unreached, since
        # a global object is almost always read through a method on it. A
        # global the value names is invalidated by any call at all (see
        # `_stale_global`), and that answer does not become less true because
        # the global happens to be the receiver of the call producing the
        # value. `waiting`'s `int old = int(default_volume);` has no receiver
        # and was caught; `good_thus_far`'s
        # `int old = int(music.get_volume());` has one and was not.
        #
        # What that cost is a music bug in the two Paladin scenes that duck
        # the soundtrack for dialogue:
        #
        #     int old = int(music.get_volume());
        #     fade(music, music.get_volume(), -20.0, 250.0, false);
        #     storyline_scroll(...);                    // the scene
        #     fade(music, music.get_volume(), double(old), 250.0, false);
        #
        # Folded, that last argument re-read the volume the first `fade` had
        # just taken down, so the restore was a fade from -20 dB to -20 dB
        # and the music stayed ducked until the next track change, where
        # `change_music` applies `default_volume` itself. The receiver test
        # cannot see it even in principle: the intervening `fade` changes
        # `music`'s volume through a handle ALIAS of it (`local_5`), so no
        # statement names `music` at all.
        #
        # `battle` is the same rule over `music.get_position()`, snapshotted
        # before the battle music and read after it to resume the map's
        # track where it left off -- folded, it resumed from wherever the
        # battle music had reached. And `rec_timer::real_elapsed` is the
        # same rule reaching a different defect: the value is a
        # `dictionary::get` on `recorder.system_data`, so folding it moved
        # the call PAST the `int(stored)` that reads its own out argument,
        # and the recovered function converted the slot before the call
        # filled it.
        if self._stale_global(value, ran):
            return declarable
        if not receivers:
            # A bare call's result can still go stale through engine state
            # -- `reserve_slot()` hands out a different slot each time --
            # but that is the duplication case, measured by
            # `bgt libcheck` and not guessed at here.
            return False
        if not any(_mutates(text, receiver)
                   for text in list(self.stmt_texts[ran[1]:]) + pending
                   for receiver in receivers):
            return False
        return declarable

    def _stale_global(self, value: Atom, bound) -> bool:
        """Has a global this value reads been written since it was bound?

        `_stale_fold` asks which of the frame's SLOTS an expression
        reads, and a global is not one of them: `slot_writes` cannot see
        it, and `_CALL_RECEIVER` finds nothing in `current_bgm` or
        `int(default_volume)` to be invalidated through. So a snapshot of
        a global folded straight across whatever ran in between, which is
        the member-snapshot bug one scope out and takes the same
        argument: a method can change any field of its object, so `this`
        is a bare member's receiver -- and any function can write any
        global, so a call is a global's.

        Two reported Paladin bugs, one cause. `pause_menu` keeps
        `current_bgm` before `change_music(\"the_menu\", ...)` and
        restores it on the way out, and `change_music` ends
        `current_bgm = arg0;` -- so folded, the restore read the global
        after the menu music had already overwritten it, and leaving the
        pause menu re-applied the menu music. And `waiting` keeps
        `int(default_volume)` before the page up/down keys adjust it:

            int old = int(default_volume);
            if (recorder.pressed(KEY_NEXT))  default_volume -= 2;
            if (recorder.pressed(KEY_PRIOR)) default_volume += 2;
            if (default_volume != old) { ...clamp...;
                                         music.set_volume(default_volume); }

        Folded, that guard became
        `default_volume != double(int(default_volume))` -- always false,
        the steps being whole numbers -- so the volume keys moved the
        global and never reached the sound. The volume did not change
        live, and the clamp that keeps it inside -24..-4 never ran
        either. Both compile, both run, and neither shows in any count.
        """
        if bound[1] == self.stmt_count:
            return False        # nothing has run since: the same moment
        masked = _mask_strings(value.text)
        names = [n for n in set(_IDENT.findall(masked))
                 if n in self.global_types]
        if not names:
            return False
        for text in self.stmt_texts[bound[1]:]:
            clean = _mask_strings(text)
            if _ANY_CALL.search(clean):
                return True
            if any(_mutates(clean, name) for name in names):
                return True
        return False

    def _diamond_bind(self, bind_pos: int, off: int, now: int) -> bool:
        """Is the value at `bind_pos` one arm of an if/else over slot `off`?

        Both arms assign, so the read after the join has two possible
        sources and neither may be folded into it. The arm that comes second
        in the bytecode is the one a linear walk keeps, which is why
        Paladin's `create_room` rendered `add_clock(26, 6, -2, -2)` -- the
        else arm's coordinates -- with both arms of the `if` left empty.

        **A short-circuit merge slot is never one of these**, however much
        it looks like one: `(a && b)` is two assignments to one slot on
        mutually exclusive paths and a read after the join, which is the
        diamond shape exactly. Promoting it makes each operand's
        computation an unconditional statement, so every term is overwritten
        before the `if` reads it -- `(local_13.x < 4) && (local_13.y >= 6)`
        came out as `(local_6 < 4) && (local_6 != 0)`, reading one slot
        twice. That is the `use_screen_reader` defect this file already
        records, reached from a new direction.
        """
        if off in self.short_circuit_slots:
            return False
        for jump, join in self.jmp_spans:
            if not (bind_pos < join <= now):
                continue
            index = self.pos_of.get(jump)
            if index is None or index + 1 >= len(self.instrs):
                continue
            arm = self.instrs[index + 1].pos          # start of the second arm
            if not (arm <= bind_pos):
                continue
            # Some conditional jump has to enter that second arm, and the
            # first arm -- between it and the `JMP` -- has to write this slot.
            for branch, target in self.cond_spans:
                if target != arm or branch >= jump:
                    continue
                if any(branch < write < jump
                       for write in self.slot_writes.get(off, ())):
                    return True
        return False

    def _conditionally_bound(self, bind_pos: int, off: int | None = None) -> bool:
        """Was a value computed at `bind_pos` computed on only one path,
        relative to where the simulation is reading it now?

        The simulation walks the bytecode linearly, so a store inside a branch
        and a read after the join look like one straight line. They are not:
        if a forward conditional jump starts before the store and lands after
        it but at or before this read, then the store is skipped on the other
        path while the read happens either way.
        """
        #: **A merge's OPERAND slot is never one of these.** `(a && b)` is
        #: two stores to one slot on mutually exclusive paths and a read
        #: after the join, which is this shape exactly -- and promoting one
        #: makes each term an unconditional statement, after which the
        #: condition reads whichever ran last. `_diamond_bind` has carried
        #: that argument since the borrowed-handle work; this is the same
        #: argument in the half that fires first, and Paladin's gift
        #: eligibility and its save loader's difficulty guard are what it
        #: costs: `if ((local_7 != 0) && (local_7 != 0))`.
        #:
        #: **Destinations are deliberately not exempt.** A destination may be
        #: a source variable the compiler reused -- Psycho Strike's
        #: `find_likely_request` keeps `int local_1 = -1;` in the slot its
        #: `||` stores into, and exempting it folded the conditional stores
        #: away and returned `(arg0.bordum >= 100) || false`.
        if off is not None and off in self.merge_operands:
            return False
        now = self._pos()
        if any(branch < bind_pos < join <= now
               for branch, join in self.cond_spans):
            return True
        # **A diamond assigns the same slot on both arms**, and the arm that
        # comes second in the bytecode is skipped by the first arm's
        # *unconditional* jump, not by the conditional one -- which lands at
        # the first store rather than after it. So to a linear walk
        #
        #     if (c) { x = 0; } else { x = 26; } f(x);
        #
        # is just two assignments and a read, and the read folds whichever
        # came last. Paladin's `create_room` emitted both arms empty and
        # `add_clock(26, 6, -2, -2)` -- the else arm's coordinates -- so
        # every layout_2 cabin put its clock where the other layout's goes,
        # and `create_hallways` lost a pair of door coordinates the same way.
        #
        # What distinguishes it from an ordinary jump over an assignment is
        # the *earlier write to the same slot*: the value this read wants
        # exists on one path and that other write supplies the other, so
        # neither may be folded.
        # The shape has to be matched structurally, not approximated. "Some
        # earlier write to this slot, plus some forward `JMP` that skips the
        # bind" is true inside any loop that contains a `break`, and that
        # looseness cost 8 of BGT's 149 library functions their exact call
        # sequence. What a diamond really looks like is
        #
        #     JNZ -> else ; <then: writes off> ; JMP -> join
        #     else: <... bind_pos ...> ; join: <the read>
        #
        # so the conditional jump must target the instruction *immediately
        # after* that `JMP`, and the then-arm between them must write this
        # very slot.
        if off is not None and self._diamond_bind(bind_pos, off, now):
            return True
        # ...or computed before a loop and read inside it. The read runs once
        # per iteration while the computation ran once, so any assignment the
        # body makes to that slot is what the next iteration sees.
        # `dynamic_menu`'s `bool speak_item = false;` sits before the loop and
        # is set true by every arrow branch inside it; folded, the loop read
        # `if (false)` and the menu never spoke an item. Arrowing moved the
        # position silently, which is indistinguishable from arrowing being
        # broken -- and these are audio games, so it is worse than that.
        return any(bind_pos < head <= now <= back
                   for head, back in self.back_edges)

    def _promote_temp(self, off: int) -> Atom:
        """Hold this value in a local of its own, declared where it was computed.

        **The slot gets one name, not a name per promotion.** A fresh local per
        promotion was tried and is wrong in the opposite direction: a slot
        carrying one source variable then gets two names, and its writes and
        reads come apart. `dynamic_menu`'s joystick edge flag split into
        `__nvgt_hold_20_403 = 0` with the UP arm reading it and the UP arm
        *writing* `__nvgt_hold_20_1152 = 1`, which only the DOWN arm read -- so
        pressing up disarmed down. One slot, one name.

        What keeps that safe is `_stale_fold` promoting **only a constant**: a
        slot carrying several unrelated values in turn, like Paladin's
        `gift::get_gift` slot 7 holding both operands of a short-circuit, is
        never promoted at all and goes on folding each value into its one read.

        The assignment cannot be emitted here -- here is the read, and the
        value has to be computed where the bytecode computed it. It does not
        have to be: events are sorted by bytecode position at the end of the
        simulation rather than kept in append order, so an event carrying the
        bind position lands exactly where that store was.
        """
        value = self.temps[off]
        pos, _ = self.temp_bound[off]
        if (getattr(self, "fold_reads", {}).get((off, pos))
                and value.text in getattr(self, "invocations", {})):
            self.promoted_after_fold.add((off, pos))
        name = self.var_names.setdefault(off, f"local_{off}")
        #: **Already promoted.** This method ends by putting the slot's own
        #: name into `temps[off]`, so a second promotion of the same offset
        #: would emit `local_4 = local_4;` -- at the first one's bind
        #: position, which is how it was found: one `CpyVtoV4 4 3` emitting
        #: three statements. The value is here and the name is its name, so
        #: there is nothing left to assign.
        #:
        #: It takes two reads in different parts of the body to reach, which
        #: is why it only shows once `is_named_here` can answer differently
        #: at two positions of one slot.
        #:
        #: The original's own `arg0 = arg0;` is NOT this and is still
        #: emitted: that one is a real `string::opAssign` in the bytecode,
        #: rendered at its own instruction through the call path.
        if value.kind == "var" and value.text == name:
            return value
        # **The slot's own type wins; the value's is only the fallback.**
        # Overriding with the value's type was tried and is badly wrong: a
        # scratch slot that carries a bool here and an int there then gets
        # declared `bool`, and every numeric use of it becomes an error.
        # Paladin went from compiling cleanly to **377 errors** that way, all
        # of them `Can't implicitly convert from 'int' to 'bool'` on slots the
        # source uses as both.
        self.var_types.setdefault(off, value.data_type)
        known = self.var_types.get(off)
        if (known is not None and known.obj_type is None
                and known.token_type in NUMERIC_TOKENS
                and value.data_type is not None
                and value.data_type.obj_type is None
                and value.data_type.token_type == 67):
            # A bool value promoted into a numerically-typed slot is the mixed
            # bool/int slot this file already models: the slot keeps the
            # numeric type, the store writes 1/0, and reads convert back with
            # `!= 0`. Without the mark the store compiled and the *conditions*
            # did not -- `if (!local_3)`, `local_3 || ...`.
            self.mixed_boolean_slots.add(off)
            #: ...and **honour that here**, because a promotion writes its
            #: own statement. The set's contract is that the store writes
            #: 1/0; `_emit_assign` is the half that already did, and this
            #: half emitted the bool -- `Can't implicitly convert from
            #: 'bool' to 'int'` on The Gate's `load()`, whose `?&out` local
            #: is a bool copied into an `int` slot.
            #:
            #: The position is why this was easy to misplace: the statement
            #: lands at the BIND, pos 103, while the out local it names is
            #: created at pos 248.
            value = Atom("call", f"({value.text} ? 1 : 0)", data_type=known)
        # Hoisted: the store may be inside a branch or a loop while a later
        # read is not, and a declaration inside that block is out of scope.
        self.forced_slots.add(off)
        self.stmt_count += 1
        self.stmt_texts.append("")
        self.events.append(Event("stmt", pos, ("", f"{name} = {value.text};")))
        replacement = Atom("var", name, 1, data_type=known)
        self.temps[off] = replacement
        self.temp_bound[off] = (pos, self.stmt_count)
        self.consumed_temps.add(off)
        return replacement

    def _is_unwritten(self, atom: Atom) -> bool:
        """Whether this argument is a slot the program never wrote.

        BGT exposes its variadic-looking APIs as long signatures of `?&in`
        parameters that all default to null -- `nwengine.call(signature,
        ?&in = null, ...)` -- and the compiler materialises a slot per
        default it fills in. The source passed nothing there and the slot
        holds nothing, so reading it emits a name with no declaration: 1,825
        of SBYW's errors, from one API.
        """
        name = atom.text.lstrip("@")
        off = next((o for o, n in self.var_names.items() if n == name), None)
        return (off is not None and off > 0 and off not in self.declared
                and off not in self.temps and off not in self.parameter_slots)

    def _read_temp(self, off: int) -> Atom:
        """Read a temporary, and make it a variable if that is what it is.

        A slot whose value is read twice is a variable, not a temporary.
        Folding an expression into every read writes -- and runs -- it once
        per read: `sound_pool::play_extended_1d` called `reserve_slot()`
        forty-five times where the source called it once and kept the result,
        and a stripped build with no declaration for the slot turned one
        `enemies_in_range()` call into fourteen, in a 21,000-character
        expression.

        Twice means the SAME value twice: a slot written again between the
        reads is an ordinary reused temporary, and folding each value into its
        one read is both correct and what lets the structurer still see a loop
        condition as an expression rather than a statement before the jump.

        Only where the slot can be *declared*: a name with no type is emitted
        as a bare assignment and the compiler never sees a declaration for it.
        An expression written twice is wrong, but a variable that does not
        exist does not compile at all, so the type decides. Both read paths --
        a value pushed from a slot, and an address dereferenced -- come
        through here, because either one can be the second read.

        **And both have to ask the same question.** The duplication rule
        below was here and `_stale_fold` was not, so an object or string
        temp -- which only ever reaches a read through `_deref` -- got no
        fold-safety test at all, while a scalar read through
        `_slot_atom` got the whole of one. Two places answering one
        question, with one of them stricter: the recurring shape of
        everything in this file.

        Paladin's `assign_song` is what it cost. A copy constructor is a
        value taken NOW, which is the whole reason the source wrote one:

            string song = songlist[index];
            songlist.remove_at(index);
            return song;

        The copy folded into the `return`, so `songlist[index]` ran after
        the `remove_at` and the function handed back whichever song had
        shifted into that position -- and at the last index it read off
        the end of the array. Those eight entries are the speaker songs.
        """
        if self._stale_fold(off):
            return self._promote_temp(off)
        value = self.temps[off]
        known = self.var_types.get(off) or value.data_type
        if known is not None and known.obj_type is not None                 and known.obj_type.name.startswith("$"):
            # An engine-internal type (`$list`, the initialiser-list buffer)
            # has no name source can write, so a slot cannot be declared with
            # it: `$list local_6;` is "Expected expression value".
            known = None
        if (off > 0 and off in self.consumed_temps
                and known is not None and not _is_repeatable(value)):
            self.var_names.setdefault(off, f"local_{off}")
            self.var_types.setdefault(off, known)
            # Its declaration has to be hoisted: the first write may be inside
            # a branch while a later read is not, and a declaration inside the
            # branch is out of scope there.
            self.forced_slots.add(off)
        self.consumed_temps.add(off)
        return value

    def _stored_constant_types(self) -> dict:
        """A constant that is only ever stored, typed by where it is stored.

        `self.var_types` types a slot from the opcodes that *compute* with it,
        which says nothing about a value that is written straight out:

            SetV4 v2, 0x3FC00000           the bits of 1.5f -- width only
            PshGPtr pool ; ADDSi pan_step ; PopRPtr
            WRTV4 v2

        No float opcode touches slot 2, and in Psycho Strike's `main` that
        slot is a bool elsewhere, so `pool.pan_step = 1.5` came out as
        `pool.pan_step = true` -- which the compiler rejects on a `float`, and
        which was the only error in that title that was not its missing
        plugin.

        The destination's *declared* type settles it, and typing the constant
        rather than the slot is what keeps this cheap: declaring the slot
        would make it a variable, and a slot that is a variable is no longer
        folded into its use. Tried that way, `sound_pool::reset` went from
        nine lines identical to BGT's own source to thirty-six lines of slot
        traffic.

        Returns {instruction index: DataType}. A reader that is anything but
        that one write leaves the constant alone, because this answers one
        question and guessing the rest is how a plausible wrong type gets in.
        """
        #: The store that writes a constant through the reference
        #: register, by width. **One and two bytes are in here because a
        #: `uint8` member is written one byte wide**, and leaving them out
        #: left the worst case of this rule unreached: Psycho Strike's
        #: `populate_voice_sets` writes every `voice_set` count with
        #: `SetV1 ; LoadRObjR ; WRTV1`, and slot 1 reads as bool because
        #: one byte is all the evidence there is -- so 25 threes, 28
        #: fours, 24 fives, 21 twos, 19 sixes and 12 eights all rendered
        #: as `true`, which is 1. Every character voice in the game
        #: reduced to one variant of each sound.
        pair = {"SetV1": "WRTV1", "SetV2": "WRTV2",
                "SetV4": "WRTV4", "SetV8": "WRTV8"}
        #: ...and the float reading, which only a four- or eight-byte
        #: store can have.
        widths = {"WRTV4": 81, "WRTV8": 94}            # float, double
        loads = ("ADDSi", "LoadThisR", "LoadRObjR", "LoadVObjR")
        typed = {}
        for index, ins in enumerate(self.instrs):
            if ins.name not in pair:
                continue
            off = _s16(ins.w_arg)
            known = self.var_types.get(off)
            if known is not None and (known.obj_type is not None
                                      or known.token_type in (81, 94)):
                continue                               # already float enough
            destination = None
            for j in range(index + 1, min(index + 9, len(self.instrs))):
                nxt = self.instrs[j]
                if nxt.name == pair[ins.name] and _s16(nxt.w_arg) == off:
                    for back in range(j - 1, index, -1):
                        previous = self.instrs[back]
                        if previous.name in loads:
                            destination = self.property_types.get(previous.prop_name)
                            break
                        if previous.name in ("LDG", "LdGRdR4"):
                            destination = self.global_types.get(previous.global_name)
                            break
                    break
                # Anything else that could read the slot, or could have
                # replaced the address, ends the search.
                if (nxt.name.startswith(("J", "CALL", "SUSPEND"))
                        or _s16(nxt.w_arg) == off or _s16(nxt.w_arg2) == off):
                    break
            if destination is None or destination.obj_type is not None:
                continue
            want = widths.get(pair[ins.name])
            if want is not None and destination.token_type == want:
                typed[index] = destination
            elif (known is not None and known.obj_type is None
                  and known.token_type == 67            # the slot reads as bool
                  and destination.token_type != 67):    # the member is not
                # **A bool slot destroys an integer constant, not just a
                # float one.** This rule was written for `pool.pan_step =
                # 1.5` and so only accepted a float or double destination,
                # which left the far worse case alone: `_typed_constant`
                # renders any non-zero constant in a bool slot as `true`, and
                # `true` assigned to an `int` member is **1**.
                #
                # Paladin's `drunken_bert` introduces Gabriel with
                #
                #     SetV4 v1, 20 ; LoadRObjR v7 ; WRTV4 v1
                #     SetV4 v2, 12 ; LoadRObjR v7 ; WRTV4 v2
                #     SetV4 v2, 80 ; LoadRObjR v7 ; WRTV4 v2
                #
                # over two slots the compiler reuses, both of which
                # `slot_types` has no typed opcode for and which therefore
                # read as bool. All seven stats came out as `1`:
                # `strength = 1`, `av_damage = 1`, **`max_health = 1`**. The
                # recovered game reached its tutorial battle, dealt one
                # damage and died to one hit, and every number in it was
                # wrong the same way. It compiles, it runs, and it is
                # unplayable.
                typed[index] = destination
        return typed

    def _typed_constant(self, value: int, dt: DataType | None,
                        wide: bool = False) -> Atom:
        bits = value & (0xFFFFFFFFFFFFFFFF if wide else 0xFFFFFFFF)
        if dt is not None:
            typename = dt.format().replace("const ", "").replace("&", "")
            if typename == "bool":
                return Atom("const", "true" if value else "false")
            if typename == "float":
                value = struct.unpack("<f", struct.pack("<I", value & 0xFFFFFFFF))[0]
                return Atom("const", repr(value), constant_bits=bits)
            if typename == "double":
                # The stream reader already decoded the integer bit pattern.
                value = struct.unpack("<d", struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))[0]
                return Atom("const", repr(value), 2, constant_bits=bits)
            if typename == "int64":
                value = _s64(value & 0xFFFFFFFFFFFFFFFF)
            elif typename == "uint64":
                value &= 0xFFFFFFFFFFFFFFFF
            elif typename in ("int", "int8", "int16", "uint", "uint8", "uint16"):
                width = {"int": 32, "uint": 32, "int8": 8, "uint8": 8, "int16": 16, "uint16": 16}[typename]
                value &= (1 << width) - 1
                if typename.startswith("int") and value & (1 << (width - 1)):
                    value -= 1 << width
            if dt.obj_type is not None and dt.obj_type.kind == "enum":
                for name, enum_value in dt.obj_type.enum_values:
                    if enum_value == value:
                        return Atom("const", name)
            # An integer constant meeting a by-value object type can only be an
            # enum -- a real object would have been constructed first. Engine
            # enums (`spec::path_style`, `sound`'s positioning mode) have no
            # values in the module to name, and a bare `3` does not convert
            # implicitly: "No matching signatures to 'path::to_string(const
            # int)'". `Enum(3)` is AngelScript's explicit conversion, checked
            # against the installed compiler.
            # ...unless the type is a REFERENCE type, which no integer
            # converts to. The 2010-2012 engine has no `ClrVPtr`: a handle
            # is an ordinary four-byte slot there, so `@h = null` is
            # `SetV4 h, 0` and two handles are compared with `CMPi`. BGT's
            # own `sound_pool_item::reset` recovered as `sound local_2(0);`
            # and `local_1 != local_2` -- a constructor `sound` does not
            # have, and an operator the language spells `is`. Rendering the
            # constant `null` settles the operator too, because
            # `_handle_comparison` answers that a `null` operand is a handle
            # comparison whatever opcode produced it.
            #: ...and a slot DECLARED as a handle holds no other constant at
            #: all, whatever its type: a funcdef handle is not a reference
            #: type `_is_reference_type` knows, and neither is a registered
            #: type nothing returned through the object register. The 2011
            #: engine's `cb@ g = null;` and `sound@ s; ... s is null` both
            #: store a `SetV4 v, 0`, and came out `@local_5 = 0;` -- "Can't
            #: implicitly convert from 'const uint' to 'menu_callback@'".
            if value == 0 and dt.is_object_handle:
                return Atom("const", "null", data_type=dt, constant_bits=bits)
            if (value == 0 and dt.obj_type is not None
                    and self._is_reference_type(dt)):
                return Atom("const", "null", data_type=dt, constant_bits=bits)
            if (dt.obj_type is not None and not dt.is_object_handle
                    and dt.obj_type.kind in ("enum", "app")):
                return Atom("const", f"{dt.obj_type.format_name()}({value})",
                            constant_bits=bits)
        return Atom("const", str(value), 2 if wide else 1, constant_bits=bits)

    #: Templates whose list factory takes KEY, VALUE pairs rather than
    #: one element per entry.
    PAIR_LISTS = ("dictionary", "name_value_collection",
                  "internet_message_header", "http_request", "http_response")

    def _snapshot_member_list(self, k: int) -> None:
        """Take the member list the buffer holds at instruction `k`.

        Called as the simulation steps over the dropped factory call, which
        is the only moment the buffer slot holds this member's elements: the
        next member's `AllocMem` resets them. `player` declares four member
        lists through one slot and read after the run all four came out with
        the last one -- `wepclass`, whose elements are `melee`,
        `short-range` and `long-range`, got a list of chat lines. No count
        can see that; the line totals are identical either way.
        """
        owner = self.fn.object_type
        if owner is None:
            return
        name, off = self.member_list_slots[k]
        dt = self.property_types.get(f"{owner.name}.{name}")
        if dt is None:
            return
        text = self.list_text(off, dt)
        if text is not None:
            self.member_list_text[name] = text

    def member_lists(self) -> dict[str, str]:
        """Each member whose dropped initialiser list this body accounted for.

        Only meaningful after `run()` -- the snapshots are taken during it.
        """
        return dict(self.member_list_text)

    def list_text(self, off: int, ret) -> str | None:
        """The buffer in slot `off` as the braced list source writes.

        Split out of `_list_literal` because a **member**'s initialiser list
        needs the same list and cannot use the same rendering: its store is
        dropped as generated code, so the list belongs on the property
        declaration rather than in a statement. Two callers, one reading of
        the list protocol and one formatter -- the alternative was a second
        static reader of `AllocMem`/`SetListSize`/`PshListElmnt`, and two
        models of one format drift.

        **Completely accounted for is the whole check**: the number of element
        writes seen must equal the size `SetListSize` declared, so a partially
        understood buffer renders as nothing rather than as a shorter list. A
        list that is silently one element short is worse than one that is
        empty.
        """
        if ret is None or ret.obj_type is None:
            return None
        if ret.obj_type.name not in ("array",) + self.PAIR_LISTS:
            return None
        values = self.list_values.get(off, {})
        size = self.list_sizes.get(off, -1)
        dictionary = ret.obj_type.name in self.PAIR_LISTS
        if size < 0 or len(values) != size * (2 if dictionary else 1):
            return None
        subtype = (ret.template_subtypes[0]
                   if ret.obj_type.name == "array" and ret.template_subtypes
                   else None)
        items = [self._normalize_arg(values[i], subtype).text if subtype
                 else values[i].text for i in sorted(values)]
        if dictionary:
            items = ["{" + items[i] + ", " + items[i + 1] + "}"
                     for i in range(0, len(items), 2)]
        return "{" + ", ".join(items) + "}"

    def _list_literal(self, ret, arg: Atom, pos: int) -> str | None:
        """The initialiser list a list factory was handed, as a declared local.

        `string[] x = {"a", "b"}` compiles to AngelScript's
        initialisation-list protocol: `AllocMem`, `SetListSize`, one
        `PshListElmnt` write per element, then the template's list factory
        taking the buffer. The buffer is VM bookkeeping with no name source
        can write, so the call cannot be rendered as a call -- but the list
        it carries IS the source, and dropping it loses every element.

        Returns the name of a local declared with the list, or None when the
        buffer cannot be accounted for completely. **Completely is the whole
        check**: the number of element writes seen must equal the size
        `SetListSize` declared, so a partially understood buffer renders as
        nothing rather than as a shorter list. A list that is silently one
        element short is worse than a call that does not compile.

        Both spellings were put to BGT 1.3 before either was emitted:
        `string[] a = {...}` and `array<string> a = {...}` compile and keep
        their values, at global and at local scope.
        """
        if ret is None or ret.obj_type is None:
            return None
        # The argument is the buffer slot. It arrives named where the
        # simulation gave the slot a name and as a bare pointer where it
        # did not, so match on either.
        off = next((o for o in self.list_values
                    if self.name_of(o) == arg.text), None)
        if off is None and arg.offset in self.list_values:
            off = arg.offset
        if off is None:
            return None
        text = self.list_text(off, ret)
        if text is None:
            return None
        # **An element that names a frame slot is refused, not emitted.**
        # The declaration is hoisted to the top of the body, so a slot
        # name in it reads a value the slot does not hold yet -- and the
        # name may not be declared at all. Refusing falls back to the
        # empty-array rendering, which is wrong in a different way; it is
        # the rendering this had before the list was recovered at all, and
        # a list that does not compile is worse than one that is empty.
        tname = ret.format().removeprefix("const ").rstrip("@&").strip()
        local = f"__nvgt_list_{off}_{pos}"
        self._stmt(f"{tname} {local} = {text};")
        return local

    def _normalize_arg(self, atom: Atom, dt: DataType) -> Atom:
        source = atom.data_type
        if (dt.is_object_handle and source and source.obj_type
                and id(source.obj_type) in self._script_class_index()[0]
                and not source.is_object_handle
                and not atom.text.startswith("@")):
            return Atom(atom.kind, "@" + atom.text, data_type=dt)
        # Each arm of a ternary takes the target type: bool, or an enum whose
        # constants have names -- `right ? HANDEDNESS_RIGHT : ..._LEFT` is two
        # ints in bytecode, and ints do not convert to the enum.
        enum_target = (dt.obj_type is not None and not dt.is_object_handle
                       and dt.obj_type.kind in ("enum", "app"))
        if (dt.token_type == 67 or enum_target) and atom.ternary:
            condition, yes, no = atom.ternary
            yes = self._normalize_arg(yes, dt)
            no = self._normalize_arg(no, dt)
            return Atom("call", f"({condition} ? {yes.text} : {no.text})", data_type=dt)
        #: ...and the same target when the ternary was STRUCTURED AWAY. The
        #: branch above only fires while the value is still one atom; once the
        #: structurer has made it an `if`/`else` over a slot, what reaches the
        #: use is a bare slot name whose type is `int`, because an enum is an
        #: int in the bytecode and a stripped build records nothing better.
        #:
        #: `shade choose(bool b) { return b ? shade_light : shade_dark; }`
        #: is the fixture's shape, and it recovered as
        #:
        #:     int local_1;
        #:     if (arg0) { local_1 = 2; } else { local_1 = 0; }
        #:     return local_1;
        #:
        #: -- which is `No conversion from 'int' to 'shade' available`, so the
        #: whole project failed to compile over one function. AngelScript has
        #: no implicit int-to-enum conversion and does accept the explicit
        #: construction, which was put to the compiler before being emitted:
        #: `shade(v)`, `shade v` and a mixture all compile and all answer 2.
        #:
        #: Kept to the module's OWN enums rather than `kind in ("enum", "app")`
        #: as the ternary branch allows: `app` is any registered type, and
        #: wrapping a registered value type's name round an integer would
        #: compile into a constructor call that means something else.
        if (dt.obj_type is not None and not dt.is_object_handle
                and dt.obj_type.kind == "enum" and atom.kind != "const"
                and not atom.ternary
                and (source is None or source.obj_type is None)):
            name = dt.obj_type.format_name()
            if name and not atom.text.startswith(name + "("):
                return Atom("call", f"{name}({atom.text})", data_type=dt)
        if dt.token_type == 67 and source and source.obj_type is None and source.token_type in (70, 77, 81, 94):
            return Atom("call", f"({atom.text} != 0)", data_type=dt)
        # ...and the other way. A stripped build records no type for a scalar
        # slot, and one slot serves several source locals: `clear_pathway`
        # uses slot 1 as an int and as a bool. Convert explicitly at the use
        # rather than mistyping the declaration -- the value is the same one
        # the compiler would have converted implicitly if it allowed it.
        if (dt.token_type in NUMERIC_TOKENS and atom.kind != "const"
                and source is not None and source.obj_type is None
                and source.token_type == 67):
            # ...unless the atom is a bare slot name that is *declared*
            # numeric. Then the bool on the atom is stale -- it came from the
            # value the slot was last given, not from the slot -- and wrapping
            # gives `local_24 = (local_3 ? 1 : 0);` with `int local_3`, which
            # is "Expression must be of boolean type". The declaration is the
            # better witness about a name than an atom that outlived its
            # value.
            if not self._declared_numeric(atom.text):
                return Atom("call", f"({atom.text} ? 1 : 0)", data_type=dt)
            #: `dw_size`, not `stack_size`: there is no such field, so this
            #: line raised `AttributeError` every time it was reached. The
            #: body is given up on and counted, which is why it read as one
            #: body a structurer could not shape rather than as a typo --
            #: `cs`'s whole network dispatcher, 119 calls, was that body.
            return Atom(atom.kind, atom.text, atom.dw_size, data_type=dt)
        if atom.kind != "const":
            return atom
        if atom.constant_bits is not None:
            return self._typed_constant(atom.constant_bits, dt, _type_stack_size(dt) == 2)
        if atom.text in ("true", "false") and dt.token_type in NUMERIC_TOKENS:
            # A one-byte constant reads as a bool, and an integer destination
            # will not take one: writing an int8 property gave `x = true;`,
            # "Can't implicitly convert from 'bool' to 'int&'".
            return Atom("const", "1" if atom.text == "true" else "0", data_type=dt)
        try:
            value = int(atom.text)
        except ValueError:
            return atom
        return self._typed_constant(value, dt, _type_stack_size(dt) == 2)

    def _flush_pending_call(self) -> None:
        """Write out a value-returning call whose result nothing consumed.

        **It is recorded by POSITION**, which it was not until the file
        functions in `cs` were run down. The engine declares most of its
        setters as returning `bool` -- `open`, `close`, `seek`, `write` --
        so a call made for its effect goes out this way, and nothing said it
        had run: `stmt_count` stayed at 0 from entry to `RET` in a body
        where every statement is one of those, and every fold-safety rule
        here compares a bind's statement index against that counter.

        **Counting it was tried and is the wrong lever**, which is worth
        recording because it is the obvious one. The counter advances when
        the statement is written OUT, and that is later in simulation order
        than the position it is written AT -- so a value bound between the
        call and its flush looked stale when nothing had run, and `main()`
        came out `local_5 = netport; n.setup_server(local_5, 20, 500);`.
        The position was knowable all along, so `_stale_fold` asks about
        these by position instead.
        """
        if self.pending_value_call:
            text = f"{self.pending_value_call};"
            self.events.append(Event("stmt", self.pending_value_call_pos,
                                     ("", text)))
            self.flushed_calls.append((self.pending_value_call_pos, text))
            self.pending_value_call = None

    def _is_void_return_target(self, target: int) -> bool:
        return not self.returns_value and self._is_return_target(target)

    def _is_return_target(self, target: int) -> bool:
        if target not in self.pos_of:
            return False
        tail = self.instrs[self.pos_of[target]:]
        return any(i.name == "RET" for i in tail) and all(
            i.name in ("FREE", "RET", "SUSPEND", "ClrVPtr") for i in tail)

    def _binop_vars(self, d: int, s1: int, op: str, s2: int | None = None,
                    imm: int | None = None, numeric_type: DataType | None = None) -> None:
        a = self._slot_atom(s1)
        b = Atom("const", str(imm)) if imm is not None else self._slot_atom(s2 or 0)
        if numeric_type:
            a = self._normalize_arg(a, numeric_type)
            b = self._normalize_arg(b, numeric_type)
        #: **The third place that builds a comparison**, and the one Crazy
        #: Party's `null == local_5` came through: here the result goes into
        #: a SLOT rather than being tested by a jump, so neither
        #: `_taken_condition` nor the `TEST_OPS` branch sees it. `==` on a
        #: handle asks the type for an `opEquals` and `null` has none, which
        #: is what the engine warns about.
        if op in ("==", "!=") and _handle_comparison((a, b), False):
            op = "is" if op == "==" else "!is"
        self._bind(d, Atom("call", f"({a.text} {op} {b.text})"))

    def _emit_global_write(self, g: str, a: Atom) -> None:
        a = self._deref(a)
        dt = self.global_types.get(g)
        if dt is not None:
            a = self._normalize_arg(a, dt)
        # **A handle is REASSIGNED with `@`**, globals as much as slots. The
        # slot path has carried this rule for a long time and records the
        # cost of missing it -- without the `@` the statement is a value copy
        # into the object the handle points at, which a script class refuses:
        # Build to Survive's server does `handel = get_player(id);` on a
        # `player@` global, and the engine answers "No appropriate opAssign
        # method found in 'player'". One rule, two places that write a
        # variable, and only one of them asked.
        prefix = "@" if dt is not None and dt.is_object_handle else ""
        self._stmt(f"{prefix}{g} = {a.text};")

    def _ptr_target_text(self) -> str:
        # value register holds a pointer (from LdGRdR4/LoadThisR etc.)
        if self.value_reg.kind == "prop" and self.value_reg.is_ptr:
            return self.value_reg.text
        if self.value_reg.is_ptr:
            return self.value_reg.text
        return "<?ptr>"

    def _getobj(self, ins: Instr) -> None:
        """Convert the argument at the serialized stack offset in place.

        SaveByteCode normalizes pointer footprints to one dword, including
        GETOBJ offsets (asCWriter::AdjustGetOffset), even on 64-bit engines.
        """
        want = ins.w_arg & 0xFFFF
        acc = 0
        for idx in range(len(self.stack) - 1, -1, -1):
            a = self.stack[idx]
            size = 1 if a.is_ptr or a.kind == "null" else a.dw_size
            if acc <= want < acc + size:
                # GETOBJREF passes a REFERENCE to the object a variable holds
                # -- how an `out` argument receives its target -- so the slot's
                # address is kept for the output-argument handling in _call.
                # Dereferencing it here turned `dictionary.get(key, tmp)` into
                # `d.get(key, array<string>())`: "Output argument expression
                # is not assignable". Arguments are dereferenced later anyway.
                if a.is_ptr and ins.name != "GETOBJREF":
                    self.stack[idx] = self._deref(a)
                return
            acc += size

    #: How far a borrowed handle's `FREE` may sit from its `RefCpyV`. The
    #: whole point is that the pair brackets *one* subexpression, so the
    #: window is small on purpose: `find_walls` frees three instructions
    #: later. Classifying the slot instead -- "any handle written inside a
    #: short-circuit arm" -- was tried and catches real variables, costing
    #: Paladin 477 lines and scrambling `load_event_flags`; see the
    #: measurements in CLAUDE.md.
    BORROW_WINDOW = 4

    def _reused_object_slot(self, off: int,
                            value: Atom | None = None) -> bool:
        """Is this object slot the compiler's scratch rather than a variable?

        The same question `_borrowed_handle` asks about a handle, asked about
        an object -- and the engine answers it. **A declared object local is
        constructed ONCE, where it is declared, and re-assigned with
        `opAssign` after that; the compiler's scratch slot is constructed
        afresh at every use and destroyed after it.** So more than one
        construction site at one offset is the compiler reusing a slot, and
        each construction is a temporary's rather than an assignment to
        something the source named.

        Counted over the originals, the window `STR ; <factory> ; PshRPtr ;
        PSF v ; CALLSYS ?` ends in `string::string(const string&in)` -- a
        copy-construction -- 544 times on Super Egg Hunt and 2,759 on
        Paladin, against `string::opAssign` 2 and 20 times. The recovery
        wrote 468 and 2,281 `local_N = "...";` lines, which is the
        `opAssign` spelling, for slots the engine constructed.

        **The constructor alone does not decide it**, which was the first
        and wrong reading: a declared local is initialised by a copy
        construction too (`string s = "x";`). The number of construction
        SITES is what separates them. Two sibling scopes each declaring a
        local at one offset would give two sites and be folded, which is
        behaviour-identical and reads better, so the error that costs
        anything is the other one -- a single-site temporary staying a
        variable, which is the behaviour this leaves untouched.

        Nothing is dropped by answering yes: the value goes to `temps` with
        `temp_bound` set, which puts it under every fold-safety rule in this
        file. `_stale_fold` promotes it back if it goes stale, and the
        duplicate-bind pass promotes it if it is read more than once.
        """
        if value is not None and not _is_repeatable(value):
            # **Only a value that costs nothing to re-evaluate.** Folding a
            # scratch slot's value into each of its reads is free for a
            # literal and a duplicated CALL for anything else -- and the
            # duplicate-read counter cannot see these reads, so nothing
            # would promote it back.
            #
            # Manamon 1's `handle_beta_registration` is what that costs:
            # slot 9 has six construction sites and no `opAssign`, so it
            # looks like scratch, and it holds
            # `input_box("Registration", "Please enter the key ...")` read
            # three times. Folded, the player is asked for the key THREE
            # TIMES -- the `file_menu` defect again, which this file records
            # as the worst kind because it compiles and runs.
            return False
        if off in self.assigned_slots:
            # The engine re-assigns it, so it was already constructed and
            # the source named it. Manamon 1's `battle` is what this is for:
            # slot 27 is constructed at several sites AND `+=`-ed, and
            # without this it came out as four `local_27 = local_27;`
            # no-ops -- 51 self-identical lines across that title, where
            # the committed code has one.
            return False
        return (len(self.construct_sites.get(off, ()))
                + len(self.known_construct_sites.get(off, ()))) > 1



    def _borrowed_for_a_null_test(self, off: int) -> bool:
        """Is this `RefCpyV` the compiler's copy for one `x !is null`?

        `expr !is null` copies the handle into a slot, compares it with a
        slot `ClrVPtr` just nulled, and releases it:

            RefCpyV 6 ; PopPtr ; ClrVPtr 7 ; CmpPtr 6 7 ; TNZ ;
            CpyRtoV4 5 ; FREE 6

        The slot's whole life is that one comparison. Read as a variable,
        the copy became a statement -- and inside a short-circuit arm a
        statement sorts ahead of the whole condition, so The Gate's
        `character::find_target`, whose source is

            if (last_attacker !is null && last_attacker.state != 1
                && last_attacker.state != 0
                && last_attacker.current_weapon !is null)

        came out reading `last_attacker.current_weapon` BEFORE the null test
        that guards it: "Null pointer access" as soon as a fighter with no
        attacker looked for a target, which is every fighter at the start
        of a stage.

        Exactly one `CmpPtr` may read the slot, no jump may fall between,
        and the `FREE` closes it -- so the value is read once, where it was
        computed, and folding it changes nothing but where it is written.
        """
        compared = False
        for ins in self.instrs[self.k + 1:self.k + 9]:
            if ins.name in JUMP_OPS or ins.name in ("JMP", "RET"):
                return False
            if ins.name == "FREE" and _s16(ins.w_arg) == off:
                return compared
            if ins.name == "CmpPtr" and off in (_s16(ins.w_arg),
                                                _s16(ins.w_arg2)):
                if compared:
                    return False
                compared = True
                continue
            if _s16(getattr(ins, "w_arg", 0)) == off \
                    or _s16(getattr(ins, "w_arg2", 0)) == off:
                return False
        return False

    def _borrowed_handle(self, off: int) -> bool:
        """Is this `RefCpyV` only keeping an object alive for one expression?

        Either of two things says yes, and the first is the stronger.

        **Nothing in the whole body reads the slot, and a `FREE` releases
        it.** Then it is not a variable at all: `objVariableTypes` names
        every object slot, so the decompiler has a declaration for it, and
        the engine's record cannot say which slots the source NAMED -- that
        is the gap this whole file keeps working around. A slot read nowhere
        answers it outright. `FREE` is a write rather than a read (releasing
        a slot is not a use of its value), so a slot that is only ever bound
        and freed lands here, and that is exactly the compiler's own
        lifetime handle. The `FREE` is required because such a handle is
        always released: a slot with none anywhere is not one of these, and
        a rule that did not ask would claim it.

        **Folding one restores the original's object lifetime rather than
        changing it.** `FREE` runs the destructor, which for a `sound` is
        observable, so dropping the slot is only safe because the compiler
        then materialises its own handle for the same expression -- which
        is what the original did. A declared local, by contrast, holds the
        object to the end of the function, which is the behaviour that was
        wrong.

        Otherwise, three things local to the instruction stream: the slot is
        released by `FREE` within a few instructions, nothing in between
        names the slot -- the following instruction reads the stack copy --
        and nothing in between is a jump, so the borrow cannot straddle a
        branch and reach a `FREE` that belongs to another path. The window
        is still needed because slots are REUSED: a slot the source does
        name elsewhere is read, so the whole-body question says no about it
        while this bind is still a borrow.

        `sound_pool::verify_slot` is what the window alone was costing, and
        the round trip is what found it. BGT's own source indexes `items`
        three times; the recovery declared a handle for the array and wrote

            sound_pool_item[]@ local_2;
            @local_2 = items;          // three times, read NEVER
            if (items[arg0].persistent) { return true; }

        -- the alias emitted as a statement while the index expression
        re-read `items` anyway. The `FREE` is eight instructions past the
        bind, so the window declined; nothing reads slot 2 in the body, so
        this does not. Across Super Egg Hunt that shape is **353 dead
        assignments in 50 bodies**, and each one also costs a `FREE` on
        every return path, which is why the rebuilt body was 121
        instructions against the original's 79.
        """
        if off not in self.read_slots and off in self.freed_slots:
            return True
        if self._borrowed_for_a_null_test(off):
            return True
        if self._borrowed_for_one_address(off):
            return True
        for ins in self.instrs[self.k + 1:self.k + 1 + self.BORROW_WINDOW]:
            if ins.name == "FREE" and _s16(ins.w_arg) == off:
                return True
            if ins.name in JUMP_OPS or ins.name in ("JMP", "RET"):
                return False
            if _s16(getattr(ins, "w_arg", 0)) == off and ins.name != "RefCpyV":
                return False
        return False

    def _borrowed_for_one_address(self, off: int) -> bool:
        """Is this handle copy read ONCE, by address, and then released?

        `@loader.handle = temp;` -- a handle taken to a local held by value
        -- is compiled by the 2012-03 engine as a handle copy into a slot of
        its own, passed on by address and freed:

            PshVPtr 4 ; PSF 7 ; REFCPY ; PopPtr     ; slot 7 = @temp
            VAR 7 ; ... ADDSi preload::handle ; GETOBJREF 1 ; REFCPY
            FREE 7

        `objVariableTypes` does not even record slot 7, so emitted as a
        statement it was `tmp7 = temp;` with no declaration at all -- the
        one error left in the recovered Metronome. The `VAR` is the copy's
        whole life, exactly as a `CmpPtr` is in
        `_borrowed_for_a_null_test`, so it folds into the one expression
        that reads it.
        """
        read = False
        for ins in self.instrs[self.k + 1:self.k + 13]:
            if ins.name in JUMP_OPS or ins.name in ("JMP", "RET"):
                return False
            if ins.name == "FREE" and _s16(ins.w_arg) == off:
                return read
            if ins.name == "VAR" and _s16(ins.w_arg) == off:
                if read:
                    return False
                read = True
                continue
            if (_s16(getattr(ins, "w_arg", 0)) == off
                    or _s16(getattr(ins, "w_arg2", 0)) == off):
                return False
        return False

    def _refcpy(self, ins: Instr) -> None:
        if ins.name == "RefCpyV":
            # RefCpyV == PSF dest + REFCPY: source address stays on the
            # stack (the following ALLOC consumes it); peek, don't pop.
            src = self.stack[-1] if self.stack else Atom("raw", "<?>")
            off = _s16(ins.w_arg)
            if self._borrowed_handle(off):
                # **A handle borrowed for one expression is not a statement.**
                # The source stays on the stack, so the instruction that
                # follows reads *that* copy and never looks at the slot: the
                # slot exists only to keep the object alive across it, and
                # `FREE` releases it a few instructions later without
                # anything having read it.
                #
                # `find_walls` is what emitting it costs. Its loops are
                #
                #     while (true) { i += 1;
                #         if (arg2.length() <= i || arg2[i].length() <= j
                #             || arg2[i][j] == 0 || play_wall_tone(i, j)) ... }
                #
                # and the third operand borrows `arg2[i]` exactly this way.
                # `objVariableTypes` names every object slot, so the copy was
                # emitted as `@local_11 = arg2[int(local_10)];` -- and an
                # event sorts by its own bytecode position while the branch
                # sorts by the end of the chain, so it landed ahead of the
                # whole `if`. The index then ran before the bounds check
                # guarding it, and *entering* any map threw `Index out of
                # bounds`, because `find_walls` always scans out to a wall or
                # the edge. The westward and southward loops index `-1`
                # before testing `< 0`, so the edge is reached at once.
                self.consumed_temps.discard(off)
                self.temps[off] = self._deref(src)
                self.temp_bound[off] = (self._pos(), self.stmt_count)
                self.consumed_temps.add(off)
                return
            value = _null_if_zero(self._deref(src))
            self._bind(off, value)
            # A handle copy of a call's returned object is still that one
            # object: cap its fold at one so the call is not re-run (#20).
            if (value.kind == "call" and value.text in self.call_sites
                    and off in self.temp_bound):
                self.object_binds.add((off, self.temp_bound[off][0]))
        else:  # REFCPY
            dest = self.stack.pop() if self.stack else Atom("raw", "<?>")
            src = self.stack[-1] if self.stack else Atom("raw", "<?>")
            value = _null_if_zero(self._deref(src))
            if dest.kind == "list_elem":
                self.list_values.setdefault(dest.offset, {})[dest.list_index] = value
            elif dest.kind == "global":
                if dest.text in self.global_types:
                    value = self._normalize_arg(value, self.global_types[dest.text])
                prefix = "@" if self.global_types.get(dest.text) and self.global_types[dest.text].is_object_handle else ""
                self._stmt(f"{prefix}{dest.text} = {value.text};")
            elif dest.is_ptr and dest.offset is not None:
                #: **The unfused form of the same borrow.** 1.3 fuses
                #: `PSF v ; REFCPY` into `RefCpyV`, which names its slot in
                #: an operand -- and the branch above asks
                #: `_borrowed_handle` about it. The 2010-2012 generations
                #: emit the pair, where the slot arrives as the popped
                #: destination, so the question was never put at all.
                #:
                #: Counted, the two forms are mutually exclusive by
                #: generation -- Aliens attack 227 pairs and 0 `RefCpyV`,
                #: Perilous Hearts 309 and 0, Palace Punch-up 18 and 0,
                #: against The Gate 1,023 `RefCpyV` and 0 pairs and Psycho
                #: Strike 605 and 0 -- so this reaches the early titles and
                #: cannot touch a newer one.
                #:
                #: What it cost: **426 `tmpN = <global>;` statements with no
                #: declaration** in Aliens attack, which is 600 of its 630
                #: conversion errors. `tmp4 = drown;` before
                #: `drown[0].set_volume(0.0)`, where the index expression
                #: already reads the global and the alias is dead -- and
                #: `tmpN` is the name for an UNNAMED slot, so by
                #: construction there is nothing declaring it.
                if self._borrowed_handle(dest.offset):
                    self.consumed_temps.discard(dest.offset)
                    self.temps[dest.offset] = value
                    self.temp_bound[dest.offset] = (self._pos(),
                                                    self.stmt_count)
                    self.consumed_temps.add(dest.offset)
                else:
                    self._emit_assign(dest.offset, value)
            elif dest.kind == "prop" and dest.data_type is not None                     and dest.data_type.is_object_handle:
                # `@h.item = b`: PshVPtr h / ADDSi item / REFCPY. The address
                # is a member, not a frame slot, and without this branch the
                # assignment vanished -- and the output still compiled.
                # Only for members DECLARED as handles: a by-value member of
                # a reference type (music.nvgt's `mixer music_mixer;`) is
                # also REFCPY'd, by the constructor's generated member
                # initialisation, which the source never wrote.
                self._stmt(f"@{dest.text} = {value.text};")
            elif dest.is_ptr and dest.kind == "call":
                # **`@party[i] = c`: the destination is the reference
                # `opIndex` returned**, not a frame slot or a member, so none
                # of the branches above claims it and the assignment was
                # dropped on the floor.
                #
                # `deserialize_all` loads a saved game with
                #
                #     party.resize(n);
                #     for (i = 0; i < n; i++) {
                #         character@ c = character();
                #         @party[i] = c;
                #         party[i].deserialize(d, "party_" + i);
                #     }
                #
                # and `resize` leaves null handles, so without the middle
                # line `party[i]` is null and `.deserialize` dereferences it:
                # **loading any save died with `Null pointer access`** in
                # `deserialize_all` -> `load` -> `handle_file_menu`.
                #
                # The bytecode is not ambiguous about the direction --
                # `VAR v23 ; PshV4 i ; PshGPtr party ; CALLSYS opIndex ;
                # PshRPtr ; REFCPY` leaves the element reference on top, and
                # `REFCPY` pops the destination first. Rendered without this
                # branch the statement vanished; an earlier revision of the
                # borrowed-handle rule emitted it *backwards*, as
                # `@local_23 = party[i];`, which compiles and silently keeps
                # the null.
                self._stmt(f"@{dest.text} = {value.text};")
            self.value_reg = value

    # -- calls ----------------------------------------------------------------

    def _call(self, ins: Instr) -> None:
        self._flush_pending_call()
        # Whatever the object register held belongs to code before this call.
        # A call returning an object replaces it; leaving the old value there
        # let a LOADOBJ from one branch reach the STOREOBJ after a call on the
        # other: settings::keys() returned the empty-list branch's temporary
        # from its `data_helper.list_keys()` branch too.
        self.obj_reg = None
        fr = ins.func_ref
        if fr is not None and fr.name in DELEGATE_FACTORIES:
            method = self.stack.pop() if self.stack else Atom("raw", "<?method>")
            owner = self._deref(self.stack.pop()) if self.stack else Atom("raw", "<?owner>")
            expression = f"{owner.text}.{method.text.lstrip('@')}"
            following = next((i for i in self.instrs[self.k + 1:] if i.name not in ("FREE", "SUSPEND")), None)
            dt = self.var_types.get(_s16(following.w_arg)) if following and following.name == "STOREOBJ" else None
            if dt and dt.obj_type:
                expression = f"{dt.obj_type.name}({expression})"
            else:
                # No `STOREOBJ` after it means the delegate is passed straight
                # as an argument, so there is no slot to take the funcdef from.
                # The bound method's own signature names it instead: the
                # compiler rejects the bare method ("Can't pass class method as
                # arg directly"), and Crazy Party passes `Jeu::att(int, bool)`
                # where the module declares exactly one matching funcdef,
                # `void CbFade(int, bool)`.
                bound = next((i.func_ref for i in reversed(self.instrs[:self.k])
                              if i.name == "FuncPtr" and i.func_ref is not None), None)
                funcdef = (self._funcdef_matching(bound)
                           or self._funcdef_from_consumer())
                if funcdef:
                    expression = f"{funcdef}({expression})"
            self.value_reg = Atom("call", expression)
            self.pending_value_call = None
            return
        sig = ins.func_name or f"fn#{ins.dw_arg}"
        nparams = len(fr.param_types) if fr else 0
        ret = fr.return_type if fr else None
        has_this = fr is not None and fr.object_type is not None
        has_out = ret is not None and _needs_out_ref(ret)

        # VM layout, top of stack first: [this] [out-ref] [param0] [param1]...
        # (params pushed in reverse, then out-ref, then this; verified against
        # as_callfunc.cpp: retPointer = *(void**)args right after skipping this)
        pop_this = self.stack.pop() if has_this and self.stack else None
        pop_out = self.stack.pop() if has_out and self.stack else None
        args = []
        out_locals = []
        handle_any_args = set()
        #: {index: real type} for a `?&in` argument whose type is in the hidden
        #: TYPEID rather than the `?` placeholder `fr.param_types[index]`, so
        #: the final normalisation renders a bool `1` as `true` (#30.3).
        question_types: dict[int, DataType] = {}
        for index in range(nparams):
            arg = self.stack.pop() if self.stack else Atom("raw", "<?>")
            dt = fr.param_types[index]
            output_type = dt
            if dt.token_type == 60 and dt.is_reference:
                # ?& parameters occupy a pointer plus a hidden TYPEID.
                typeid = self.stack.pop() if self.stack else None
                if typeid is not None and typeid.kind == "typeid" and typeid.data_type:
                    output_type = typeid.data_type
                    # The hidden TYPEID says what the source passed. A handle
                    # type id means `@b` -- written as plain `b` the compiler
                    # passes the OBJECT instead, and `dictionary.set("k", b)`
                    # stores a copy where the original stored a reference.
                    if output_type.is_object_handle:
                        handle_any_args.add(index)
            direction = fr.in_out_flags[index] if index < len(fr.in_out_flags) else 0
            # A `?&in` constant's real type is the TYPEID, not the `?`
            # placeholder: `d.set("seen", true)` pushes `SetV1 v 1` with a bool
            # type id, and normalising to `?` left it the integer `1`, changing
            # the saved value's type from bool to int (#30.3). Scalars only --
            # a handle type id is handled by `handle_any_args`.
            if (dt.token_type == 60 and dt.is_reference and not direction & 2
                    and output_type is not dt and not output_type.is_object_handle):
                question_types[index] = output_type
            if direction & 2 and arg.is_ptr and arg.offset is not None and arg.offset > 0:
                off = arg.offset
                # **A `?&` argument carries its type to the callee, so a
                # named slot of the wrong type cannot be handed over.**
                # AngelScript passes the value address AND a type id,
                # and the callee compares them: `dictionary::get` fails
                # and leaves the variable untouched when the stored
                # value is not of the type the caller declared.
                #
                # Paladin's `load_event_flags` reads its flags into one
                # reused slot:
                #
                #     TYPEID 3 ; bool      <- what the source declared
                #     VAR 4
                #     dictionary::get("tutorial_text", ...)
                #     LDG tutorial_text ; WRTV1 4
                #
                # That slot also carries an int elsewhere in the body,
                # so it is declared `int` and the boolean uses are
                # converted -- which is right for arithmetic and wrong
                # here, because the type is the call. Every `bool` flag
                # in the save silently stopped being restored:
                # `tutorial_text` came back false, so the next battle
                # ran the tutorial block, which speaks the tutorial
                # text AND sets `immune_to_magic = true` -- so the
                # dragon strike scroll did no damage. Reported from the
                # game as two bugs; it is one.
                declared = self.var_types.get(off)
                wrong_type = (dt.token_type == 60 and dt.is_reference
                              and declared is not None
                              and _bare_type(output_type) != _bare_type(declared))
                if not self.is_named_here(off) or wrong_type:
                    value = self.temps.get(off)
                    local = f"__nvgt_out_{off}_{ins.pos}"
                    output_type = copy.copy(output_type)
                    output_type.is_reference = output_type.is_readonly = False
                    # A `?&out` receiving a REFERENCE type receives a handle:
                    # the source declares `ini_section@ tmp` and passes `@tmp`.
                    # Declared by value it needs a default constructor the
                    # type does not have ("No default constructor for object
                    # of type 'ini_section'") and would copy, not hand over.
                    as_handle = (dt.token_type == 60 and self._is_reference_type(output_type))
                    if as_handle:
                        output_type.is_object_handle = True
                    # Scratch slots are reused with different types later;
                    # give an output argument its own source-level lifetime.
                    # Emitted WITH its type on the event, so the hoisting pass
                    # can recognise a declaration and lift it out of whatever
                    # block the call was in: an output filled inside an `if`
                    # and read after it is "'__nvgt_out_17_502' is not
                    # declared" -- 1,868 of SBYW's errors came from that one
                    # shape.
                    if direction & 3 == 3 and value and value.kind != "raw":
                        value = self._normalize_arg(value, output_type)
                        self._append_stmt(output_type.format(),
                                          f"{local} = {value.text};")
                    else:
                        self._append_stmt(output_type.format(), f"{local};")
                    arg = Atom("var", ("@" if as_handle else "") + local,
                               data_type=output_type)
                    out_locals.append(local)
                    self.consumed_temps.discard(off)
                    self.temps[off] = Atom("var", local, data_type=output_type)
                    #: **And the slot is bound HERE, at the call.** Writing
                    #: `temps` directly leaves `temp_bound` holding whatever
                    #: position the slot last had, and a promotion puts its
                    #: assignment back at that bind -- so the copy-back can
                    #: land in a block the call is not even in. Crazy Party's
                    #: `dgetn` is the shape:
                    #:
                    #:     if (!d.exists(k)) {
                    #:         local_4 = __nvgt_out_4_37;    <- from SetV8 4 0
                    #:         return 0.0;
                    #:     }
                    #:     d.get(k, __nvgt_out_4_37);
                    #:     return local_4;                   <- never written
                    #:
                    #: where slot 4 is reused for the two early `return 0.0`
                    #: values, so its stale bind is inside the guard. That
                    #: function returns 0 for every key that exists, which
                    #: compiles, runs, and is wrong -- the same bind-position
                    #: omission as the copy-constructed temp above.
                    self.temp_bound[off] = (self._pos(), self.stmt_count)
                else:
                    #: **A slot passed as a handle `&out` must be DECLARED a
                    #: handle.** A `msg@&out` parameter with a value-declared
                    #: slot came out `msg local_6;` while `_normalize_arg`
                    #: passed `@local_6` (a value script class meeting a handle
                    #: param), which is "Output argument expression is not
                    #: assignable" (#25). The callee's own signature says it is
                    #: a handle, so this is read rather than guessed. Upgrading
                    #: the type also drops the spurious `@`, since a handle
                    #: variable is passed to a handle `&out` as itself.
                    if dt.is_object_handle and dt.obj_type is not None:
                        declared = self.var_types.get(off)
                        if (declared is not None
                                and not declared.is_object_handle
                                and declared.obj_type is not None):
                            upgraded = copy.copy(declared)
                            upgraded.is_object_handle = True
                            self.var_types[off] = upgraded
                    arg = self.var_atom(off)
                    #: **The slot now HOLDS what the callee wrote.** For a
                    #: handle or value-object out-parameter a later unbound
                    #: read would otherwise fall to `_deref`'s null fallback
                    #: and come back `null`; recording it here is what
                    #: `_deref` consults. A scalar out-slot already resolves
                    #: to the variable, so it is left out. #32.
                    if dt.is_object_handle or dt.obj_type is not None:
                        self.out_filled.add(off)
                    #: **A named slot needs ordering too.** It passes
                    #: straight through with no synthesised local, so
                    #: nothing recorded that the call writes it -- and
                    #: `_order_out_arguments` could not know to run the call
                    #: before the first statement that reads it.
                    #: `input_recorder::rand` is the shape:
                    #:
                    #:     211  CALLSYS dictionary::get   ; fills slot 5
                    #:     215  i64TOi 3 5                ; int(local_5)
                    #:
                    #: which emitted `local_1 = int(local_5);` ahead of the
                    #: call, converting whatever slot 5 held before.
                    #: `rec_timer::real_elapsed` is the same shape and was
                    #: fixed by accident of scope -- its receiver is a
                    #: global, so the global staleness rule reached it.
                    #:
                    #: `out_locals` exists for that deferral alone, so the
                    #: name goes in it rather than in a second list.
                    out_locals.append(self.name_of(off))
            args.append(arg)
        # popping yields parameter order directly (verified CALL + CALLSYS)
        args = [self._deref(a) for a in args]
        if fr is not None:
            args = [self._normalize_arg(a, question_types.get(i, fr.param_types[i]))
                    for i, a in enumerate(args)]
        args = [Atom(a.kind, "@" + a.text, a.dw_size, data_type=a.data_type)
                if i in handle_any_args and a.kind != "null"
                and not a.text.startswith("@") and a.text != "null" else a
                for i, a in enumerate(args)]
        # Release NVGT exposes several convenience APIs as long fixed-arity
        # signatures whose trailing parameters default to null.  The compiler
        # materializes bookkeeping slots for those defaults; source does not
        # need them and their values are intentionally uninitialized.
        if fr is not None and fr.default_args:
            while args and len(args) <= len(fr.default_args) \
                    and fr.default_args[len(args) - 1] == "null" \
                    and (args[-1].text.startswith("tmp")
                         or args[-1].text in ("<?>", "null")
                         or self._is_unwritten(args[-1])):
                args.pop()

        # call name without the return type (use the resolved function name)
        base = fr.name if fr is not None else sig.split("(", 1)[0]
        cls, meth = (base.split("::", 1) + [""])[:2] if "::" in base else ("", base)
        if (has_this and pop_this is not None and pop_this.offset is not None
                and pop_this.offset > 0
                and not self.is_named_here(pop_this.offset)
                and pop_this.offset in self.temps and pop_this.offset in self.var_types
                and not self.var_types[pop_this.offset].is_object_handle
                and not fr.flags_byte & 1 and not meth.startswith("$")
                and meth not in ("opAssign",)):
            # A mutable object must keep its identity across later reads.
            # Repeating a folded factory expression would mutate a different
            # fresh object on every use (e.g. array().insertLast(...)).
            off = pop_this.offset
            value = self.temps.pop(off)
            self.var_names[off] = f"local_{off}"
            self._emit_assign(off, value)

        # A template factory stub creates an instance of the template it
        # returns: `GenerateTemplateFactoryStub` emits OBJTYPE + CALLSYS +
        # RET, so its one apparent argument is the hidden object type and not
        # anything source wrote. Say what it makes -- `weapon@[]()` -- rather
        # than naming the stub, which no source can call.
        if meth in TEMPLATE_FACTORY and ret is not None:
            typename = _constructor_type(ret)
            # Its *declared* arguments are real: the array template has a
            # factory taking a length, and `double[]@ factstub(uint)` is that
            # one. Dropping the length left two member arrays unsized in
            # Paladin's `input_recorder`, and its constructor then wrote past
            # the end of them -- which the engine reports as "Failed to
            # initialize global variable 'recorder'" and nothing else.
            # (A `factstub()` with no declared parameter is the plain
            # factory; the value pushed at such a call is the hidden object
            # type, and `args` is empty for it either way.)
            # ...but only the arguments that are *values*. The template also
            # has a list factory, whose parameter is the initialiser-list
            # buffer the compiler fills -- an engine-internal object with no
            # name source can write, and `array<string>(local_6)` is both an
            # undeclared name and the wrong type.
            # The two parameterised factories differ exactly here: the
            # length one takes `uint` by value (`double[]@ factstub(uint)`)
            # and the list one takes the buffer by reference
            # (`string[]@ factstub(int&in)`). Only a by-value primitive is
            # something source wrote.
            # ...and a by-reference parameter is not always bookkeeping. The
            # template has a THIRD factory, the list one, and this older
            # engine reaches it through a stub too -- `string[]@
            # factstub(int&in)`, where the `int&in` is the initialiser-list
            # buffer. Dropping it emitted `array<string>()` for
            # `{"a", "b", ...}`, so the list came out empty and every
            # element was lost: 114 of them in one of Paladin's functions,
            # which is why the ship had no passengers to talk to.
            for index, a in enumerate(args):
                if index >= len(fr.param_types):
                    continue
                pt = fr.param_types[index]
                if pt.obj_type is not None or not pt.is_reference:
                    continue
                local = self._list_literal(ret, a, ins.pos)
                if local is None:
                    continue
                self.value_reg = Atom("var", local, data_type=ret)
                self.pending_value_call = None
                if has_out and pop_out is not None and pop_out.is_ptr \
                        and pop_out.offset is not None:
                    self._bind(pop_out.offset, self.value_reg)
                return
            lengths = [a.text for index, a in enumerate(args)
                       if index < len(fr.param_types)
                       and fr.param_types[index].obj_type is None
                       and not fr.param_types[index].is_reference]
            inner = ", ".join(lengths)
            self.value_reg = Atom("call", f"{typename}({inner})", data_type=ret)
            self.pending_value_call = None
            if has_out and pop_out is not None and pop_out.is_ptr \
                    and pop_out.offset is not None:
                self._bind(pop_out.offset, self.value_reg)
            return

        # The older engine's string literals arrive as a call to the
        # registered string factory over the pair STR pushed. The literal is
        # the whole content of the call, and the factory returns
        # `const string&`, so nothing else rides on its frame. Collapsing the
        # call away entirely instead was tried in the lifter and reverted: it
        # desynchronises the literal from the PshRPtr that pushes the result.
        # `$str` is the same registered factory under the name Manamon 1's
        # fork gives it. Knowing only `_string_factory_` left both of the
        # slots `STR` pushes on the stack, so every literal in that title
        # rendered as `string(<strlen>, "the text")` -- a placeholder that
        # is not source, and a parse error that cascades.
        if _is_string_factory(meth):
            literal = next((a.text for a in args
                            if a.kind == "const" and a.text.startswith('"')), None)
            value = Atom("const", literal if literal is not None else '""',
                         data_type=ret)
            self.value_reg = value
            self.pending_value_call = None
            # The 2010-2012 engine registers the factory as returning a
            # `string` BY VALUE, so the call carries a hidden return address
            # and the literal is constructed into the slot it names -- which
            # is what every later instruction reads. Left in the value
            # register, nothing read it: every literal in all five of those
            # games recovered as `null`. Inert for an engine whose factory
            # returns `const string&`, where there is no such slot.
            if (has_out and pop_out is not None and pop_out.is_ptr
                    and pop_out.offset is not None):
                self._bind(pop_out.offset, value, constructed=True)
            return

        # constructors: $beh0(out) = copy-construct (this=dest, out=source),
        # $beh0() = default. The chained temp form leaves the initializer
        # address on the stack for the following ALLOC (dest pushed deepest).
        if meth in CTORS and (ret is None or ret.format() == "void"):
            dst = pop_this
            # Qualified: a registered type in a namespace is only reachable by
            # its full name -- `spec::path(temppath)` rendered as `path(...)`
            # is "No matching symbol 'path'".
            typename = fr.object_type.format_name() if fr and fr.object_type else "string"
            bare = fr.object_type.name if fr and fr.object_type else "string"
            copy_ctor = (len(args) == 1 and fr is not None and
                         fr.param_types[0].obj_type is not None and
                         fr.param_types[0].obj_type.name == bare)
            if dst is not None and dst.kind == "list_elem":
                value = args[0] if copy_ctor else Atom("call", f"{typename}({', '.join(a.text for a in args)})")
                self.list_values.setdefault(dst.offset, {})[dst.list_index] = value
                return
            if (dst is not None and self.returns_value
                    and self.return_slot < 0 and not dst.is_ptr
                    and dst.kind == "var"
                    and dst.text == self.name_of(self.return_slot)
                    and _needs_out_ref(self.fn.return_type)):
                #: **Constructing into the hidden RETURN ADDRESS is a
                #: `return`**, and it is the one shape of return this file
                #: had no rule for.
                #:
                #: A value type returned by value is built in the caller's
                #: storage, whose address the frame holds at the return
                #: slot -- so the receiver arrives as `PshV4 -1`, the VALUE
                #: of that slot, where every other construction's receiver
                #: is a slot ADDRESS. `dst.is_ptr` is therefore False and
                #: the handler fell through to the value register, which
                #: nothing then read:
                #:
                #:     STR "Dragon" ; PSF 15 ; CALLSYS $str
                #:     PSF 15 ; PshV4 -1 ; CALLSYS $beh0      <- return
                #:     PSF 15 ; CALLSYS $beh1                 <- the temp goes
                #:     JMP -> exit
                #:
                #: `player::look_for_character` is twelve of those. It
                #: answers with a creature's name -- `"Dragon"`,
                #: `"Insect"`, `"boar"`, `"chimpanzee"` -- and every arm
                #: came out as a bare `break;`, so **the function returned
                #: nothing at all** and all twelve names were lost. There is
                #: no ambiguity to weigh: the return address is written for
                #: one purpose.
                #:
                #: `bgt audit` found it, on the first run it could read that
                #: generation -- and NVGT had been counting it all along as
                #: *"Not all paths return a value"*.
                src = self._deref(args[0]) if copy_ctor else Atom(
                    "call", f"{typename}({', '.join(a.text for a in args)})")
                self._stmt(f"return {src.text};")
                return
            if dst is not None and dst.is_ptr and dst.offset is not None:
                if not args:
                    if self.is_named_here(dst.offset):
                        self._emit_declare(dst.offset)   # `string s;`
                        #: A default construction INSIDE A LOOP runs on every
                        #: pass, but its declaration is hoisted OUT of the loop
                        #: -- so a string built there grows across passes
                        #: ("item item item ...") with nothing resetting it.
                        #: Emit a reset where it was constructed, which the
                        #: structurer keeps inside the loop body (#30.2). A
                        #: construct that is not in a loop is untouched, because
                        #: no back edge spans it.
                        now = self._pos()
                        if any(head <= now <= back
                               for head, back in self.back_edges):
                            reset = '""' if typename == "string" else f"{typename}()"
                            self._stmt(f"{self.name_of(dst.offset)} = {reset};")
                    else:
                        self.consumed_temps.discard(dst.offset)
                        self.temps[dst.offset] = Atom("const", '""') if typename == "string" else Atom("call", f"{typename}()")
                    return
                src = self._deref(args[0]) if copy_ctor else Atom(
                    "call", f"{typename}({', '.join(a.text for a in args)})")
                if self.is_named_here(dst.offset) and not self._reused_object_slot(
                        dst.offset, src):
                    self._emit_assign(dst.offset, src)
                else:
                    self.consumed_temps.discard(dst.offset)
                    self.temps[dst.offset] = src
                    # **A copy constructor is a value taken NOW.** This
                    # wrote `temps` directly and never recorded where,
                    # so `_stale_fold` returned False on the missing
                    # bind and every fold rule in this file was
                    # unreachable for a copy-constructed temp -- which
                    # is the one kind of temp whose whole purpose is
                    # that it was taken before something else ran.
                    #
                    # Paladin's `assign_song` is the case:
                    #
                    #     string song = songlist[index];
                    #     songlist.remove_at(index);
                    #     return song;
                    #
                    # The copy was dropped and `songlist[index]` moved
                    # into the `return`, past the `remove_at` -- so the
                    # function handed back whichever song had shifted
                    # into that position, and at the last index it read
                    # off the end of the array entirely.
                    self.temp_bound[dst.offset] = (self._pos(), self.stmt_count)
                return          # leftover stack slot (if any) feeds the ALLOC
            self.value_reg = Atom("call", args[0].text if args else '""')
            return
        if meth.startswith("$") and ret is not None and ret.format() != "void":
            # A factory return replaces the VM object register. An earlier
            # LOADOBJ on a returning branch must not win at the next STOREOBJ.
            self.obj_reg = None
            tname = ret.format().removeprefix("const ").rstrip("@&").strip()
            if meth.startswith("$list") and args:
                local = self._list_literal(ret, args[0], ins.pos)
                if local is not None:
                    self.value_reg = Atom("var", local, data_type=ret)
                    return
            calltxt = f"{tname}({', '.join(a.text for a in args)})"
            #: **A factory's object has an IDENTITY, so record the call
            #: site** -- the one thing `STOREOBJ` and `_refcpy` read to cap
            #: its fold at one (#20's `object_binds`). A registered type's
            #: factory reaches `STOREOBJ` as `$beh3` here, not through the
            #: script-class path `_record_call` guards, so without this the
            #: object was re-made at each read:
            #: `ecdh(curves(2)).generate_keys(); return ecdh(curves(2));`
            #: generated the keys on an object it discarded and returned one
            #: without them, so Manamon 2's key exchange failed on the first
            #: request (#33). Deliberately NOT `_record_call`: that also
            #: enters `invocations`, and a genuinely discarded factory would
            #: then read as a lost call. The fold cap needs `call_sites`.
            self.call_sites.setdefault(calltxt, self._pos())
            #: **With its return type**, so that once the fold is capped and
            #: the slot is promoted to a variable it can be declared -- the
            #: other factory branches above already carry it, and this one's
            #: omission was invisible only while the object was re-folded at
            #: every read rather than named (#33).
            self.value_reg = Atom("call", calltxt, data_type=ret)
            self.pending_value_call = calltxt
            self.pending_value_call_pos = self._pos()
            return
        if (meth in DTORS or meth in BOOKKEEPING
                or meth.startswith("$list") or meth.startswith("$dlgte")):
            # Destructing a value is not reading it. A temporary built by a
            # call and then thrown away is exactly the discarded-result case
            # -- `get_characters()` in `audio_form::create_window` -- and
            # popping the receiver has already marked the slot consumed, so
            # no later sweep can see it.
            if meth in DTORS and pop_this is not None:
                off = pop_this.offset
                if off is not None and not self.is_named_here(off):
                    held = self.temps.get(off)
                    if held is not None and held.kind == "call":
                        self._discarded_call(off)
            return

        # A base-class constructor called on `this` from a derived constructor
        # is `super(...)` in source. Rendered as a method call it read
        # `this.settings_helper(parent);`, which does not compile -- and the
        # compiler then also demands an explicit base constructor call.
        if (has_this and pop_this is not None and fr is not None
                and fr.object_type is not None and meth == fr.object_type.name
                and self._deref(pop_this).text == "this"
                and self._is_base_of_current(fr.object_type)):
            self._stmt(f"super({', '.join(a.text for a in args)});")
            return

        # operator methods on the object
        if has_this and pop_this is not None:
            obj = self._deref(pop_this)
            # `cast<T@>(value)` on a dictionaryValue (or any type with a
            # `?&out` opCast) compiles to `value.opCast(@tmp)`. Called by name
            # it does not resolve -- "No matching signatures to
            # 'dictionaryValue::opCast(stat@&) const'" -- so say what it is.
            if (meth == "opCast" and len(args) == 1 and args[0].text.startswith("@")
                    and args[0].data_type is not None):
                target = args[0].data_type.format().rstrip("@")
                self._stmt(f"{args[0].text} = cast<{target}@>({obj.text});")
                return
            result: Atom | None = None          # value produced, if any
            # Assignment operators return a reference to their receiver, and
            # code uses it: `var@ opAssign(const string&in v) { return val =
            # v; }` compiles to the call, then PshRPtr of its result. Leaving
            # the register empty rendered `return <?reg>;`.
            receiver = Atom("prop" if obj.kind == "prop" else "var", obj.text, 1,
                            is_ptr=True, offset=pop_this.offset if pop_this.is_ptr else None,
                            data_type=obj.data_type)
            if meth in ASSIGN_OPS and args:
                self._stmt(f"{obj.text} {ASSIGN_OPS[meth]} {args[0].text};")
                self.value_reg = receiver
                # A result returned BY VALUE goes through the hidden out slot
                # (`var::opAddAssign` returns a string). The value of `x += y`
                # is x's new value, so the slot holds x -- left unset, `return
                # var(val += value)` came out as `var(tmp1)`.
                if (has_out and pop_out is not None and pop_out.is_ptr
                        and pop_out.offset is not None):
                    # ...converted to what the operator returns: `var::
                    # opAddAssign` returns a string, and `var(val)` with val a
                    # var is ambiguous where `var(string(val))` is not.
                    rtype = ret.format().removeprefix("const ").rstrip("&") if ret else ""
                    same = obj.data_type is not None and \
                        obj.data_type.format().removeprefix("const ").rstrip("@&") == rtype
                    text = obj.text if same or not rtype else f"{rtype}({obj.text})"
                    self._bind(pop_out.offset, Atom("call", text, data_type=ret))
                return
            if meth == "opAssign" and args:
                #: `opAssign` COPIES value into the existing object. Binding the
                #: slot to the source aliases it: later reads name the source,
                #: `@v = x;` comes out where the source wrote `v = x;`, and
                #: writes to the copy go to the original (#27). That is safe
                #: only for a VALUE type, where the copy is indistinguishable
                #: from the source until the source changes. For a reference
                #: receiver -- a script class, `array<T>`, `dictionary` -- the
                #: copy is emitted as a statement and the slot keeps its own
                #: object.
                ref_receiver = (obj.data_type is not None
                                and self._is_reference_type(obj.data_type))
                if pop_this.kind == "list_elem":
                    self.list_values.setdefault(pop_this.offset, {})[pop_this.list_index] = args[0]
                elif (pop_this.is_ptr and pop_this.offset is not None
                        and not ref_receiver):
                    self._bind(pop_this.offset, args[0])
                elif (unnamed := self._value_pushed_temp()) is not None:
                    #: The 2010 engines copy a string into a fresh temp by
                    #: constructing it and then assigning, with the receiver
                    #: pushed BY VALUE: `PSF 1 ; ALLOC string ; PshV4 1 ;
                    #: opAssign ; LOADOBJ 1` is `return arg0;`. The receiver
                    #: is then the temp's atom, `string()`, and writing an
                    #: assignment to it gave Maestro Monster's
                    #: `string() = arg0; return string();` -- "Reference is
                    #: temporary". The temp simply takes the value.
                    self._bind(unnamed, args[0])
                else:
                    self._stmt(f"{obj.text} = {args[0].text};")
                self.value_reg = receiver
                return
            if meth in BINARY_OPERATORS and len(args) == 1:
                token, reflected = BINARY_OPERATORS[meth]
                left, right = ((args[0], obj) if reflected
                               else (obj, args[0]))
                result = Atom("call", f"({left.text} {token} {right.text})")
            elif meth in ("opIndex", "get_opIndex"):
                result = Atom("call",
                              f"{obj.text}[{', '.join(a.text for a in args)}]")
            elif meth == "opEquals" and len(args) == 1:
                result = Atom("call", f"({obj.text} == {args[0].text})")
            elif meth == "opCall":
                result = Atom("call",
                              f"{obj.text}({', '.join(a.text for a in args)})")
            elif meth == "opNeg":
                result = Atom("call", f"(-{obj.text})")
            elif meth == "opCom":
                result = Atom("call", f"(~{obj.text})")
            elif meth == "opNot":
                result = Atom("call", f"(!{obj.text})")
            elif meth == "opImplConv":
                result = obj
            elif meth == "opConv" and not args and ret is not None:
                # An explicit conversion. Called by name it is ambiguous when
                # the type converts to several things -- dictionaryValue has
                # one opConv per target, so `args["key"].opConv()` is
                # "Multiple matching signatures". The return type is the
                # conversion the source wrote: `int(args["key"])`.
                target = ret.format().removeprefix("const ").rstrip("&")
                result = Atom("call", f"{target}({obj.text})",
                              origin=obj.origin)
            elif meth == "opCmp" and len(args) == 1:
                self.cmp_pair = (obj, args[0])
                calltxt = f"{obj.text}.opCmp({args[0].text})"
                self.value_reg = Atom("call", calltxt)
                self.pending_value_call = calltxt
                self.pending_value_call_pos = self._pos()
                self._record_call(ins, calltxt, fr, ret)
                return
            if result is not None:
                if ret is not None:
                    result.is_ptr = ret.is_reference
                    result.data_type = ret
                # store into the hidden out-ref slot when the caller supplied one
                if has_out and pop_out is not None and pop_out.is_ptr \
                        and pop_out.offset is not None:
                    self._bind(pop_out.offset, result)
                else:
                    self.value_reg = result
                return
            # plain method call
            calltxt = f"{obj.text}.{meth}({', '.join(a.text for a in args)})"
            # From a const method, a non-const method is callable by its bare
            # name but not through `this.` (whose type is const there) --
            # touch.nvgt's `get_available() const` calls `is_available()`, and
            # the explicit form is "No matching signatures to
            # 'touch_gesture_manager::is_available() const'". Write it the way
            # the compiler accepted it.
            if (obj.text == "this" and self.fn.flags_byte & 1
                    and fr is not None and not fr.flags_byte & 1):
                calltxt = f"{meth}({', '.join(a.text for a in args)})"
            # The owner is `fr.object_type`, not the `cls` parsed out of the
            # name: a method's `Function.name` is the bare one (`reset`), so
            # `cls` is empty here and reading the base off it finds nothing.
            elif obj.text == "this" and self._calls_a_base_method(
                    fr.object_type.name if fr is not None
                    and fr.object_type is not None else cls, meth, ins.name):
                cls = (fr.object_type.name if fr is not None
                       and fr.object_type is not None else cls)
                # **A base class's method, through `this`, needs the base
                # named.** The call's operand resolved to a body owned by an
                # ancestor, and this class declares the name too -- so
                # `this.m()` would resolve to *this* class's override
                # instead, which for the same name is itself.
                #
                # Paladin's `person : interact` opens its override with
                # `interact::reset();`, which came out as `this.reset();`.
                # That is unbounded recursion: starting a new game died with
                # `Stack overflow` after 10,000 frames of `person::reset`,
                # from `create_room_passengers` building the first passenger.
                # It compiles, and nothing short of running it can see it.
                # `base::method()` was put to BGT before being emitted.
                calltxt = f"{cls}::{meth}({', '.join(a.text for a in args)})"
        else:
            qualified = (fr.namespace_ + "::" if fr and fr.namespace_ else "") + base
            # A namespaced class's generated factory carries no namespace of
            # its own, so constructing it from outside the namespace came out
            # bare (`engine(true)` -> "No matching symbol 'engine'"). A factory
            # IS the class (`fr.name == ret.obj_type.name`), so it takes the
            # class's namespace; a qualified name is valid inside it too (#22).
            if (fr is not None and not fr.namespace_ and ret is not None
                    and ret.obj_type is not None
                    and fr.name == ret.obj_type.name
                    and getattr(ret.obj_type, "namespace_", "")):
                qualified = ret.obj_type.namespace_ + "::" + base
            # A global function the enclosing class also has a method for
            # needs the global scope said out loud, or the method shadows it
            # and the compiler reports the wrong candidate: Crazy Party's
            # `Case::lanceMenu` calls the global 8-parameter `lanceMenu`, and
            # unqualified that read as a 6-parameter method called with 8
            # arguments. `::f(...)` was put to the compiler before being
            # emitted.
            if (fr is not None and fr.object_type is None and not fr.namespace_
                    and self._shadowed_by_enclosing_class(base)):
                qualified = "::" + base
            calltxt = f"{qualified}({', '.join(a.text for a in args)})"

        if has_out and pop_out is not None and pop_out.is_ptr \
                and pop_out.offset is not None:
            # result lands directly in the caller's slot
            #
            #: **A value type returned BY VALUE is still a call**, and this
            #: branch did not say so. A registered function returning one
            #: uses the stack return-address protocol -- the destination is
            #: pushed deepest, before the call -- so its result never passes
            #: through the value register, and only the register branch below
            #: recorded anything. So `invocations` never held it,
            #: `call_binds` is gated on that, and `_lost_calls` could not see
            #: such a call at all.
            #:
            #: `string` is the commonest such type in these games, which is
            #: what makes the hole wide: every `input_box`, `string_replace`
            #: or `get_item_name` whose result the original discards is a
            #: call the recovery drops with the store. rage room's `mainmenu`
            #: is the named instance -- the author's own source asks for a
            #: name, throws the answer away on the next line, and the
            #: recovery dropped the prompt with it, so choosing "change
            #: name" did nothing at all.
            self._record_call(ins, calltxt, fr, ret)
            self._bind(pop_out.offset, Atom("call", calltxt))
            #: A value-type return goes into its slot rather than the
            #: register, and the out arguments still need ordering: Sable's
            #: `use_affect` wrote `arg7 = __nvgt_out_3_64;` ahead of the
            #: `local_1 += affects[i].use(..., __nvgt_out_3_64)` that fills
            #: it. Registered AFTER the bind, so the bind's own text does
            #: not trigger it.
            if out_locals:
                self.deferred_out_calls[calltxt] = (ret, out_locals, self._pos())
        elif ret is not None and ret.format() != "void":
            self.value_reg = Atom("call", calltxt, is_ptr=ret.is_reference, data_type=ret)
            self.pending_value_call = calltxt
            self.pending_value_call_pos = self._pos()
            self._record_call(ins, calltxt, fr, ret)
            if out_locals:
                self.deferred_out_calls[calltxt] = (ret, out_locals, self._pos())
        else:
            #: A call with no result is written straight out, and nothing
            #: else records that it ran -- `invocation_sites` is kept for
            #: calls whose VALUE can be folded. `_reorders_side_effects`
            #: needs it all the same: `second_effect();` between a kept
            #: result and its test is the whole oracle shape.
            if not self.purity.is_pure_call(ins):
                self.effect_sites.add(self._pos())
            self._stmt(f"{calltxt};")

    def _alloc_callee_is_readable(self, ins: Instr) -> bool:
        """Is this `ALLOC`'s callee operand worth reading at all?

        One BGT engine translates it only when the allocated type is a
        SCRIPT object, so for a registered type it holds whatever the
        compiler left there. The engine's own test is the script-object
        flag; the equivalent here is whether the module DECLARES the type,
        which is the same question asked of the same module.

        An owner match was tried first and is the wrong test: the bogus
        callee this was found through is `random`, a global function with
        no owner at all, so "no owner, therefore a factory" waved it
        through. The engine does not ask about the callee; it asks about
        the type.
        """
        if not getattr(self.m, "alloc_callee_script_only", False):
            return True
        want = ins.type_ref
        if want is None:
            return True
        return any(c is want for c in (self.m.classes or ()))

    def _alloc(self, ins: Instr) -> None:
        tname = ins.type_ref.format_name() if ins.type_ref else f"type#{ins.qw_arg}"
        fr = ins.func_ref
        nparams = len(fr.param_types) if fr else 0
        # **An ALLOC's callee operand is not always a callee.** One BGT
        # engine (the 2012-07 build Screaming Strike ships) translates it
        # only when the allocated type is a SCRIPT OBJECT -- read out of its
        # own `TranslateFunction` at 0x418F6E:
        #
        #     cmp edi, 0x40 / jne            ; ALLOC
        #     FindObjectType(arg0)           ; the type
        #     test [type+0x84], 0x80000      ; a script object?
        #     je done                        ; if not, arg1 is left alone
        #     FindFunction(arg1)
        #
        # so for a registered type the operand is whatever the compiler put
        # there and means nothing to the reader. All fifty of that module's
        # ALLOCs read `6, 33`, which resolved to the engine's `random` -- two
        # parameters, so the simulation popped the destination as an argument
        # and the slot it should have written was never written. `_deref`
        # then answered `null` for a handle slot nothing had written, which
        # is that rule being right about a write it could not see, and the
        # compiler reported 22 errors of the form
        # `speak_interrupt(<null handle>)`.
        #
        # The owner-match check is the one this file already uses to settle
        # this operand -- it is what said `arg1 - 1` rather than `arg1`, by
        # going from 322 of 15,619 sites to all of them -- so a callee whose
        # owner is not the allocated type is not this type's constructor.
        # The arity then comes from the stack, where the destination is the
        # DEEPEST pushed value: everything above it is an argument.
        #
        # **Whatever the bogus callee's arity happens to be.** This was gated
        # on `nparams`, which held for Screaming Strike only because its
        # constant resolves to a two-parameter function. AngelScript 2.25 and
        # 2.26 builds write `ALLOC 4, 33` and `ALLOC 0, 11`, which resolve to
        # zero-parameter getters, so the rule never fired, the string literal
        # above the destination was popped AS the destination, and every
        # literal came out `"LWorks" = string();` with a `null` where it was
        # passed. An unreadable operand says nothing at all, including that
        # there are no arguments -- so `fr` is dropped with it.
        if not self._alloc_callee_is_readable(ins):
            fr = None
            # The destination is a slot ADDRESS. Values that are not
            # addresses, sitting above the nearest one, are arguments --
            # a string literal arrives that way, as the factory's
            # `const string&` pushed by `PshRPtr`, and so does a constant.
            #
            # When the top is itself an address it is ONE argument -- an
            # object built in a temp slot and passed by reference, which for
            # a registered type is the copy constructor. This used to take
            # the whole run of addresses minus one, which held for Screaming
            # Strike's `[local_7, tmp6]` and miscounts as soon as the
            # enclosing call has already pushed an address of its own:
            # zompocalypse's menu builds `add_item_tts(id, text)` as
            # `[VAR 4, PSF 7, PSF 1]`, and the run took two arguments, made
            # the first item's id the destination and passed `<?>`.
            nparams = _alloc_arity_from_stack(self.stack)
            #: **...unless what follows reads the slot the top address
            #: names.** The 2010 engines -- the 2010-07 beta and BGT 1.0
            #: itself -- copy a string by DEFAULT-constructing a heap object
            #: and then assigning into it:
            #:
            #:     PshRPtr                    ; the source, for opAssign
            #:     PSF 6 ; ALLOC string       ; the destination, on TOP
            #:     PshV4 6 ; string::opAssign
            #:
            #: so the address on top is the destination and the value below
            #: it belongs to the `opAssign`, not to the constructor. Read as
            #: a copy constructor it took the destination as its argument
            #: and the source as the destination, and Power Player's
            #: `"music\\" + list[0]` came out `list[0] = null; local_6 = <?>;`
            #: The next instruction pushing that very slot is the test: an
            #: argument built in a temp slot is passed on and destroyed, not
            #: immediately made the receiver of a call.
            if _alloc_destination_on_top(self.stack, self.instrs, self.k):
                nparams = 0
        # VM layout: [dest pushed first] [args reversed] (obj pushed by VM);
        # pops yield args in forward order, then the destination slot.
        args = [self._deref(self.stack.pop() if self.stack else Atom("raw", "<?>"))
                for _ in range(nparams)]
        dest = self.stack.pop() if self.stack else None
        txt = f"{tname}({', '.join(a.text for a in args)})"
        # `string(x)` where x is already a string expression -> just x
        if (tname in ("string",) and len(args) == 1
                and not args[0].text.startswith('""')):
            txt = args[0].text
            if fr and (fr.param_types[0].obj_type is None or
                       fr.param_types[0].obj_type.name != "string"):
                txt = f"{tname}({args[0].text})"
        if dest is not None and dest.kind == "list_elem":
            self.list_values.setdefault(dest.offset, {})[dest.list_index] = Atom("call", txt)
        elif dest is not None and dest.is_ptr and dest.offset is not None:
            # **An ALLOC-form construction writes the slot, and NOTHING
            # recorded that.** `slot_writes` is built from opcodes that name
            # a slot in an operand and `ALLOC` names its destination on the
            # STACK (pushed deepest, because the constructor pops its own
            # arguments first); `behaviour_writes` wants a `PSF` immediately
            # before the call, and here the `PSF` sits four instructions
            # back, before the literal and the factory:
            #
            #     PSF 1 ; STR "Product_Id" ; CALLSYS _string_factory_
            #           ; PshRPtr ; ALLOC string string::$beh0
            #
            # So this is the third place that answers "has this slot been
            # written since?", and it was the one blind to the commonest
            # object construction in the corpus. Recorded as the simulation
            # passes it, which is all `_stale_fold` needs: it asks whether a
            # write lies between a bind and a read, and every write before
            # the current position is already in.
            self.behaviour_writes.setdefault(dest.offset, []).append(self._pos())
            # Only the simulation knows an `ALLOC`'s destination, so the
            # site is recorded here for the NEXT pass to classify the slot.
            self.alloc_sites.setdefault(dest.offset, []).append(self._pos())
            # The atom as it really is, not as it is stored: `string(x)`
            # where x is already a string renders as x, so the VALUE is
            # whatever x was -- a literal is repeatable where a constructor
            # call is not, and that is the whole test.
            as_is = next((a for a in args if a.text == txt), None)
            if self.is_named_here(dest.offset) and not self._reused_object_slot(
                    dest.offset, as_is or Atom("call", txt)):
                self._emit_assign(dest.offset, Atom("call", txt))
            else:
                self.consumed_temps.discard(dest.offset)
                self.temps[dest.offset] = Atom("call", txt)
                self.temp_bound[dest.offset] = (self._pos(), self.stmt_count)
        elif dest is not None and dest.text:
            # destination is a property/global address (e.g. `wname = n`)
            self._stmt(f"{dest.text} = {txt};")
        else:
            self.value_reg = Atom("call", txt)

    def _calls_a_base_method(self, owner: str, name: str,
                             opcode: str = "CALL") -> bool:
        """Is this `this.name()` really a call to a BASE class's `name`?

        Three things have to hold. The function the operand resolved to must
        belong to an ancestor of the class this body is in; that class must
        declare the name as well, because where it does not the unqualified
        call already reaches the base's one and saying so adds nothing; and
        **the call must not be a virtual dispatch.**

        Only `derived_from` is walked, so an interface's methods -- reached
        through `interfaces` -- can never match here and cannot be pinned to
        a base by mistake.

        **The opcode is load-bearing, and this file used to say it was not.**
        It recorded that gating on it "kept `person::reset` qualified while
        letting `clock::reset` fall back to `this.reset()` ... although both
        sites disassemble to a plain `CALL`", and concluded the opcode was
        the wrong field. `clock::reset` really is a plain `CALL` of
        `interact::reset`, so a gate on the opcode keeps it qualified; that
        conclusion came from an experiment that was measuring something
        else, and taking it on trust left the bug below in place.

        What the opcode separates is a base call from an *override reached
        virtually*. `CALL` names one implementation; `CALLINTF` goes through
        the vftable, and the owner the module records for it is the class
        that first **declared** the method, not the one that will run:

            door::door    PshVPtr this ; CALL connection::connection
                          PshVPtr this ; CALLINTF interact::reset
            door::reset   PshVPtr this ; CALL connection::reset

        So `door()` is `super(); reset();` -- a virtual call that runs
        `door::reset` -- while `door::reset` is `connection::reset();`.
        Qualified alike, every derived constructor in Paladin came out as
        `super(); interact::reset();`, which runs the *base's* reset and
        nothing else. `door::reset` is what sets `connection_type = 1`, and
        `get_floor_of_residence` looks for exactly that, so no cabin could
        be matched to its floor and starting a new game died with `Index out
        of bounds` on `world[-1]`. Of 93 such sites in Paladin, 60 are
        `CALL` and 33 are `CALLINTF`.
        """
        if opcode == "CALLINTF":
            return False
        here = self.fn.object_type
        if here is None or not owner or owner == here.name:
            return False
        if not any(m is not None and m.name == name
                   for m in (here.methods or ())):
            return False
        base = getattr(here, "derived_from", None)
        seen = set()
        while base is not None and id(base) not in seen:
            seen.add(id(base))
            if base.name == owner:
                return True
            base = getattr(base, "derived_from", None)
        return False

    def _shadowed_by_enclosing_class(self, name: str) -> bool:
        """Does the class this body belongs to declare a method of this name?

        Only then does an unqualified call to a global function resolve to the
        wrong thing. Inherited methods shadow too, so the bases are walked.
        """
        owner = self.fn.object_type
        seen = set()
        while owner is not None and id(owner) not in seen:
            seen.add(id(owner))
            for method in owner.methods or ():
                if method is not None and method.name == name:
                    return True
            owner = getattr(owner, "derived_from", None)
        return False

    def _property_of_enclosing_class(self, name: str) -> bool:
        """Does the class this body belongs to declare a PROPERTY of this name?

        The property mirror of `_shadowed_by_enclosing_class`: a global
        VARIABLE read inside a method that has a member of the same name comes
        out unqualified and reads as the property, so `@this.pack = ::pack;`
        became `@pack = pack;` -- the property assigned to itself. Inherited
        properties shadow too, so the bases are walked (#30.1)."""
        owner = self.fn.object_type if self.fn is not None else None
        seen = set()
        while owner is not None and id(owner) not in seen:
            seen.add(id(owner))
            for prop in owner.properties or ():
                if prop and prop[0] == name:
                    return True
            owner = getattr(owner, "derived_from", None)
        return False

    def _funcdef_matching(self, fn) -> str:
        """The module's funcdef with this function's signature, if just one has it.

        Ambiguity is left alone rather than guessed: an unwrapped delegate
        does not compile, which is a visible failure, where the wrong funcdef
        would compile and bind the wrong callback.
        """
        if fn is None:
            return ""
        want = (fn.return_type.format(),
                tuple(p.format() for p in fn.param_types))
        hits = []
        for fd in getattr(self.m, "funcdefs", ()) or ():
            if fd is None:
                continue
            if (fd.return_type.format(),
                    tuple(p.format() for p in fd.param_types)) == want:
                hits.append((fd.namespace_ + "::" if fd.namespace_ else "") + fd.name)
        return hits[0] if len(hits) == 1 else ""

    def _funcdef_from_consumer(self) -> str:
        """The funcdef named by the parameter this delegate is passed into.

        A *registered* funcdef is not in the module's own list, and the module
        records every funcdef-typed value under the `_builtin_function_`
        placeholder, so neither the slot nor `_funcdef_matching` can name it.
        The call that consumes the delegate can: Crazy Party's
        `JoueurTerrain::setPf` binds `Terrain::callbackPf` and passes it to
        `pathfinder::set_callback_function`, whose parameter the BGT adapter
        has already named `pathfinder_callback` from the engine's own
        documentation.

        Only a registered type counts -- one the module does not declare as a
        class -- and only when the callee has exactly one such parameter, so
        there is nothing to choose between.
        """
        declared = {c.name for c in getattr(self.m, "classes", ()) or () if c}
        for ins in self.instrs[self.k + 1:]:
            if not ins.name.startswith("CALL"):
                continue
            fr = ins.func_ref
            if fr is None:
                return ""
            names = []
            for dt in fr.param_types:
                ot = dt.obj_type
                if (ot is None or ot.name in declared
                        or ot.name == "_builtin_function_"
                        or getattr(ot, "kind", "") != "app"):
                    continue
                names.append(ot.name)
            return names[0] if len(names) == 1 else ""
        return ""

    def _call_ptr(self, ins: Instr) -> None:
        self._flush_pending_call()
        off = _s16(ins.w_arg2)
        dt = self.var_types.get(off)
        type_name = dt.obj_type.name if dt and dt.obj_type else ""
        if not type_name:
            # The slot may carry no declared type -- BGT records a
            # funcdef-typed local under a placeholder that names no funcdef --
            # but the value in it does: `global_events[i]` is an element of an
            # `event@[]`, and that is what says the call takes one argument.
            value = self._slot_atom(off)
            if value.data_type is not None and value.data_type.obj_type is not None:
                type_name = value.data_type.obj_type.name
        fr = next((f for f in self.m.funcdefs if f.name == type_name), None)
        nparams = len(fr.param_types) if fr is not None else ins.w_arg
        ret = fr.return_type if fr is not None else None
        has_out = ret is not None and _needs_out_ref(ret)
        pop_out = self.stack.pop() if has_out and self.stack else None
        # **A funcdef's `&out` parameter is passed by reference, not by value.**
        # This popped and deref'd every argument uniformly, so an out slot came
        # out as its own value -- a freshly default-constructed string folded to
        # `""` -- and the call rendered `cb(n, "", "")`, which is "Output
        # argument expression is not assignable" and never fills the caller's
        # variables (#24). Out parameters now pass the slot (named) or a
        # synthesised out-local (unnamed), the same way `_call` does for a
        # direct call.
        raw_args = [self.stack.pop() if self.stack else Atom("raw", "<?>")
                    for _ in range(nparams)]
        args = []
        out_locals = []
        for index, raw in enumerate(raw_args):
            direction = (fr.in_out_flags[index]
                         if fr is not None and index < len(fr.in_out_flags) else 0)
            dt = fr.param_types[index] if fr is not None else None
            if (direction & 2 and raw.is_ptr and raw.offset is not None
                    and raw.offset > 0 and dt is not None):
                ooff = raw.offset
                if self.is_named_here(ooff):
                    args.append(self.var_atom(ooff))
                    out_locals.append(self.name_of(ooff))
                else:
                    local = f"__nvgt_out_{ooff}_{ins.pos}"
                    output_type = copy.copy(dt)
                    output_type.is_reference = output_type.is_readonly = False
                    as_handle = dt.is_object_handle
                    self._append_stmt(output_type.format(), f"{local};")
                    args.append(Atom("var", ("@" if as_handle else "") + local,
                                     data_type=output_type))
                    out_locals.append(local)
                    self.consumed_temps.discard(ooff)
                    self.temps[ooff] = Atom("var", local, data_type=output_type)
                    self.temp_bound[ooff] = (self._pos(), self.stmt_count)
                continue
            a = self._deref(raw)
            if fr is not None:
                a = self._normalize_arg(a, fr.param_types[index])
            args.append(a)
        callable_text = self._slot_atom(off).text.lstrip("@")
        calltxt = f"{callable_text}({', '.join(a.text for a in args)})"
        if has_out and pop_out is not None and pop_out.offset is not None:
            self._bind(pop_out.offset, Atom("call", calltxt))
        elif ret is not None and ret.format() != "void":
            self.value_reg = Atom("call", calltxt, is_ptr=ret.is_reference, data_type=ret)
            self.pending_value_call = calltxt
            self.pending_value_call_pos = self._pos()
            self._record_call(ins, calltxt, fr, ret)
            if out_locals:
                self.deferred_out_calls[calltxt] = (ret, out_locals, self._pos())
        else:
            self._stmt(f"{calltxt};")

    # -- branches -----------------------------------------------------------

    def _sparse_switch_pattern(self, index):
        """Recognize the compiler's high guard / equality dispatch / default.

        Require a shared switch exit in the case tails. Ordinary comparison
        chains and partially recognized mixed table dispatches remain intact.
        """
        if index + 4 >= len(self.instrs):
            return None
        high, guard = self.instrs[index:index + 2]
        if high.name not in ("CMPIi", "CMPIu") or guard.name != "JP":
            return None
        default = _jump_target(guard)
        cases = []
        cursor = index + 2
        while cursor + 1 < len(self.instrs):
            compare, branch = self.instrs[cursor:cursor + 2]
            if (compare.name != high.name or compare.w_arg != high.w_arg
                    or branch.name != "JZ"):
                break
            value = _s32(compare.dw_arg) if high.name == "CMPIi" else compare.dw_arg
            cases.append((value, _jump_target(branch)))
            cursor += 2
        if (not cases or cursor >= len(self.instrs)
                or self.instrs[cursor].name != "JMP"
                or _jump_target(self.instrs[cursor]) != default
                or len({value for value, _ in cases}) != len(cases)
                or max(value for value, _ in cases) !=
                   (_s32(high.dw_arg) if high.name == "CMPIi" else high.dw_arg)):
            return None
        entries = sorted({target for _, target in cases} | {default})
        if entries[0] <= self.instrs[cursor].pos:
            return None
        join = self._switch_join(entries, [t for _, t in cases], default)
        if join is None:
            return None
        return cursor + 1, cases, default, join, _s16(high.w_arg)

    def _switch_join(self, entries, targets, default):
        """Where the arms of a switch rejoin, or None if this is not one.

        `entries` are the arm positions with the default's among them,
        `targets` every case's target, `default` the default's position. An
        arm that ends in a forward `JMP` past the last entry is leaving the
        switch, and they must all leave to the same place -- that place is
        the switch's end.

        Two of the compiler's own rules decide the awkward cases, and both
        were costing whole bodies:

        * **A jump to the function's `RET` is a `return`, not a second
          exit.** Every `return` is emitted as a jump to the function's
          single exit, which runs only cleanup before `RET`. Counted as a
          join it gives two where the matcher wants one, and
          `number_key_pressed` was given up on whole for it, in two titles:
          the span the default's position closes is the LAST ARM, and that
          arm ended with the `else`-skip of an `if` inside it
          (`SetV1 ; CpyVtoR4 ; JMP -> RET`, a `return true;`).
        * **A switch whose every arm returns has no join at all.** That is
          ordinary -- `type_effectiveness` is twenty such switches in a row,
          every arm a `return <double>` -- and its end is the default's
          position, because with no `default:` written the compiler emits
          the default label and the break label as one. Where the source
          *does* write a `default:`, that label is an arm and sits inside
          the switch rather than after it, so the case is refused instead.

        This used to be computed in three places, and the first of those
        rules was added to one of them.
        """
        joins = []
        for begin, end in zip(entries, entries[1:]):
            body = [op for op in self.instrs
                    if begin <= op.pos < end and op.name not in SKIP_OPS]
            if not (body and body[-1].name == "JMP"
                    and _jump_target(body[-1]) >= entries[-1]):
                continue
            target = _jump_target(body[-1])
            landing = self.pos_of.get(target)
            if landing is not None and self.instrs[landing].name == "RET":
                continue                      # a `return`, not a join
            joins.append(target)
        if not joins:
            return None if default in set(targets) else default
        return joins[0] if len(set(joins)) == 1 else None

    def _dense_switch_pattern(self, index):
        """Recognize the compiler's jump-table dispatch.

        A `switch` over a dense range compiles to a bounds check, a
        normalisation and a computed jump into a table of unconditional jumps,
        one per value:

            CMPIi arg0, 31 ; JP  after        high bound
            CMPIi arg0, 1  ; JS  after        low bound
            CMPIi arg0, 12 ; JP  next_range   this table's own high bound
            SUBIi v1, arg0, 1                 normalise to zero
            JMPP  v1                          jump to table[v1]
            JMP case1 / JMP case2 / JMP default / ...

        So the table is the run of jumps after `JMPP`, entry *i* is the value
        `i + offset` where the `SUBIi` supplies the offset, and the value
        switched on is that instruction's *source* rather than the normalised
        slot. Unrecognised, each table entry prints as `goto` -- which
        AngelScript has no keyword for, so every one of them is an error: 26 of
        Paladin's 28 and 50 of Psycho Strike's, all in nine bodies.

        The result is the same tuple the sparse form produces, so everything
        downstream is shared.
        """
        table = self._dense_table(index)
        if table is None:
            return None
        cursor, cases, default, selector, next_range = table

        # One source `switch` over scattered values compiles to SEVERAL dense
        # tables, each guarded by its own range check and jumping to the next
        # range when the value is outside it. Read as one table each, the
        # first switch's extent swallows the later ranges' bodies -- they come
        # out as `return` statements with no `case` above them, which compiles
        # and answers the wrong thing. So follow the chain and merge.
        # This table's OWN range guard, as opposed to the ones bounding the
        # whole switch: `CMPIi arg0, 3 ; JP next_range`. If the chain turns
        # out to be one table it stays, because its target is then the
        # switch's own exit and the `if` it produces is correct. If tables
        # merge, it is wrong -- see where it is registered below.
        own_guard = next((i for i in range(index - 1, max(-1, index - 9), -1)
                          if self.instrs[i].name in ("JP", "JS", "JNS", "JNP")),
                         None)
        seen = {index}
        merged = False            # a dense table OR an equality tail
        while next_range is not None:
            following = self.pos_of.get(next_range)
            if following is None:
                break
            nxt = next((i for i in range(following, min(following + 12, len(self.instrs)))
                        if self.instrs[i].name == "JMPP"), None)
            if nxt is None or nxt in seen:
                # The chain's last link need not be another table: a single
                # remaining value is an equality compare, not a range.
                link = self._equality_chain(following, cursor, selector, default)
                if link is None:
                    break
                cursor, more_cases, next_range = link
                merged = True
                cases += [case for case in more_cases if case[1] != default]
                continue
            # **Stop at a switch BOUNDARY rather than merging across
            # it.** The last table of a switch sends out-of-range values
            # to its own default, which with no `default:` is the break
            # label -- i.e. straight past the arms to wherever the next
            # statement begins. When that statement is another `switch`,
            # `next_range` lands on its prologue and a `JMPP` turns up
            # within a dozen instructions, so the chain walk reads two
            # unrelated switches as one. `type_effectiveness` is twenty
            # consecutive switches and `cursor` grew to instruction 622
            # of 984 while the entries it is checked against still sat at
            # 0x42, which is what made the backward-entry guard below
            # fire -- the guard was right and the merge had over-reached.
            #
            # What separates the two is what lies in the gap, and the
            # compiler decides it: one switch's tables are separated by
            # the next range's guard and nothing else.
            if any(op.name not in RANGE_GUARD_OPS
                   for op in self.instrs[cursor:nxt]):
                break
            more = self._dense_table(nxt)
            if more is None or more[3] != selector:
                break
            seen.add(nxt)
            merged = True
            cursor = max(cursor, more[0])
            cases += [case for case in more[1] if case[1] != default]
            next_range = more[4]
        # The tables merged in are inside the span the switch handler skips
        # (`self.k + 1` to `cursor`), so they never dispatch on their own; no
        # separate bookkeeping is needed, and `skip_indexes` does not exist
        # yet when this runs.
        if not cases:
            return None

        entries = sorted({target for _, target in cases} | {default})
        if entries[0] <= self.instrs[cursor - 1].pos:
            return None                   # a table entry jumping backwards
        join = self._switch_join(entries, [t for _, t in cases], default)
        if join is None:
            return None
        # **A merged chain must lose the first table's own range guard.** The
        # guards before `JMPP` are simulated as ordinary branches -- only the
        # span *after* it is skipped -- so that guard survives the merge as a
        # real `if`, and its target is `next_range`, which merging has just
        # moved *inside* the switch. Every case the later tables contributed
        # then sits inside `if (arg0 <= 3)` and cannot be reached:
        #
        #     switch (day) { case 1..3, case 20, case 21, case 30, case 31 }
        #
        # came back with all seven cases, correctly merged, wrapped in
        # `if (arg0 <= 3)` -- so `scattered_switch(21)` answered the default.
        # The case list was right, which is why this survived the fix that
        # introduced the merge: a count can be right while the program is
        # wrong, and only running it says which.
        #
        # One table keeps its guard, because then the guard's target *is* the
        # switch's exit and the `if` is simply a redundant bound.
        if merged and own_guard is not None:
            self.merged_switch_guards.add(own_guard)
        return cursor, cases, default, join, selector

    def _equality_chain(self, index, cursor, selector, default):
        """The tail of a switch chain written as compares rather than a table.

        A `switch` over scattered values compiles to one dense table per
        dense range, each guard sending the value on to the next. Where a
        range holds a *single* value there is no table to build, so the
        compiler emits the compare directly:

            CMPIi v35, 27 ; JZ case27
            JMP   exit                       the switch's own default

        Read as a table that is not there, the chain simply stops, and the
        compare is left behind as a branch to the switch's exit -- a block the
        switch handler has already consumed, so it is a `goto` to a label that
        is never emitted. One source `switch` in Super Egg Hunt's
        `submit_score` is exactly this: `case 1..3` as a table, `case 27`
        as a compare.

        Returns `(cursor, cases, next range)`, or None when this is not that
        shape. Two conditions keep it honest: the compare must test the
        selector the table normalised, and the chain must begin exactly where
        the table's entries ended. The second matters because `cursor` is the
        span the switch handler skips -- extending it to a block that is not
        adjacent would swallow whatever lies between.
        """
        if index != cursor:
            return None
        cases = []
        while index + 1 < len(self.instrs):
            compare, jump = self.instrs[index], self.instrs[index + 1]
            if (compare.name not in ("CMPIi", "CMPIu")
                    or _s16(compare.w_arg) != selector or jump.name != "JZ"):
                break
            target = _jump_target(jump)
            if target is None:
                return None
            cases.append((_s32(compare.dw_arg), target))
            index += 2
        if not cases:
            return None
        # The fall-through is where a value matching nothing here goes: the
        # switch's own default, or the next link of the chain.
        tail = self.instrs[index] if index < len(self.instrs) else None
        if tail is None or tail.name != "JMP":
            return None
        following = _jump_target(tail)
        return index + 1, cases, None if following == default else following

    def _dense_table(self, index):
        """One jump table: (end index, cases, default, selector, next range).

        `next range` is where the guard sends a value outside this table's
        range, which is where the next table of the same switch lives.
        """
        jmpp = self.instrs[index]
        if jmpp.name != "JMPP":
            return None
        targets = []
        cursor = index + 1
        while cursor < len(self.instrs) and self.instrs[cursor].name == "JMP":
            targets.append(_jump_target(self.instrs[cursor]))
            cursor += 1
        if len(targets) < 2 or any(target is None for target in targets):
            return None

        # The normalisation immediately before, if any: it names both the
        # value switched on and the first entry's label.
        selector = _s16(jmpp.w_arg)
        offset = 0
        previous = self.instrs[index - 1] if index else None
        if (previous is not None and previous.name in ("SUBIi", "ADDIi")
                and _s16(previous.w_arg) == selector):
            selector = _s16(previous.w_arg2)
            delta = _s32(previous.dw_arg)
            offset = delta if previous.name == "SUBIi" else -delta

        # **The table is as long as its range, not as long as the run of
        # jumps.** The arms follow the table directly, and an arm that is
        # only a `break` is a `JMP` too -- so The Gate's
        # `character::set_state`, a `switch` over 0..12 whose case 8 arm is
        # exactly that, read as FOURTEEN entries. Case 8 then pointed back
        # into its own table, the backward-entry guard refused, and the
        # whole body was given up on: no character ever changed state, so
        # enemies never died and movement went through the wrong state.
        # The upper bound is in the guard -- `CMPIi sel, 12 ; JP` -- and the
        # nearest (smallest) one is this table's own; a longer run is cut
        # to it, and a shorter one is left exactly as it was.
        selector_slot = _s16(jmpp.w_arg)
        normaliser = self.instrs[index - 1] if index else None
        if (normaliser is not None and normaliser.name in ("SUBIi", "ADDIi")
                and _s16(normaliser.w_arg) == selector_slot):
            switched = _s16(normaliser.w_arg2)
            low = (_s32(normaliser.dw_arg) if normaliser.name == "SUBIi"
                   else -_s32(normaliser.dw_arg))
            uppers = []
            window = self.instrs[max(0, index - 8):index]
            for prev, op in zip(window, window[1:]):
                if (op.name in ("JP", "JNP") and prev.name in ("CMPIi", "CMPIu")
                        and _s16(prev.w_arg) == switched):
                    uppers.append(_s32(prev.dw_arg) if prev.name == "CMPIi"
                                  else prev.dw_arg)
            if uppers:
                length = min(uppers) - low + 1
                if 2 <= length < len(targets):
                    targets = targets[:length]
                    cursor = index + 1 + length

        # The guards before it: the last one skips this table's own range, the
        # ones before it bound the switch as a whole.
        guards = [op for op in self.instrs[max(0, index - 8):index]
                  if op.name in ("JP", "JS", "JNS", "JNP")]
        next_range = _jump_target(guards[-1]) if guards else None

        # **Where the guards agree, they name the default outright.** A
        # switch that is one table has no next range to be sent to, so every
        # guard jumps to the same place and that place is the default. Say so
        # rather than counting.
        #
        # Counting is what was here, on the argument that the compiler fills
        # a range's gaps with the default label -- true, and bounded: it
        # starts a new table when `values[n-1] + 5 < values[n]`, read out of
        # `asCCompiler::CompileSwitchStatement`, so a run of filler is at
        # most four. But several case labels stacked on one body,
        #
        #     case 1: case 2: case 3: speak("..."); break;
        #
        # put that arm in the table as many times, and nothing stops a real
        # case outnumbering the gaps. Manamon 2 has two: `ms_davidson`'s
        # table is `[38, 45, 45, 52, 59, 66, 144]` with the default at 0x95,
        # which is not in the table at all -- counted, the default became the
        # arm two cases share, and the real default arm was dropped. It
        # compiles, it runs, and a dialogue function answers the wrong line.
        counts = collections.Counter(targets)
        default, repeats = counts.most_common(1)[0]
        guard_targets = {_jump_target(op) for op in guards}
        if len(guard_targets) == 1:
            default = next(iter(guard_targets))
        elif repeats == 1:
            # No repeated entry and the guards disagree: this table is a link
            # in a chain, so it has no default of its own and the outermost
            # guard -- the one bounding the whole switch -- supplies it.
            if not guards:
                return None
            default = _jump_target(guards[0])
        cases = [(value + offset, target)
                 for value, target in enumerate(targets) if target != default]
        return cursor, cases, default, selector, next_range

    def _begin_switch(self, ins: Instr) -> bool:
        """Recognize the guarded dense jump-table protocol, without guessing."""
        if self.k < 5:
            return False
        high, high_jump, low, low_jump, subtract = self.instrs[self.k - 5:self.k]
        if (high.name not in ("CMPIi", "CMPIu") or high_jump.name != "JP"
                or low.name not in ("CMPIi", "CMPIu") or low_jump.name != "JS"
                or subtract.name != "SUBIi" or subtract.w_arg != ins.w_arg
                or high.w_arg != low.w_arg or high.w_arg != subtract.w_arg2
                or _jump_target(high_jump) != _jump_target(low_jump)):
            return False
        table = []
        for index in range(self.k + 1, len(self.instrs)):
            entry = self.instrs[index]
            if entry.name != "JMP":
                break
            table.append((index, _jump_target(entry)))
        minimum = _s32(subtract.dw_arg)
        if not table or minimum != _s32(low.dw_arg) or minimum + len(table) - 1 != _s32(high.dw_arg):
            return False
        default = _jump_target(low_jump)
        entries = sorted({target for _, target in table} | {default})
        if entries[0] <= self.instrs[table[-1][0]].pos:
            return False
        join = self._switch_join(entries, [t for _, t in table], default)
        if join is None:
            return False
        self.events = [e for e in self.events if e.pos not in (high_jump.pos, low_jump.pos)]
        self.events.append(Event("switch", ins.pos,
            (self._slot_atom(_s16(subtract.w_arg2)).text,
             [(minimum + index, target) for index, (_, target) in enumerate(table)], default, join)))
        self.skip_indexes.update(index for index, _ in table)
        return True

    def _branch(self, ins: Instr) -> None:
        self.pending_value_call = None
        target = _jump_target(ins)
        cond = self._taken_condition(ins)
        if target > self._pos():
            self.object_branch_snapshots.setdefault(target, {}).update({
                off: value for off, value in self.temps.items()
                if value.kind != "null" and off in self.var_types
                and self.var_types[off].obj_type is not None})
            cond = _negate_cond(cond)
        self.events.append(Event("branch", self._pos(), (cond, target)))

    def _declared_numeric(self, text: str) -> bool:
        """Is this text a bare slot name whose declaration is a number?"""
        if not re.fullmatch(r"[A-Za-z_]\w*", text):
            return False
        off = next((o for o, n in self.var_names.items() if n == text), None)
        dt = self.var_types.get(off) if off is not None else None
        return (dt is not None and dt.obj_type is None
                and dt.token_type in NUMERIC_TOKENS)

    def _as_bool_text(self, text: str, atom: Optional[Atom] = None) -> str:
        """Make this condition text something the engine accepts as a bool.

        Two ways in, because the text does not always still belong to its atom.
        When it does, `_normalize_arg` types it. When `_unwrap_bool` has peeled
        a `(x ? 1 : 0)` wrapper off, what is left is the bare inner expression
        with no atom to ask -- and if that is a numerically-typed slot, peeling
        turned a valid condition into an `int` one. So a bare name is looked up
        among the slots and converted by its declared type.
        """
        if atom is not None and text == atom.text:
            return self._normalize_arg(atom, DataType(token_type=67)).text
        if self._declared_numeric(text):
            return f"({text} != 0)"
        return text

    def _taken_condition(self, ins: Instr) -> str:
        """Condition under which a jump instruction transfers control."""
        op = JUMP_OPS[ins.name]
        if op in ("==", "!=") and _handle_comparison(self.cmp_pair,
                                                     self.cmp_is_handle):
            op = "is" if op == "==" else "!is"
        self.cmp_is_handle = False
        if self.cmp_pair is not None:
            a, b = self.cmp_pair
            self.cmp_pair = None
            # A comparison against a bool literal is just the value or its
            # negation: `x == true` -> x, `x == false` -> !x, `x != true` -> !x,
            # `x != false` -> x. _negate_cond also cancels a double negation, so
            # `!(getf()) == false` collapses to `getf()`.
            if op in ("==", "!="):
                left, right = _unwrap_bool(a.text), _unwrap_bool(b.text)
                for lit, other, atom in ((right, left, a), (left, right, b)):
                    if lit not in ("true", "false"):
                        continue
                    keep = (op == "==") == (lit == "true")
                    # Dropping the comparison leaves the operand *as the
                    # condition*, so a numerically-typed one still has to be
                    # read as a bool. `x == false` became `!x` and `x == true`
                    # became `x`, which is an error on an int slot -- and the
                    # same operand two lines earlier, reached through the
                    # value register, converted correctly. All 7 of Paladin's
                    # came through here: `if (!local_3)`, `if (local_26)`,
                    # `(local_3 ? 1 : 0)` and the `||` that held one.
                    other = self._as_bool_text(other, atom)
                    return other if keep else _negate_cond(other)
            cond = f"({a.text} {op} {b.text})"
            # drop the wrapping parens the binop simulation added
            if a.text.startswith("(") and a.text.endswith(")"):
                cond = f"{a.text} {op} {b.text}"
        else:
            v = self._normalize_arg(self.value_reg, DataType(token_type=67)).text if op in ("==", "!=") else self.value_reg.text
            if v == "1":
                v = "true"
            elif v == "0":
                v = "false"
            cond = v if op in ("==", "!=") else f"({v} {op} 0)"
            if op == "!=":
                cond = v
            elif op == "==":
                cond = f"!({v})"
            else:
                cond = f"({v} {op} 0)"
        return cond

    def _emit_global_write_special(self) -> None:  # pragma: no cover
        pass

    def _begin_ref_cast(self, ins: Instr) -> bool:
        """Recognise the compiler's null-safe reference cast, `cast<T@>(x)`.

            CmpPtr x, null / JZ L          x null?  then the result is null
            PshVPtr x / CALL* opCast       else ask x to convert itself
            STOREOBJ d / JMP J
            L: ClrVPtr d
            J: ...                          d is the cast result

        Walked linearly the null arm is simulated last and wins, so
        `cast<pack_file@>(sound_default_pack).pack_name` read
        `null.get_pack_name()`. Every instruction of the shape is checked; any
        deviation leaves it to the general branch handling.
        """
        k, code = self.k, self.instrs
        if k + 6 >= len(code):
            return False
        x, null_slot = _s16(ins.w_arg), _s16(ins.w_arg2)
        jz, push, call, store, jmp, clear = code[k + 1:k + 7]
        held = self.temps.get(null_slot)      # ClrVPtr binds a `null` constant
        null_known = held is not None and (held.kind == "null" or held.text == "null")
        if not (null_known and jz.name == "JZ" and push.name == "PshVPtr"
                and _s16(push.w_arg) == x
                and call.name in ("CALL", "CALLSYS", "CALLINTF")
                and call.func_ref is not None
                and call.func_ref.name in ("opCast", "opImplCast")
                and store.name == "STOREOBJ" and jmp.name == "JMP"
                and clear.name == "ClrVPtr" and _s16(clear.w_arg) == _s16(store.w_arg)
                and _jump_target(jz) == clear.pos
                and k + 7 < len(code) and _jump_target(jmp) == code[k + 7].pos):
            return False
        ret = call.func_ref.return_type
        target = ret.format().removeprefix("const ").rstrip("&")
        if not target.endswith("@"):
            target += "@"
        source = self._compared(x)            # the cast consumes x
        self._flush_pending_call()
        self._bind(_s16(store.w_arg),
                   Atom("call", f"cast<{target}>({source.text})", data_type=ret))
        self.skip_indexes.update(range(k + 1, k + 7))
        return True

    def _begin_bool_merge(self, ins: Instr) -> bool:
        """Recognize the compiler's short-circuit A&&B / A||B value merge."""
        if ins.name not in JUMP_OPS or self.k + 2 >= len(self.instrs):
            return False
        setv, jump = self.instrs[self.k + 1:self.k + 3]
        if setv.name not in ("SetV1", "SetV2", "SetV4") or jump.name != "JMP":
            return False
        expected = _s32(setv.dw_arg)
        if expected not in (0, 1) or _jump_target(ins) <= ins.pos:
            return False
        merge_pos = _jump_target(jump)
        merge_idx = self.pos_of.get(merge_pos)
        if merge_idx is None:
            return False
        # **A handle release can sit on the merge point**, and it says nothing
        # about the shape. The last operand of `interact_in_location`'s
        # ten-term `&&` lands on `FREE 4` -- the chain borrowed the array
        # element and the compiler released it exactly there -- while every
        # earlier merge in the same chain lands straight on its `CpyVtoR4`:
        #
        #     0x13C CpyVtoV4 v8 <- v7
        #     0x13E FREE 4            <- the jump target
        #     0x140 CpyVtoR4 v8       <- the merge
        #
        # Declining the merge detached the final operand from the chain and
        # the `return true` went with it, so the recovered test was
        # `if (interacts[i].type != 16) return true;` -- every interact that
        # is not type 16 blocks the player, in every direction, from the
        # moment a map is entered. The other nine terms, `is_solid` among
        # them, were emitted as an `if` with two empty arms and dropped.
        #
        # `merge` is only ever used as a lower bound on position, so the
        # recorded `finish_pos` stays the jump target; only the instruction
        # the *shape* is read from moves.
        shape_idx = merge_idx
        while (shape_idx < len(self.instrs)
               and self.instrs[shape_idx].name in ("FREE", "SUSPEND")):
            shape_idx += 1
        if shape_idx >= len(self.instrs):
            return False
        merge_ins = self.instrs[shape_idx]
        result_dest = _s16(setv.w_arg)
        # `&&` / `||` produce a bool. The same shape with a non-bool
        # destination is a ternary over constants -- basic_character_
        # controller's `right ? HANDEDNESS_RIGHT : HANDEDNESS_LEFT` (1 and 0)
        # read as `is_right_handed || 0`, which does not convert to the enum.
        # Only an ENUM or object destination rules it out: the compiler reuses
        # int temporaries for bools, so an int-typed slot is still an `&&`
        # (form.bgt's `@cb != null && cb(f, ..., {...}) == 1`).
        dest_type = self.var_types.get(result_dest)
        if dest_type is not None and dest_type.obj_type is not None:
            return False
        # ...and neither does type alone: basic_character_controller's
        # `right ? RIGHT : LEFT` has an int temporary too. Structure settles
        # it -- in `a || b` the other arm COMPUTES b, while a ternary over
        # constants has a single constant store there. (`x || false` is not
        # something anyone writes.)
        other_start = self.pos_of.get(_jump_target(ins))
        if other_start is not None:
            other = [op for op in self.instrs[other_start:merge_idx]
                     if op.name != "SUSPEND"]
            if (len(other) == 1 and other[0].name in ("SetV1", "SetV2", "SetV4")
                    and _s16(other[0].w_arg) == result_dest):
                return False
        finish_pos = merge_pos
        if merge_ins.name == "CpyVtoV4" and _s16(merge_ins.w_arg2) == result_dest:
            # The result is stored into another slot and read later -- a named
            # `bool b = A && B` used in an `if`, a ternary or an expression, not
            # a value fed straight to the register. The CpyVtoV4 at the merge
            # folds (A op B) into the stored slot (see the CpyVtoV4 handler), and
            # every later read of that slot sees the whole value, however far.
            # Only when the stored slot is a bool: the same shape storing a uint
            # is a ternary over values, which _begin_value_merge handles -- and
            # folding it as `A op uint` gave "No conversion from 'uint' to
            # 'bool'". A short-circuit's value is always a bool.
            stored = _s16(merge_ins.w_arg)
            b_type = self.var_types.get(stored)
            if ((b_type is None or b_type.format() != "bool")
                    and not self._tested_as_bool(stored, shape_idx + 1)):
                # Typing is not the only evidence, and on a compiler scratch
                # slot it is the weaker one: `slot_types` reads widths, and
                # `SetV4` is as true of an int as of a bool. The bytecode says
                # it outright when the stored value is tested with `JLow*`,
                # which tests the low byte -- the bool protocol and nothing
                # else. Without this, `dynamic_menu::run_extended`'s
                # `stick.get_y() < -100 && !stick_moved` was declined here,
                # emitted as an `if` with two empty arms, and dropped out of
                # the condition it belonged to: the recovered menu read
                # `key_pressed(KEY_UP) || key_pressed(KEY_I) || true` and the
                # arrow keys did nothing.
                return False
        elif merge_ins.name != "CpyVtoR4" or _s16(merge_ins.w_arg) != result_dest:
            return False
        taken = self._taken_condition(ins)
        self.pending_value_call = None
        first = taken if expected == 0 else _negate_cond(taken)
        self.bool_merges.append({"first": Atom("call", first), "dest": result_dest,
                                 "merge": finish_pos,
                                 "op": "&&" if expected == 0 else "||"})
        self.skip_indexes.update((self.k + 1, self.k + 2))
        return True

    def _merge_load(self, merge_idx: int, dest: int) -> int:
        """Where a merge's value is read, which is not always the label.

        `_short_circuit_slots` looks for `<jump> ; SetV dest,0|1 ; JMP merge`
        and then asks whether the instruction AT `merge` loads `dest`. Psycho
        Strike's `home::reset_rebels` is that shape with one instruction in
        between:

            JLowNZ -> L1 ; SetV4 2,0 ; JMP -> L2
            L1: ... opIndex ... RefCpyV 3 ; ... ; CpyVtoV4 2,4
            L2: FREE 3            <- the arm's borrowed array handle
                CpyVtoR4 2        <- ...and the load, one further on

        The arm opened a scope, so the compiler releases what that scope
        borrowed before the merge reads anything -- the same reason a `break`
        emits its destructors before its own `JMP`. Reading the label alone
        therefore missed the merge, and slot 2 was forced to be a variable in
        a body where it serves the loop bound *and* both operands of the
        `&&`, so the condition collapsed to
        `if ((local_2 != 0) && (local_2 != 0))`: which rebels get removed is
        wrong.

        Only cleanup that cannot touch `dest` is skipped (`_ARM_CLEANUP`). A
        `FREE` of `dest` itself is not cleanup before the merge, it is the end
        of that value's life, so the run stops there.
        """
        index = merge_idx
        while index + 1 < len(self.instrs):
            op = self.instrs[index]
            if op.name not in _ARM_CLEANUP:
                break
            if op.name in ("FREE", "ClrVPtr") and _s16(op.w_arg) == dest:
                break
            index += 1
        return index

    def _short_circuit_slots(self) -> set[int]:
        """Slots the compiler carries a short-circuit `&&` / `||` value through.

        Recognised from the bytecode alone, because this has to be known
        *before* the simulation decides which slots are variables -- and a
        slot that holds half of an `&&` is never one of the source's own
        locals, whatever a declaration order suggests.

        The shape is the one `_begin_bool_merge` consumes: a conditional jump
        over `SetV<dest>, 0|1` and a `JMP` to the merge, where the merge
        either loads `dest` into the value register or copies it onward. Two
        kinds of slot are the compiler's and not the source's:

        * `dest`, which the merge's value arrives in on both paths;
        * every slot the *arm* writes, which holds a piece of the right-hand
          operand and exists only while that operand is being computed.

        **The slot the jump tested is deliberately NOT one of them**, and
        that distinction is the whole difference between this working and
        doing harm. The left-hand operand is usually a perfectly ordinary
        local -- `int d = get_total_distance(a, b); if (d > limit && ...)` --
        so excluding it unforces a real variable and the value folds into
        each of its reads instead. Measured on Super Egg Hunt that cost three
        duplicated calls: `sound_pool` ran `get_total_distance` twice, a menu
        ran its item callback twice, and the "erase all data" confirmation
        asked *twice* while the branch that chose the other wording of the
        prompt vanished. Those read as ordinary code and are not ordinary
        code, which is the failure mode this whole file is organised around.

        Shape-only: no type test, no simulation state, since this has to be
        known before the simulation starts. A false positive costs a slot its
        forced name, which the fold rules and the duplicate-fold count still
        guard; a false negative costs a condition its meaning, which nothing
        downstream can see.

        **The two kinds are kept apart in `merge_dests`**, because the fold
        rules may exempt the operands and must not exempt a destination: a
        destination may be a source variable the compiler REUSED, since the
        merge's result is that variable's value. Psycho Strike's
        `find_likely_request` is one -- `int local_1 = -1;` lives in the slot
        its `||` stores into -- and exempting it folded the conditional
        stores away and returned `(arg0.bordum >= 100) || false`.
        """
        slots: set[int] = set()
        #: filled as we go, so one call to this method answers both
        self.merge_dests: set[int] = set()
        #: **Every instruction position that defines a merge's destination**,
        #: which `_web_is_a_variable` has to exclude. A web is a variable
        #: when more than one definition reaches one read -- and a
        #: short-circuit destination has exactly two, the `SetV dest,0|1`
        #: and the arm's store, so it would qualify and stop folding. The
        #: structurer then loses every condition built that way.
        self.sc_defs: set[int] = set()
        for k, ins in enumerate(self.instrs):
            if ins.name not in JUMP_OPS or k + 2 >= len(self.instrs):
                continue
            setv, jump = self.instrs[k + 1:k + 3]
            if setv.name not in ("SetV1", "SetV2", "SetV4") or jump.name != "JMP":
                continue
            if _s32(setv.dw_arg) not in (0, 1) or _jump_target(ins) <= ins.pos:
                continue
            merge_idx = self.pos_of.get(_jump_target(jump))
            if merge_idx is None:
                continue
            dest = _s16(setv.w_arg)
            merge_ins = self.instrs[self._merge_load(merge_idx, dest)]
            loads_dest = (merge_ins.name in ("CpyVtoR4", "CpyVtoR8")
                          and _s16(merge_ins.w_arg) == dest)
            stores_dest = (merge_ins.name in ("CpyVtoV4", "CpyVtoV8")
                           and _s16(merge_ins.w_arg2) == dest)
            if not (loads_dest or stores_dest):
                continue
            slots.add(dest)
            self.sc_defs.add(setv.pos)
            #: **A destination may be a source variable the compiler
            #: REUSED**, since the merge's result is that variable's value.
            #: An arm-only slot cannot be: it holds a piece of the
            #: right-hand operand and exists only while it is computed. The
            #: fold rules may exempt the second and not the first -- see
            #: `merge_operands`.
            self.merge_dests.add(dest)
            arm_idx = self.pos_of.get(_jump_target(ins))
            if arm_idx is None:
                continue
            for index in range(arm_idx, merge_idx):
                op = self.instrs[index]
                if op.name in _SLOT_WRITE_OPS:
                    off = _s16(op.w_arg)
                    if off > 0:
                        slots.add(off)
                    if off == dest:
                        #: the arm's own store into the destination -- the
                        #: merge's second definition
                        self.sc_defs.add(op.pos)
                elif op.name == "PSF":
                    # **An object slot is written by a behaviour, not by an
                    # opcode that names it.** A string is filled by pushing
                    # its address and calling the constructor -- `PSF n` then
                    # `CALLSYS string::_beh_0_` -- and emptied by `_beh_2_`,
                    # so no entry in `_SLOT_WRITE_OPS` mentions slot `n` at
                    # all. A slot constructed or destroyed *inside* an arm
                    # belongs to that arm: one declared outside is built and
                    # torn down outside.
                    #
                    # Paladin's `item_type_to_function` is
                    # `arg0 == "healing potion" || arg0 == "medical miracle"
                    # || arg0 == "levelup erb" || arg0 == "perfect healing"`,
                    # with one string slot reused for all four literals.
                    # Forced to be a variable, the four assignments were
                    # hoisted out ahead of the `if` and every comparison read
                    # the last one, so three of the four healing items were
                    # classified as something else.
                    off = _s16(op.w_arg)
                    if off <= 0:
                        continue
                    nxt = next((self.instrs[j] for j in range(index + 1, merge_idx)
                                if self.instrs[j].name != "SUSPEND"), None)
                    callee = getattr(getattr(nxt, "func_ref", None), "name", "")
                    # **A behaviour has two spellings**, the same trap as the
                    # delegate factory's `%delegate_factory` / `$dlgte`. The
                    # disassembler prints `string::_beh_0_`, which is what a
                    # reader sees and reaches for; the name the module stores
                    # and the IR carries is `$beh0`. Matching only the pretty
                    # one matched nothing at all, silently.
                    if (callee or "").startswith(("$beh", "_beh_")):
                        slots.add(off)
        return slots

    def _slot_io(self) -> tuple:
        """Per instruction: the slot it writes, and the slots it reads.

        Both halves come from the machinery this file already derives from
        AngelScript's own operand naming -- `_SLOT_WRITE_OPS` for the write
        and `asBCTYPE_*` for the reads -- so neither is a hand-kept list that
        can fall behind the instruction set.
        """
        if self._io_cache is not None:
            return self._io_cache
        writes: list = []
        reads: list = []
        for ins in self.instrs:
            wrote = None
            if ins.name in _SLOT_WRITE_OPS:
                off = _s16(ins.w_arg)
                if off > 0:
                    wrote = off
            writes.append(wrote)
            reads.append(_read_slots([ins]))
        self._io_cache = (writes, reads)
        return self._io_cache

    def _successors(self) -> list:
        """The CFG, at instruction granularity.

        Fallthrough unless the instruction cannot fall through, plus the jump
        target where there is one. `RET` and an unconditional `JMP` do not
        fall through; a conditional jump does both.
        """
        if self._succ_cache is not None:
            return self._succ_cache
        out: list = []
        for k, ins in enumerate(self.instrs):
            nexts: list = []
            if ins.name not in ("JMP", "RET"):
                if k + 1 < len(self.instrs):
                    nexts.append(k + 1)
            if ins.name in (*JUMP_OPS, "JMP"):
                target = self.pos_of.get(_jump_target(ins))
                if target is not None:
                    nexts.append(target)
            out.append(nexts)
        self._succ_cache = out
        return out

    def slot_webs(self, slot: int) -> list:
        """The sets of writes to `slot` that are ONE source variable.

        A web is a maximal group of definitions joined by a use they can both
        reach -- the term comes from register allocation, where this analysis
        runs the other way round. Two writes that no single read sees are two
        variables that happened to be given one slot, and splitting them is
        what `Split variable` does by hand in Hex-Rays.

        **The interference check is the whole point.** Without it, naming each
        promotion separately breaks a variable the compiler wrote in one
        branch and read in another: `dynamic_menu`'s joystick edge flag came
        apart into two names, the UP arm wrote one and only the DOWN arm read
        it, so pressing up disarmed down. That is why this file settled on one
        name per slot -- and one name per slot is what collapses a
        short-circuit chain whose slot is promoted for an unrelated value
        2,000 instructions away. Webs are the thing that lets both be right.

        Returns a list of frozensets of instruction POSITIONS, in the order
        their earliest write appears, or an empty list when the slot has
        fewer than two writes and so cannot be split.
        """
        #: `_slot_io` allocates per instruction, so a body long enough for
        #: that to cost real memory is refused before it is built -- see
        #: `WEB_TABLE_LIMIT`, which is above everything in the corpus that
        #: has slots to split.
        if len(self.instrs) > WEB_TABLE_LIMIT:
            return []
        #: Then the early-outs, because they are cheap and decide most
        #: slots: fewer than two definitions cannot be split and no use
        #: cannot join any. `_slot_io` is memoised, so one body pays once.
        writes, reads = self._slot_io()
        defs = [k for k, off in enumerate(writes) if off == slot]
        if len(defs) < 2:
            return []
        uses = [k for k, got in enumerate(reads) if slot in got]
        if not uses:
            return []
        #: ...and then the fixpoint, which is the only expensive part and
        #: costs the body's length times the definitions reaching it.
        if len(self.instrs) * len(defs) > WEB_ANALYSIS_BUDGET:
            return []
        succ = self._successors()

        #: reaching definitions for this one slot, to a fixpoint. `state[k]`
        #: is the set of definition indices live on entry to instruction k.
        state: list = [frozenset() for _ in self.instrs]
        #: **Every instruction starts on the worklist, not just the entry.**
        #: Seeded with `{0}` alone this ran exactly ONE round and stopped: the
        #: entry's state is empty, propagating an empty set changes nothing,
        #: and a node is only re-queued when its state changes -- so no
        #: definition was ever reached and every write came out as its own
        #: web, including the ones that must not be split. The tell was
        #: `dynamic_menu`'s joystick flag reporting 4 writes and 4 webs when
        #: the right answer is one.
        pending = set(range(len(self.instrs)))
        rounds = 0
        limit = 40 * len(self.instrs) + 1000
        while pending and rounds < limit:
            rounds += 1
            k = pending.pop()
            here = state[k]
            after = frozenset({k}) if writes[k] == slot else here
            for nxt in succ[k]:
                merged = state[nxt] | after
                if merged != state[nxt]:
                    state[nxt] = merged
                    pending.add(nxt)

        #: ...then union the definitions that share a use. Union-find, so a
        #: chain of shared uses joins transitively.
        parent = {k: k for k in defs}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        for use in uses:
            live = sorted(state[use])
            for other in live[1:]:
                union(live[0], other)

        groups: dict = {}
        for k in defs:
            groups.setdefault(find(k), []).append(k)
        webs = [frozenset(self.instrs[k].pos for k in sorted(members))
                for _root, members in sorted(groups.items())]
        #: a definition no use can see is a dead store, and belongs with
        #: nothing -- it is reported as its own web so a caller can tell.
        return webs
    #: how many copies `_tested_as_bool` will follow. Field Wars' nested
    #: `k_ctrl` needs two; this is bounded so a long copy chain cannot turn
    #: into an open-ended search for a test that is not there.
    _BOOL_COPY_HOPS = 3

    def _tested_as_bool(self, slot: int, start: int, window: int = 4) -> bool:
        """Is this slot loaded and then tested as a boolean, right here?

        `JLowZ` / `JLowNZ` / `JLowS` / `JLowNS` follow no compare: they test
        the low byte of the value register, which is what a bool leaves there.
        So a slot copied to the register and tested that way is a bool whatever
        a width-based type inference called it.

        **A handle release sits between the merge and the test, and says
        nothing about either.** Skipping only `SUSPEND` made this bail on the
        `FREE` that ends the borrowed array element's lifetime, which is the
        same instruction that broke the merge-shape lookup in
        `_begin_bool_merge`. `map::check_interacts` is what that cost:

            can_interact() && (interact_keys() || on_approach)

        The inner `||` stores into a slot the width inference calls `int`, so
        it needs this test -- and the slot *is* loaded and tested with
        `CpyVtoR4 v7 ; JLowZ`, two instructions after a `FREE 4`. Declined,
        the `||` was emitted as an `if` with one empty arm, its value thrown
        away, and the outer `&&` paired `can_interact` with `on_approach`
        directly. An interact then fired only when it triggers on approach,
        whatever key was pressed -- so in the recovered game **nobody could
        be talked to**.
        """
        seen_load = False
        #: **A copy of the slot carries the question onward.** A NESTED
        #: short-circuit stores the inner merge's result into the outer
        #: chain's own slot, and it is that slot the jump tests:
        #:
        #:     59  CpyVtoV4 4, 1     <- the inner merge's result
        #:     61  CpyVtoV4 2, 4     <- copied again
        #:     63  CpyVtoR4 2
        #:     64  JLowZ             <- the bool test, two slots along
        #:
        #: Looked for on slot 4 the test is not there, so Field Wars' `k_ctrl`
        #: had all three of its inner `||` pairs declined -- each emitted as
        #: an `if` with two empty arms, each losing its LEFT operand. The
        #: function reads the control key, so `k_ctrl(1)` answered for the
        #: right control alone and firing with the left one did nothing.
        #:
        #: The window is counted per slot rather than overall, because each
        #: copy is a fresh short run to the test, and a chain of them is
        #: still one question.
        hops = 0
        idx = start
        limit = min(start + window, len(self.instrs))
        while idx < limit:
            op = self.instrs[idx]
            if op.name in ("SUSPEND", "FREE"):
                idx += 1
                continue
            if not seen_load:
                if op.name in ("CpyVtoR4", "CpyVtoR8") and _s16(op.w_arg) == slot:
                    seen_load = True
                    idx += 1
                    continue
                #: a copy OF this slot into another: follow it
                if (op.name in ("CpyVtoV4", "CpyVtoV8")
                        and _s16(op.w_arg2) == slot and hops < self._BOOL_COPY_HOPS):
                    slot = _s16(op.w_arg)
                    hops += 1
                    idx += 1
                    limit = min(idx + window, len(self.instrs))
                    continue
                return False
            return op.name in ("JLowZ", "JLowNZ", "JLowS", "JLowNS")
        return False

    def _begin_value_merge(self, ins: Instr) -> bool:
        """Fold side-effect-free ternary arms which write a common temp.

        Evaluate each arm in an isolated simulation. Reject branches, emitted
        statements, stack-shape changes and named destinations so an ordinary
        if/else or a side-effecting expression cannot be folded accidentally.
        """
        else_idx = self.pos_of.get(_jump_target(ins))
        if else_idx is None or else_idx <= self.k + 1:
            return False
        term = next((j for j in range(self.k + 1, else_idx)
                     if self.instrs[j].name == "JMP" and
                     _jump_target(self.instrs[j]) > _jump_target(ins)), None)
        if term is None:
            return False
        merge_idx = self.pos_of.get(_jump_target(self.instrs[term]))
        if merge_idx is None or merge_idx <= else_idx:
            return False
        while merge_idx < len(self.instrs) and self.instrs[merge_idx].name == "SUSPEND":
            merge_idx += 1
        if merge_idx >= len(self.instrs):
            return False
        load = self.instrs[merge_idx]
        stack_merge = load.name == "RDSPtr"
        recognized = (load.name in ("CpyVtoR4", "CpyVtoR8", "PSF", "VAR",
                                    "PshV4", "PshV8", "LOADOBJ")
                      or load.name in CONV_OPS)
        if recognized:
            off = _s16(load.w_arg2 if load.name in CONV_OPS and load.bc_type != "asBCTYPE_rW_ARG" else load.w_arg)
            if self.is_named_here(off):
                return False
        elif load.name in BINARY or load.name in IMM_BINARY or load.name in (
                "CMPi", "CMPi64", "CMPu", "CMPu64", "CMPf", "CMPd"):
            # The ternary's value is not pushed or returned but read straight
            # into a numeric operand -- `ADDi slot = 10 + <ternary slot>`. Its
            # slot is derived from the arms below (the one slot both wrote), and
            # the arithmetic instruction that reads it runs normally. Restricted
            # to arithmetic and comparison merges: a diamond that produces a
            # handle or a short-circuit bool is an ordinary branch, or belongs
            # to `_begin_bool_merge`, and folding it as a value ternary put a
            # `bool` where a handle, float or double was expected.
            off = None
        else:
            return False

        def simulate(lo, hi):
            child = copy.copy(self)
            child.stack = list(self.stack)
            child.temps = dict(self.temps)
            child.events = []
            child.declared = set(self.declared)
            child.consumed_temps = set(self.consumed_temps)
            child.list_values = {off: dict(values) for off, values in self.list_values.items()}
            child.list_sizes = dict(self.list_sizes)
            child.list_types = {off: dict(types) for off, types in self.list_types.items()}
            child.skip_indexes = set()
            child.bool_merges = []
            child.pending_value_call = None
            child.cmp_pair = None
            for idx in range(lo, hi):
                op = self.instrs[idx]
                if op.name in JUMP_OPS or op.name in ("JMP", "RET", "JMPP"):
                    return None
                child.k = idx
                child.step(op)
                if child.events:
                    return None
            if off is not None and off not in child.temps:
                return None
            return child

        yes, no = simulate(self.k + 1, term), simulate(else_idx, merge_idx)
        if yes is None or no is None or len(yes.stack) != len(no.stack):
            return False
        if stack_merge and (len(yes.stack) != len(self.stack) + 1
                            or yes.stack[:-1] != self.stack or no.stack[:-1] != self.stack):
            return False
        if off is None and not stack_merge:
            # Both arms must write exactly one common temporary -- that is the
            # ternary's value slot; the instruction after the merge reads it.
            def written(child):
                return {o for o in child.temps if o > 0 and
                        (o not in self.temps or child.temps[o] is not self.temps[o])}
            common = written(yes) & written(no)
            if len(common) != 1:
                return False
            off = common.pop()
            if self.is_named_here(off):
                return False
        condition = _negate_cond(self._taken_condition(ins))
        self.temps.update(no.temps)
        yes_value = yes.stack[-1] if stack_merge else yes.temps[off]
        no_value = no.stack[-1] if stack_merge else no.temps[off]
        a, b = yes_value.text, no_value.text
        def boolean(text):
            return text in ("true", "false") or text.startswith("!") or any(f" {op} " in text for op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"))
        yes_bool = boolean(a) or bool(yes_value.data_type and yes_value.data_type.format() == "bool")
        no_bool = boolean(b) or bool(no_value.data_type and no_value.data_type.format() == "bool")
        if yes_bool and b in ("0", "1"):
            b = "true" if b == "1" else "false"
        if no_bool and a in ("0", "1"):
            a = "true" if a == "1" else "false"
        value = Atom("call", f"({condition} ? {a} : {b})", ternary=(condition, yes_value, no_value))
        self.stack = no.stack
        if stack_merge:
            value.is_ptr = yes_value.is_ptr and no_value.is_ptr
            value.data_type = yes_value.data_type
            self.stack[-1] = value
        else:
            self.consumed_temps.discard(off)
            self.temps[off] = value
        self.pending_value_call = None
        self.skip_indexes.update(range(self.k + 1, merge_idx))
        return True


# --------------------------------------------------------------------------
# structured control flow
# --------------------------------------------------------------------------

class LoopCtx:
    """Enclosing-loop info used to synthesize break/continue."""

    __slots__ = ("head", "cond_lo", "cond_hi", "exit")

    def __init__(self, head: int, cond_lo: int, cond_hi: int, exit_pos: int):
        self.head = head          # dword pos of the loop body top
        self.cond_lo = cond_lo    # first pos of the condition block
        self.cond_hi = cond_hi    # pos of the condition branch (the latch)
        self.exit = exit_pos      # first pos AFTER the loop

    def is_continue(self, target: int) -> bool:
        return self.cond_lo <= target <= self.cond_hi

    def is_break(self, target: int) -> bool:
        return target >= self.exit


class SwitchCtx:
    def __init__(self, join, parent):
        self.join, self.parent = join, parent

    @property
    def exit(self):
        """Where a `break` out of the switch lands, named as a loop names it.

        The structurer passes whichever construct encloses a branch, so a
        branch inside a switch is handed this object where a loop would
        otherwise be, and asked for `.exit`. Without it, any conditional
        branch inside a switch raised AttributeError and the whole body came
        out as a decompiler error (`set_state` in Psycho Strike).
        """
        return self.join

    def is_break(self, target):
        return target == self.join

    def is_continue(self, target):
        return self.parent is not None and self.parent.is_continue(target)


def _recover_plain_scopes(events, function, classes):
    """Restore saved straight-line object scopes only when bindings stay inside.

    Crossing branches, returns, hoisted handles and reused bindings are left to
    the control-flow recovery rather than assuming a lexical lifetime.
    """
    class_types = {name for cls in classes for name in (cls.name, cls.format_name())}
    stack, regions = [], []
    for position, offset, option in function.obj_variable_info:
        if option == 2:
            stack.append(position)
        elif option == 3 and stack:
            start = stack.pop()
            inside = [event for event in events if start <= event.pos < position]
            if not inside or any(event.kind != "stmt" or
                                 event.data[1].lstrip().startswith(("return", "break", "continue", "goto"))
                                 for event in inside):
                continue
            names = []
            for event in inside:
                typename, text = event.data
                if typename in class_types:
                    match = re.match(r"([A-Za-z_][A-Za-z_0-9]*)\s*[=(;]", text)
                    if match:
                        names.append(match.group(1))
            if not names:
                continue
            outside = [event for event in events if not start <= event.pos < position]
            if any(re.search(r"\b" + re.escape(name) + r"\b", str(event.data))
                   for name in names for event in outside):
                continue
            regions.append((start, position))
    return sorted(regions, key=lambda region: (region[0], -region[1]))


class Structurer:
    """Converts flat events (stmts, branches, jumps) into indented source.

    AngelScript's compiler rotates while/for loops: an unconditional JMP to
    the condition block opens the loop, the body precedes the condition, and
    a backward conditional branch (the latch) closes it.  If/else uses a
    forward conditional branch to the else block plus an unconditional JMP
    terminating the then block; a then-block terminator that leaves the
    enclosing loop is really a break/continue, and absorbing the statements
    after the merge into the else is then semantics-preserving (the then
    path can never reach them).
    """

    def __init__(self, events: list[Event], function: Function | None = None, scope_regions=()):
        self.ev = [e for e in events if e.kind != "nop"]
        self.pos_index = {}
        for index, event in enumerate(self.ev):
            self.pos_index.setdefault(event.pos, index)
        self.scope_regions = list(scope_regions)
        self.handled_scopes = set()
        self.out: list[tuple[int, str]] = []      # (indent, line)
        self.done = [False] * len(self.ev)
        self.try_regions = []
        self.handled_tries = set()
        self.handled_plain_loops = set()
        self.handled_do_loops = set()
        if function is not None:
            for start, catch, _ in function.try_catch_info:
                preceding = [i for i in function.bytecode if start <= i.pos < catch and i.name not in SKIP_OPS]
                if preceding and preceding[-1].name == "JMP":
                    join = _jump_target(preceding[-1])
                    if join >= catch:
                        self.try_regions.append((start, catch, join))

    def render(self, base_indent: int = 0) -> list[str]:
        self._block(base_indent, 0, len(self.ev), None)
        return [ind * "    " + line for ind, line in self.out]

    def _next_index(self, pos: int) -> int:
        """Index of the first event at or after dword position `pos`.

        The miss is cached as well as the hit. Rescanning every event on every
        miss is quadratic in the body, which is invisible on a normal function
        and not on a large one: it was the single biggest cost in a
        20,000-instruction body, and Manamon 2 has one of 68,692.
        """
        idx = self.pos_index.get(pos)
        if idx is not None:
            return idx
        found = len(self.ev)
        for i, e in enumerate(self.ev):
            if e.pos >= pos:
                found = i
                break
        self.pos_index[pos] = found
        return found

    # -- loop detection -----------------------------------------------------

    def _find_latch(self, i: int, cond_pos: int,
                    end: int) -> tuple[int, int, bool] | None:
        """Rotated-loop signature for the forward JMP at index i targeting
        cond_pos: a backward branch at some L whose target is at/below the
        JMP.

        Returns `(latch index, head, cond_at_top)`. `cond_at_top` says the
        condition block does real work and must be emitted at the TOP of
        the loop -- `_block` then writes `while (true)` with an explicit
        `break` rather than `while (cond)`.

        A statement between the condition label and the latch usually means
        this is an if/else merge rather than a loop condition. But a
        pre-tested loop re-evaluates its condition every iteration, and the
        compiler materialises whatever that condition reads. Two kinds turn
        up and they need different emissions:

        - `for (i = 0; i < bag[n].items.length(); i++)` emits
          `@handle = bag;` -- loop-invariant, no call, and harmless at the
          END of the body, which is where the `while (cond)` form leaves
          it.
        - `for (uint i = 0; i < inv.get_keys().length(); i++)` emits
          `@local_4 = inv.get_keys(); local_2 = local_4.length();` -- a
          CALL per iteration, which cannot sit at the end of the body: the
          entry jump lands on it, so it runs BEFORE the first test.

        The second was refused outright, on the stated grounds that
        *anything that calls something is not the materialisation*. It is:
        rage room's `count_total_items`, Psycho Strike's
        `home::reset_rebels` and Crazy Party's fourteen are all this shape,
        three titles by three authors. Each came out as a pair of `goto`s,
        which AngelScript has no spelling for -- and one of them costs a
        CALL too, because the condition never became a condition:
        `inv.get_keys().length()` is simply absent from the recovered body.

        What is still refused is anything that is not an assignment, and a
        working block whose values the test does not read. A condition's
        materialisation computes what the test reads, so without that an
        unrelated run of assignments before a backward branch would be
        claimed as a loop condition.
        """
        for j in range(i + 1, end):
            e = self.ev[j]
            if (e.kind == "branch" and not self.done[j]
                    and self.ev[i].pos < e.data[1] <= cond_pos
                    and e.pos >= cond_pos):
                c_idx = self._next_index(cond_pos)
                cond_at_top, assigned = False, []
                for k in range(c_idx, j):
                    if self.ev[k].kind != "stmt" or self.done[k]:
                        continue
                    text = self.ev[k].data[1]
                    m = re.match(r"@?([\w.\[\]]+) = ", text)
                    if m is None:
                        return None
                    assigned.append(re.split(r"[.\[]", m.group(1))[0])
                    if "(" in text:
                        cond_at_top = True
                if cond_at_top and not any(
                        re.search(r"(?<!\w)%s(?!\w)" % re.escape(name),
                                  e.data[0]) for name in assigned):
                    return None   # the test reads none of it: not a condition
                return (j, e.data[1], cond_at_top)
        return None

    # -- block structuring ---------------------------------------------------

    def _block(self, indent: int, start: int, end: int,
               loop: LoopCtx | None) -> None:
        """Emit events[start:end] with structured control flow."""
        # do-while: the slice ends with a backward branch whose target lies
        # inside the slice (no entry JMP precedes a do-while)
        if end - 1 > start:
            e = self.ev[end - 1]
            if (e.kind == "branch" and not self.done[end - 1]
                    and e.data[1] <= e.pos):
                t_idx = self._next_index(e.data[1])
                if start <= t_idx < end - 1:
                    # skip the do-while reading when a forward jump targets
                    # the condition: that is a rotated while/for loop
                    rotated = False
                    for q in range(start, end - 1):
                        qe = self.ev[q]
                        if (qe.kind == "jump" and not self.done[q]
                                and qe.pos < qe.data <= e.pos):
                            rotated = True
                            break
                    if not rotated:
                        if start < t_idx:
                            self._block(indent, start, t_idx, loop)
                        self.done[end - 1] = True
                        self.out.append((indent, "do {"))
                        self._block(indent + 1, t_idx, end - 1,
                                    LoopCtx(e.data[1], e.pos, e.pos, e.pos + 2))
                        # `_condition`, not the raw text: this site emitted
                        # `} while (local_4 - local_1) < 1;` on Crazy Party.
                        self.out.append((indent, f"}} while {_condition(e.data[0])};"))
                        return

        i = start
        while i < end:
            if self.done[i]:
                i += 1
                continue
            e = self.ev[i]
            scope = next((region for region in self.scope_regions
                          if region not in self.handled_scopes
                          and self._next_index(region[0]) == i
                          and i < self._next_index(region[1]) <= end), None)
            if scope is not None:
                self.handled_scopes.add(scope)
                scope_end = self._next_index(scope[1])
                self.out.append((indent, "{"))
                self._block(indent + 1, i, scope_end, loop)
                self.out.append((indent, "}"))
                i = scope_end
                continue
            region = next((r for r in self.try_regions if r not in self.handled_tries
                           and self._next_index(r[0]) == i
                           and self._next_index(r[2]) <= end), None)
            if region is not None:
                self.handled_tries.add(region)
                catch_idx = self._next_index(region[1])
                join_idx = self._next_index(region[2])
                try_end = catch_idx
                if try_end > i and self.ev[try_end - 1].kind == "jump" and self.ev[try_end - 1].data == region[2]:
                    try_end -= 1
                    self.done[try_end] = True
                self.out.append((indent, "try {"))
                self._block(indent + 1, i, try_end, loop)
                self.out.append((indent, "} catch {"))
                self._block(indent + 1, catch_idx, join_idx, loop)
                self.out.append((indent, "}"))
                i = join_idx
                continue
            do_latches = [j for j in range(i + 1, end)
                          if not self.done[j] and self.ev[j].kind == "branch"
                          and self.ev[j].data[1] <= self.ev[j].pos
                          and self._next_index(self.ev[j].data[1]) == i]
            if do_latches and i not in self.handled_do_loops:
                tail = do_latches[-1]
                lat = self.ev[tail]
                head = lat.data[1]
                rotated = any(ev.kind == "jump" and ev.pos < head
                              and head < ev.data <= lat.pos for ev in self.ev[:i])
                if not rotated:
                    self.handled_do_loops.add(i)
                    self.done[tail] = True
                    condition_pos = min([lat.pos] + [ev.data for ev in self.ev[i:tail]
                                         if ev.kind == "jump" and ev.pos < ev.data <= lat.pos
                                         and self._next_index(ev.data) == tail])
                    self.out.append((indent, "do {"))
                    self._block(indent + 1, i, tail,
                                LoopCtx(head, condition_pos, lat.pos, lat.pos + 2))
                    self.out.append((indent, f"}} while {_condition(lat.data[0])};"))
                    i = tail + 1
                    continue
            plain_latches = [j for j in range(i + 1, end)
                             if not self.done[j] and self.ev[j].kind == "jump"
                             and self.ev[j].data <= self.ev[j].pos
                             and self._next_index(self.ev[j].data) == i]
            # **A conditional header is a head-tested loop, not a
            # `while (true)`.** This path claims any index a backward jump
            # returns to, and it claimed the *branch* that tests the loop's
            # own condition -- so the condition came out as a nested `if`
            # inside a `while (true)`, and the body was cut off at the back
            # edge. Paladin's `register_software` is the cost: its key
            # prompt is `while (true)` with a `continue` in the middle, and
            # the validation after that `continue` fell outside the body.
            # When the header branches past the back edge, the branch arm
            # below knows the real exit; leave it alone.
            conditional_header = (
                e.kind == "branch" and not self.done[i] and plain_latches
                and e.data[1] > self.ev[plain_latches[-1]].pos
                # **...and only when body lies between the two.** Where the
                # back edge is the last event before the header's exit, the
                # `while (true)` reading loses nothing and is what every
                # other title relies on: demanding only that the header
                # branch past the latch cost Paladin's `storyline_scroll` a
                # residual goto, because nothing then claimed its loop at
                # all. It is when events sit between the back edge and the
                # exit that those events are the rest of the body.
                and self._next_index(e.data[1]) > plain_latches[-1] + 1)
            #: **A `for` whose condition is at the top.** The 2010-2012
            #: compiler does not rotate a `for`: the condition stays at
            #: the top with a branch to the exit, the increment is the
            #: last event of the body, and `continueLabels` points at the
            #: increment -- so a `continue` jumps there, which is neither
            #: the header nor the exit. Claimed as a `while (true)`, such
            #: a jump has no form to be written in, and every residual
            #: goto left in this corpus is one: Ljudfarmen's
            #: `mouse_generate_question` and Perilous Hearts'
            #: `computer_character` and `weapon`.
            #:
            #: Rendering it `continue` inside a `while (true)` would skip
            #: the increment, so the increment is hoisted into a `for`
            #: header, which is what makes `continue` run it exactly once.
            #: The gate is that some jump really would become a goto: a
            #: jump to the increment that is the next event anyway is a
            #: fallthrough and wants nothing.
            for_continue = None
            if (plain_latches and e.kind == "branch" and not self.done[i]
                    and i not in self.handled_plain_loops):
                tail = plain_latches[-1]
                update = tail - 1
                exit_pos = self.ev[tail].pos + 2
                if (i < update and self.ev[update].kind == "stmt"
                        and e.data[1] >= exit_pos
                        and re.fullmatch(
                            r"[A-Za-z_]\w*(?:\+\+|--);",
                            self.ev[update].data[1])
                        and any(ev.kind == "jump" and not self.done[j]
                                and ev.data == self.ev[update].pos
                                and self._next_index(ev.data) != j + 1
                                for j, ev in enumerate(self.ev[i + 1:update],
                                                       i + 1))):
                    for_continue = (tail, update, exit_pos)
            if for_continue is not None:
                tail, update, exit_pos = for_continue
                self.handled_plain_loops.add(i)
                self.done[i] = True
                self.done[tail] = True
                self.done[update] = True
                increment = self.ev[update].data[1][:-1]
                self.out.append((indent, "for (; %s; %s) {"
                                 % (_strip(_condition(e.data[0])), increment)))
                self._block(indent + 1, i + 1, update,
                            LoopCtx(self.ev[tail].data, self.ev[update].pos,
                                    self.ev[update].pos, exit_pos))
                self.out.append((indent, "}"))
                i = tail + 1
                continue
            if (plain_latches and i not in self.handled_plain_loops
                    and not conditional_header):
                tail = plain_latches[-1]
                self.handled_plain_loops.add(i)
                self.done[tail] = True
                head = self.ev[tail].data
                self.out.append((indent, "while (true) {"))
                self._block(indent + 1, i, tail,
                            LoopCtx(head, head, self.ev[i].pos, self.ev[tail].pos + 2))
                self.out.append((indent, "}"))
                i = tail + 1
                continue
            if e.kind == "switch":
                selector, cases, default, join = e.data
                self.done[i] = True
                labels = {}
                for value, target in cases:
                    labels.setdefault(target, []).append(f"case {value}:")
                labels.setdefault(default, []).append("default:")
                positions = sorted(labels)
                # Render the arms first: AngelScript requires `default` last,
                # and whether it already is only becomes answerable once each
                # arm's statements exist. See `_default_last`.
                arms = []
                for index, target in enumerate(positions):
                    boundary = positions[index + 1] if index + 1 < len(positions) else join
                    mark = len(self.out)
                    self._block(indent + 2, self._next_index(target),
                                self._next_index(boundary), SwitchCtx(join, loop))
                    arms.append((labels[target], self.out[mark:]))
                    del self.out[mark:]
                # **An arm with no statements under `default:` is a label
                # the source never wrote.** Where the source omits
                # `default:`, the compiler emits the default label and the
                # break label as one, so the default's position is the end
                # of the switch and its span is empty. Keeping the label
                # would put `default:` immediately before the closing
                # brace, with the statements it looked like it owned now
                # correctly placed after the switch.
                arms = [(names, lines) for names, lines in arms
                        if lines or names != ["default:"]]
                self.out.append((indent, f"switch ({selector}) {{"))
                for names, lines in _default_last(arms):
                    for label in names:
                        self.out.append((indent + 1, label))
                    start = len(self.out)
                    self.out.extend(lines)
                    # A declaration directly under `case` is "Variables cannot
                    # be declared in switch cases, except inside statement
                    # blocks". An arm's declarations belong to that arm, and a
                    # block around them changes nothing else -- a fallthrough
                    # still falls through to the next label.
                    if any(DECL_RE.match(text) for _, text in self.out[start:]):
                        self.out.insert(start, (indent + 1, "{"))
                        self.out.append((indent + 1, "}"))
                self.out.append((indent, "}"))
                i = self._next_index(join)
                continue
            if e.kind == "stmt":
                mods, text = e.data
                self.out.append((indent, mods + " " + text if mods else text))
                self.done[i] = True
                i += 1
                continue
            if e.kind == "jump":
                self.done[i] = True
                t = e.data
                if (self._next_index(t) == i + 1
                        and not (loop and loop.is_break(t))):
                    # Serialized cleanup/label instructions can separate a
                    # jump from the next source event. No source action is
                    # skipped, so the jump is simply a fallthrough.
                    #
                    # **Unless it LEAVES the enclosing loop.** Falling
                    # through stays inside -- at the end of a body it loops
                    # round again -- where the jump exits, so the two are not
                    # the same control flow. A `break` whose target happens
                    # to be the very next instruction compiles to `JMP 0`,
                    # and Paladin's `register_software` ends its key loop
                    # with exactly that: dropped, an invalid key re-prompted
                    # for the key instead of going back to the name, and the
                    # `if (done) return;` after the loop became unreachable.
                    i += 1
                    continue
                if loop and loop.is_break(t):
                    self.out.append((indent, "break;"))
                elif loop and loop.is_continue(t):
                    self.out.append((indent, "continue;"))
                else:
                    latch = self._find_latch(i, t, end)
                    if latch is not None:
                        l_idx, head, cond_at_top = latch
                        lat = self.ev[l_idx]
                        self.done[l_idx] = True
                        if cond_at_top:
                            # The condition block calls something, so it
                            # cannot be left at the end of the body: the
                            # entry jump lands on it, so it runs before the
                            # first test and again before every later one.
                            # Hoisting it into a header is what went wrong
                            # last time -- one slot served both the bound
                            # and a body flag, so the bound's assignment
                            # vanished and the loop never ran. The block at
                            # the loop TOP with an explicit `break` needs no
                            # slot to serve two purposes and loses nothing.
                            c_idx = self._next_index(t)
                            ctx = LoopCtx(head, t, lat.pos, lat.pos + 2)
                            self.out.append((indent, "while (true) {"))
                            self._block(indent + 1, c_idx, l_idx, ctx)
                            self.out.append((indent + 1, "if %s {" % _condition(
                                _negate_cond(lat.data[0]))))
                            self.out.append((indent + 2, "break;"))
                            self.out.append((indent + 1, "}"))
                            self._block(indent + 1, i + 1, c_idx, ctx)
                            self.out.append((indent, "}"))
                            i = l_idx + 1
                            continue
                        body_end = l_idx
                        continue_pos = t
                        update = self._next_index(t) - 1
                        if (i < update < l_idx and self.ev[update].kind == "stmt"
                                and re.fullmatch(r"[A-Za-z_]\w*(?:\+\+|--);", self.ev[update].data[1])
                                and any(ev.kind == "jump" and ev.data < t
                                        and self._next_index(ev.data) == update
                                        for ev in self.ev[i + 1:update])
                                # ...and nothing jumps straight to the
                                # condition, past the update. Such a jump is a
                                # `continue` in a loop whose increment is part
                                # of the body; hoisting the increment into a
                                # `for` header makes it run on that path too,
                                # which is a behaviour change -- and the jump
                                # itself then has no form to be written in, so
                                # it came out as the one `goto` left in
                                # Paladin (`storyline_scroll`).
                                and not any(ev.kind == "jump" and ev.data == t
                                            for ev in self.ev[i + 1:l_idx])):
                            # A for-loop continue lands on its update, before
                            # the condition. Move that update into the header
                            # so source continue still executes it exactly once.
                            increment = self.ev[update].data[1][:-1]
                            self.out.append((indent, f"for (; {_condition(lat.data[0])[1:-1]}; {increment}) {{"))
                            self.done[update] = True
                            body_end = update
                            continue_pos = min(ev.data for ev in self.ev[i + 1:update]
                                               if ev.kind == "jump" and ev.data < t
                                               and self._next_index(ev.data) == update)
                        else:
                            self.out.append((indent, f"while {_condition(lat.data[0])} {{"))
                        ctx = LoopCtx(head, continue_pos, lat.pos, lat.pos + 2)
                        self._block(indent + 1, i + 1, body_end, ctx)
                        self.out.append((indent, "}"))
                        i = l_idx + 1
                        continue
                    self.out.append((indent, f"goto L{t:04x};"))
                i += 1
                continue
            if e.kind == "label":
                i += 1
                continue
            if e.kind != "branch":
                i += 1
                continue

            # ---- conditional branch: if / if-else ---------------------------
            self.done[i] = True
            cond, target = e.data
            t_idx = self._next_index(target)
            if loop and (loop.is_continue(target) or target == loop.exit):
                keyword = "continue" if loop.is_continue(target) else "break"
                self.out.append((indent, f"if {_condition(_negate_cond(cond))} {{"))
                self.out.append((indent + 1, f"{keyword};"))
                self.out.append((indent, "}"))
                i += 1
                continue
            if t_idx <= i:              # backward latch with no entry JMP
                if t_idx == i:
                    # The back edge resolves to this branch itself, so no
                    # *event* lies between the target and here: the loop body
                    # folded entirely into the condition. `do { y =
                    # random(0, h - 1); } while (absolute(c - y) < 3);` comes
                    # through as one expression doing the work and one branch
                    # repeating it, which an empty-bodied loop says exactly:
                    # the condition is re-evaluated per iteration either way.
                    # 15 of Crazy Party's 17 gotos are this, almost all of
                    # them a `placeZone` picking a spot that is far enough
                    # from somewhere, and a `goto` does not compile at all.
                    self.out.append((indent, f"while {_condition(cond)} {{"))
                    self.out.append((indent, "}"))
                else:
                    self.out.append((indent, f"goto L{target:04x};"))
                i += 1
                continue

            # Conventional head-tested loop: condition branches to the exit,
            # while the body ends with an unconditional back edge.
            back = None
            for j in range(t_idx - 1, i, -1):
                ej = self.ev[j]
                if (ej.kind == "jump" and not self.done[j] and ej.data <= e.pos
                        and not (loop and loop.is_continue(ej.data))):
                    back = j
                    break
            if back is not None:
                # **The back edge closes the body only when nothing follows
                # it before the exit.** Otherwise it is a `continue` in the
                # middle, and the body runs all the way to the exit target:
                #
                #     while (true) {
                #         key = input_box("Key", ...);
                #         if (key == "") { ...; continue; }   // JMP -> head
                #         if (get_key(name) == key) { ...; return; }
                #         speak("invalid");
                #         break;                              // JMP -> exit
                #     }
                #
                # Ending at the back edge drops everything after the
                # `continue`, which in Paladin's `register_software` is the
                # whole validation -- so no key could ever be accepted. For
                # the ordinary shape, where the back edge *is* the last
                # event before the exit, this changes nothing.
                head_pos = self.ev[back].data
                body_end = back if back == t_idx - 1 else t_idx
                self.out.append((indent, f"while {_condition(cond)} {{"))
                if body_end == back:
                    self.done[back] = True
                self._block(indent + 1, i + 1, body_end,
                            LoopCtx(head_pos, head_pos, e.pos, target))
                self.out.append((indent, "}"))
                i = t_idx
                continue

            # The compiler places the then/else separator at the tail of
            # the then slice. Earlier jumps can be nested breaks/continues.
            term = None
            for j in range(t_idx - 1, i, -1):
                ej = self.ev[j]
                if ej.kind == "jump" and not self.done[j] and ej.data > target:
                    term = j
                break

            if term is None:            # plain if (then falls into the merge)
                self.out.append((indent, f"if {_condition(cond)} {{"))
                self._block(indent + 1, i + 1, t_idx, loop)
                self.out.append((indent, "}"))
                i = t_idx
                continue

            m = self.ev[term].data
            if loop and (loop.is_break(m) or loop.is_continue(m)):
                # The terminator may belong to a nested conditional. Keep
                # every path in the then slice; only paths that actually
                # execute the jump leave the loop.
                self.out.append((indent, f"if {_condition(cond)} {{"))
                self._block(indent + 1, i + 1, t_idx, loop)
                self.out.append((indent, "}"))
                i = t_idx
                continue

            # normal if/else: the terminator jumps past the else block
            m_idx = self._next_index(m)
            self.out.append((indent, f"if {_condition(cond)} {{"))
            self._block(indent + 1, i + 1, term, loop)
            self.out.append((indent, "} else {"))
            self._block(indent + 1, t_idx, m_idx, loop)
            self.out.append((indent, "}"))
            i = m_idx


# --------------------------------------------------------------------------
# module rendering
# --------------------------------------------------------------------------

def _encloses(s):
    """True if s is `(...)` where the first paren matches the last -- one pair
    enclosing the whole expression, so removing it changes nothing. String
    literals are skipped so a paren inside one never counts."""
    if len(s) < 2 or s[0] != "(" or s[-1] != ")":
        return False
    depth = 0
    i = 0
    while i < len(s):
        c = s[i]
        if c == '"' or c == "'":
            i += 1
            while i < len(s) and s[i] != c:
                i += 2 if s[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0 and i != len(s) - 1:
                return False
        i += 1
    return depth == 0


def _strip(s):
    return s[1:-1] if _encloses(s) else s


_RET = re.compile(r"^(\s*return )(.+)(;)$")
_HEAD = re.compile(r"^(\s*(?:\} )?(?:if|while) )\((.+)\)( \{| ?;)$")
_FOR = re.compile(r"^(\s*for \(.*?; )(.+?)(; .*\) \{)$")


def _drop_redundant_parens(lines):
    """Drop one fully-enclosing paren pair from a return value or a loop/branch
    condition -- `return (x);` -> `return x;`, `if ((a)) {` -> `if (a) {`."""
    out = []
    for line in lines:
        m = _RET.match(line)
        if m:
            out.append(m.group(1) + _strip(m.group(2)) + m.group(3))
            continue
        m = _HEAD.match(line)
        if m:
            out.append(m.group(1) + "(" + _strip(m.group(2)) + ")" + m.group(3))
            continue
        m = _FOR.match(line)
        if m:
            out.append(m.group(1) + _strip(m.group(2)) + m.group(3))
            continue
        out.append(line)
    return out


_COMPOUND = re.compile(r"^(\s*)([\w.\[\]]+) = \((.+)\);$")


def _use_compound_assignment(lines):
    """`x = (x + y);` -> `x += y;`, and `x = (x + 1);` -> `x++;`.

    Only for a simple lvalue with no call in it (so the target is not evaluated
    for its side effects), and only when the right-hand side begins with exactly
    that lvalue and a binary operator -- so the value is unchanged.
    """
    out = []
    for line in lines:
        m = _COMPOUND.match(line)
        if m and "(" not in m.group(2):
            indent, lhs, expr = m.groups()
            em = re.match(r"^%s (\+|-|\*|/|%%|&|\||\^|<<|>>>?) (.+)$"
                          % re.escape(lhs), expr)
            if em:
                op, rest = em.group(1), em.group(2)
                if rest == "1" and op in ("+", "-"):
                    out.append("%s%s%s;" % (indent, lhs, op * 2))
                    continue
                out.append("%s%s %s= %s;" % (indent, lhs, op, rest))
                continue
        out.append(line)
    return out


_FOR_WHILE = re.compile(r"while (\(.+\)) \{$")
_FOR_INIT = re.compile(r"((?:[\w:<>@\[\], ]+? )?([A-Za-z_]\w*) = .+);$")


def _reconstruct_for_loops(lines: list[str]) -> list[str]:
    """`init; while (cond) { body; incr; }` -> `for (init; cond; incr) { body; }`.

    A cosmetic, behaviour-preserving rewrite, applied only where it is safe: the
    loop must contain no `continue` (which skips the increment in a while but
    runs it in a for), the line before the while must assign the variable the
    condition tests, and the loop's last statement must increment that same
    variable. The matching close brace is found by indentation, so `{}` inside
    an initializer never confuses it.
    """
    out = list(lines)
    i = 0
    while i < len(out):
        m = _FOR_WHILE.match(out[i].strip())
        if not m or i == 0:
            i += 1
            continue
        cond = m.group(1)
        indent = len(out[i]) - len(out[i].lstrip())
        pad = " " * indent
        init_line = out[i - 1]
        im = _FOR_INIT.match(init_line.strip())
        if not im or len(init_line) - len(init_line.lstrip()) != indent:
            i += 1
            continue
        var = im.group(2)
        if not re.search(r"(?<![\w.])" + re.escape(var) + r"\b", cond):
            i += 1
            continue
        close = next((j for j in range(i + 1, len(out)) if out[j] == pad + "}"), None)
        if close is None or close == i + 1:
            i += 1
            continue
        body = out[i + 1:close]
        if any(re.search(r"(?<!\w)continue\s*;", b) for b in body):
            i += 1
            continue
        incm = re.match(r"(" + re.escape(var) + r"(?:\+\+|--)|"
                        + re.escape(var) + r" [-+*/%|&^]?= .+);$", body[-1].strip())
        if not incm:
            i += 1
            continue
        for_line = pad + "for (%s; %s; %s) {" % (im.group(1), cond, incm.group(1))
        out = out[:i - 1] + [for_line] + body[:-1] + out[close:]
        i += 1
    return out


class ModuleDecompiler:
    def __init__(self, module: Module, comments: bool = False):
        self.m = module
        self.comments = comments
        self.lines: list[str] = []
        #: (class, member) -> the initialiser list its declaration carries.
        #: Filled while a constructor is decompiled and read when the
        #: property declarations are written, which is why `_render_class`
        #: decompiles the constructors into a buffer first.
        self.member_lists: dict[tuple[str, str], str] = {}

    def emit(self, s: str = "") -> None:
        self.lines.append(s)

    def _wrap_namespace(self, start, namespace):
        if namespace:
            self.lines[start:] = namespace_block("\n".join(self.lines[start:]), namespace).splitlines()

    def render(self) -> str:
        m = self.m
        info = getattr(m, "nvgt_info", None)
        if info is not None:
            for plugin in info.plugins:
                self.emit(f"#pragma plugin {plugin}")
            for system, namespace in info.namespaces:
                self.emit(f"#pragma namespace {system} {namespace}")
            if info.no_auto_chdir:
                self.emit("#pragma no_auto_chdir")
            self.emit()
        self.emit("// Decompiled from NVGT/AngelScript bytecode.")
        self.emit("// Comments and original formatting are not recoverable;")
        self.emit("// Names are preserved where available; some temporaries are synthesized.")
        self.emit()

        for e in m.enums:
            start = len(self.lines)
            # `shared` is part of the declaration: shared code may only use
            # shared types, so dropping it made every shared class using this
            # enum fail ("Shared code cannot use non-shared type").
            modifiers = ("external " if e.is_external else "") + ("shared " if e.is_shared else "")
            self.emit(f"{modifiers}enum {e.name} {{")
            for n, v in e.enum_values:
                self.emit(f"    {n} = {v},")
            self.emit("}")
            self._wrap_namespace(start, e.namespace_)
            self.emit()
        for t in m.typedefs:
            start = len(self.lines)
            self.emit(f"typedef {t.typedef_target.format()} {t.name};")
            self._wrap_namespace(start, t.namespace_)
            self.emit()

        # A funcdef that names one of the module's own classes goes after
        # the classes in an engine that resolves no type forward (the 2010
        # beta); everywhere else it stays here, ahead of them.
        late_funcdefs = []
        if getattr(m, "declare_before_use", False):
            class_names = {c.name for c in m.classes}
            late_funcdefs = [f for f in m.funcdefs if f.parent_class is None
                             and any(re.search(r"(?<![\w])" + re.escape(n) + r"(?![\w])",
                                               funcdef_declaration(f))
                                     for n in class_names)]
        early_funcdefs = [f for f in m.funcdefs if f not in late_funcdefs]
        for f in early_funcdefs:
            if f.parent_class is None:
                self.emit(namespace_block(funcdef_declaration(f), f.namespace_))
        if early_funcdefs:
            self.emit()

        for imported in m.imported_functions:
            function = imported.signature
            declaration = "import " + function_signature(function, include_modifiers=False)
            declaration += f' from "{_esc(imported.module)}";'
            self.emit(namespace_block(declaration, function.namespace_))
        if m.imported_functions:
            self.emit()
        for c in m.classes:
            self._render_class(c)
        for f in late_funcdefs:
            self._render_late_funcdef(f)
        self._member_funcs = {id(f) for c in m.classes
                              for f in (c.methods + c.constructors + c.factories
                                        + ([c.destructor] if c.destructor else []))}
        self._render_globals()
        seen: set[str] = set()
        for f in m.script_functions:
            if f.object_type is not None or "$" in f.name:
                continue      # class methods render with their class
            if f.signature(False) in seen:
                continue
            seen.add(f.signature(False))
            self._render_function(f)
            self.emit()
        for f in m.global_functions:
            if f.signature(False) in seen or f.object_type is not None:
                continue
            seen.add(f.signature(False))
            self._render_function(f)
            self.emit()
        return "\n".join(self.lines).rstrip() + "\n"

    def _render_late_funcdef(self, f) -> None:
        """A funcdef emitted after the classes it names (the 2010 beta)."""
        self.emit(namespace_block(funcdef_declaration(f), f.namespace_))
        self.emit()

    def _render_class(self, c: TypeInfo) -> None:
        start = len(self.lines)
        self.emit(class_header(c) + " {")
        for f in self.m.funcdefs:
            if f.parent_class is c:
                self.emit("    " + funcdef_declaration(f))
        sizes = _member_array_sizes(c)
        # **The constructors are decompiled first, into a buffer.** A member
        # declared with an initialiser list is built in the constructor's
        # prologue and its store is dropped as generated code, so the list
        # survives only on the declaration -- and only the simulation knows
        # the elements. Buffering is what lets the declaration be written
        # after the body that found them, without decompiling twice.
        constructors: list[tuple[str, list[str]]] = []
        seen_ctors: set[str] = set()
        for f in c.constructors:
            key = f.signature(False)
            if key in seen_ctors:
                continue
            seen_ctors.add(key)
            pnames = [name for _, name in _parameter_layout(f)]
            constructors.append(("    " + function_signature(f, pnames) + " {",
                                 list(self._body(f, 2))))
        for pname, dt, flags in c.properties:
            if flags & 4:
                continue  # inherited properties are declared by the base
            # stored object members carry a spurious is_reference bit;
            # references are not storable, so the declaration never has &
            decl = dt.format()
            if decl.endswith("&"):
                decl = decl[:-1].rstrip()
            visibility = "private " if flags & 1 else "protected " if flags & 2 else ""
            # An array member declared with a length is created with it by the
            # constructor's generated prologue, which is dropped: the length
            # only survives on the declaration. Without it `input_recorder`'s
            # constructor wrote past the end of two members, and the engine
            # said only "Failed to initialize global variable 'recorder'".
            length = sizes.get(pname)
            suffix = f"({length})" if length is not None else ""
            # A member initialiser list, which BGT accepts at class scope --
            # asked of the engine before this was emitted. Without it
            # `string[] text1;` stands alone and every read of it is an
            # empty array: Build to Survive's server threw
            # `Index out of bounds` the moment a player joined.
            items = self.member_lists.get((c.name, pname))
            initialiser = f" = {items}" if items and not suffix else ""
            self.emit(
                f"    {visibility}{decl} {pname}{suffix}{initialiser};")
        if c.properties:
            self.emit()
        for header, body in constructors:
            self.emit(header)
            for line in body:
                self.emit(line)
            self.emit("    }")
            self.emit()
        seen_methods: set[str] = set()
        for f in c.methods:
            if "$" in f.name:
                continue
            # A class's method list is ALL its virtual methods, inherited ones
            # included, as asFUNC_VIRTUAL stubs owned by whichever class first
            # declared them; the bodies live in the VFT, each owned by the
            # class that implements it. Pair them by name, parameters and
            # const-ness -- NOT by owner-qualified signature, which never
            # matches an override (`ini_settings_helper::raw_dump` vs the stub
            # `settings_helper::raw_dump`): the override's body was lost to
            # `// (no code)` while inherited bodies were copied into the
            # derived class, touching the base's private members.
            body_f = f
            if not body_f.bytecode:
                impl = next((vf for vf in c.vft if vf.bytecode
                             and _method_key(vf) == _method_key(f)), None)
                if impl is not None:
                    body_f = impl
            owner = body_f.object_type
            if (not c.is_interface and owner is not None and owner is not c
                    and owner.format_name() != c.format_name()):
                continue            # inherited, not overridden: the base declares it
            key = body_f.signature(False)
            if key in seen_methods:
                continue
            seen_methods.add(key)
            if c.is_interface:
                self.emit(self._signature(body_f, indent=1) + ";")
                continue
            self.emit(self._signature(body_f, indent=1))
            self.emit("    {")
            for line in self._body(body_f, 2):
                self.emit(line)
            self.emit("    }")
            self.emit()
        if c.destructor is not None and not c.is_interface:
            self.emit(self._signature(c.destructor, indent=1))
            self.emit("    {")
            for line in self._body(c.destructor, 2):
                self.emit(line)
            self.emit("    }")
            self.emit()
        self.emit("}")
        self._wrap_namespace(start, c.namespace_)
        self.emit()

    def _signature(self, f: Function, indent: int = 0) -> str:
        pnames = [name for _, name in _parameter_layout(f)]
        return "    " * indent + function_signature(f, pnames)

    def _body(self, f: Function, indent: int) -> list[str]:
        if not f.bytecode:
            return [f"{'    ' * indent}// (no code)"]
        try:
            fd = FuncDecompiler(self.m, f, self.comments)
            initial_names = dict(fd.var_names)
            ev = fd.run()
            # A mutable object may first be recognized at a method call, after
            # its constructor or writes in earlier branches. Simulate again
            # with the discovered lvalues so those earlier writes are retained.
            # Repeat while each pass finds more: a slot folded into another
            # slot's expression only becomes visible once that one is a
            # variable, so one pass is not a fixed point.
            # A value folded into more than one read is a call run more than
            # once, and the fix has to land *before* the first read -- so it
            # takes a second simulation that already knows. Paladin's
            # `file_menu` ran its menu four times where the source ran it once
            # and compared the result three ways; the menu came back after
            # every selection.
            duplicates = {key for key, n in fd.fold_reads.items()
                          if n >= _fold_limit(fd, key)} | fd.promoted_after_fold
            # An `ALLOC`'s destination is on the stack, so only a pass that
            # has RUN knows which slots it constructs -- and a slot
            # constructed more than once is the compiler's scratch rather
            # than a variable (`_reused_object_slot`). So the sites found
            # here are carried forward and a further pass is run for them,
            # exactly as for a duplicated bind.
            allocs: dict[int, list[int]] = {}
            seeded: set[int] = set()
            reused = {off for off, at in fd.alloc_sites.items() if len(at) > 1}
            rounds = 0
            while rounds < 4 and (fd.var_names != initial_names or duplicates
                                  or reused - seeded):
                rounds += 1
                discovered, types = dict(fd.var_names), dict(fd.var_types)
                forced = set(fd.forced_slots)
                carried = set(fd.duplicate_binds) | duplicates
                for off, at in fd.alloc_sites.items():
                    allocs[off] = list(at)
                seeded |= reused
                # The three body analyses are pure functions of the
                # bytecode, which this pass does not change, so they carry
                # across rather than being walked again. They are memoised
                # per instance deliberately -- a `FuncDecompiler` built
                # without `__init__` must see the unwalked state -- and that
                # left the re-simulation paying for all of them FIVE times:
                # on Manamon 2's `create_kiarre`, 68,692 instructions,
                # `slot_webs` alone was 18 of the body's 75 seconds. They
                # are dropped with the instances at the end of the body, so
                # nothing is retained per function.
                analysis = (fd._io_cache, fd._succ_cache, fd._web_cache)
                fd = FuncDecompiler(self.m, f, self.comments)
                fd._io_cache, fd._succ_cache, fd._web_cache = analysis
                initial_names = dict(fd.var_names)
                fd.var_names.update(discovered)
                fd.var_types.update(types)
                fd.forced_slots.update(forced)
                fd.duplicate_binds = carried
                fd.known_construct_sites = {off: list(at)
                                            for off, at in allocs.items()}
                ev = fd.run()
                # Only slots this pass newly found, or the loop never
                # terminates: `ALLOC` runs on every pass, so the same sites
                # come back and re-adding them would spin.
                reused = {off for off, at in fd.alloc_sites.items()
                          if len(at) > 1}
                # Only genuinely new ones, or this never reaches a fixed point:
                # a promoted bind is no longer folded, so it stops being
                # counted, and re-adding it would loop.
                duplicates = {key for key, n in fd.fold_reads.items()
                              if n >= _fold_limit(fd, key)
                              and key not in carried} | (
                    fd.promoted_after_fold - carried)
            lost = _lost_calls(fd, ev)
            if lost:
                # Put each one back where the bytecode ran it. Events are
                # sorted by position rather than kept in append order, which
                # is what lands the statement inside the arm it belongs to --
                # `load_sound`'s two calls are in opposite arms of one `if`.
                ev = sorted(ev + [Event("stmt", pos, ("", text + ";"))
                                  for pos, text in lost],
                            key=lambda event: event.pos)
            # Stripped metadata reuses scalar slots across sibling blocks.
            # Keep one declaration in the function and initialization at its
            # original position, rather than declaring in just the first arm.
            declarations = []
            hoisted_names: set[str] = set()

            def _is_scalar(dt):
                return (dt.obj_type is None or dt.obj_type.kind == "enum"
                        or dt.is_object_handle or dt.obj_type.name == "string")

            scalar_names = {fd.name_of(off) for off, dt in fd.var_types.items()
                            if off > 0 and fd.is_named(off) and _is_scalar(dt)}
            # A reused slot carries several debug variables at different scopes
            # (slot 2 is `int i` in one loop, then `int total`); var_names keeps
            # only the last, so a transient scalar name like a loop's `i` would
            # be missing here and its declaration left un-hoisted -- and a
            # second `i` on another slot then makes two `int i = 0;` at one
            # scope, "'i' is already declared". Take every scalar name.
            scalar_names |= {v.name for v in f.variables
                             if v.name and v.stack_offset > 0 and _is_scalar(v.type)}
            # A slot the simulation promoted to a variable is hoisted whatever
            # its type: it was promoted because it is read in more than one
            # place, and those places are not always one scope.
            scalar_names |= {fd.name_of(off) for off in fd.forced_slots}
            for event in ev:
                if event.kind != "stmt":
                    continue
                typename, text = event.data
                if not typename:
                    continue
                # Up to the first non-identifier character, so the
                # constructor form counts too: `string local_11("");` is a
                # declaration, and matching on the first *word* missed it --
                # it then stayed inside the block it was written in while
                # later statements in the enclosing one used it ("'local_11'
                # is not declared").
                match = re.match(r"[A-Za-z_][A-Za-z_0-9]*", text)
                name = match.group(0) if match else ""
                # A local this decompiler generates belongs to the function,
                # not to the block the call happened to be in.
                if name in scalar_names or GENERATED_LOCAL.match(name):
                    # One hoisted declaration per name: a slot declared in
                    # several sibling scopes shows up here once per scope.
                    # Hoisted WITHOUT its initialiser, so a `const` local
                    # would then be assigned: "Expression is not an l-value"
                    # (basic_character_controller's `const float idx = ...`).
                    decl = "    " * indent + f"{typename.removeprefix('const ')} {name};"
                    # One per NAME, not per text: two loops can each declare
                    # `i` -- one `uint`, one `int` -- and both hoisted is
                    # "'i' is already declared".
                    if name not in hoisted_names:
                        hoisted_names.add(name)
                        declarations.append(decl)
                    # **A handle is reassigned with `@`, and the typename is
                    # what says so.** It is the string the declaration above
                    # was just built from, so it cannot disagree with it.
                    # Looked up by NAME in `var_names` instead, this missed
                    # every name that reached `scalar_names` through the
                    # debug variables: that map keeps one name per slot, and
                    # a reused slot carries several. Build to Survive's
                    # server is the cost -- `player@ handel;` declared and
                    # then `handel = get_player(id);`, which the engine
                    # refuses with "No appropriate opAssign method found in
                    # 'player'", because without the `@` it is a value copy
                    # into whatever the handle points at.
                    is_handle = typename.rstrip().endswith("@")
                    prefix = "@" if is_handle and text != name + ";" else ""
                    if text.startswith(name + "("):
                        # The constructor form has to become an assignment:
                        # with the declaration hoisted away, `local_11("");`
                        # on its own is a call to something that is not there.
                        bare = typename.removeprefix("const ").strip()
                        text = "%s = %s%s" % (name, bare, text[len(name):])
                    event.data = ("", "" if text == name + ";" else prefix + text)
            ev = [e for e in ev if e.kind != "stmt" or e.data != ("", "")]
            # A member's initialiser list is built here and its store is
            # dropped, so the elements have to reach the property
            # declaration. This is the only point that has both.
            if f.object_type is not None:
                for member, text in fd.member_lists().items():
                    self.member_lists[(f.object_type.name, member)] = text
            scopes = _recover_plain_scopes(ev, f, self.m.classes)
            st = Structurer(ev, f, scopes)
            body = _use_compound_assignment(declarations + st.render(indent))
            body = _declare_read_before_written(body, fd, indent)
            body = _hoist_escaping_declarations(body, indent)
            body = _drop_unreachable(body)
            body = _drop_unread_returns(body)
            return _drop_redundant_parens(_reconstruct_for_loops(body))
        except Exception as ex:               # decompilation must not crash
            return [f"{'    ' * indent}// [decompiler error: {ex!r}]"]

    def _render_function(self, f: Function) -> None:
        if id(f) in getattr(self, "_member_funcs", ()):  # rendered in its class
            return
        start = len(self.lines)
        self.emit(self._signature(f))
        self.emit("{")
        for line in self._body(f, 1):
            self.emit(line)
        self.emit("}")
        self._wrap_namespace(start, f.namespace_)

    def _render_globals(self) -> None:
        original = self.m
        try:
            start_index = 0
            while start_index < len(original.globals):
                namespace = original.globals[start_index].namespace_
                end = start_index + 1
                while end < len(original.globals) and original.globals[end].namespace_ == namespace:
                    end += 1
                self.m = copy.copy(original)
                self.m.globals = original.globals[start_index:end]
                start = len(self.lines)
                self._render_global_group(namespace, start_index)
                self._wrap_namespace(start, namespace)
                start_index = end
        finally:
            self.m = original

    def _render_global_group(self, namespace, start_index=0) -> None:
        m = self.m
        if not m.globals:
            return
        init_stmts: dict[str, list[str]] = {}
        init_decls: dict[str, list[str]] = {}
        for g in m.globals:
            if g.init_func is not None and g.init_func.bytecode:
                try:
                    fd = FuncDecompiler(m, g.init_func, False)
                    ev = fd.run()
                    st = Structurer(ev, g.init_func)
                    init_stmts[g.name] = st.render()
                    init_decls[g.name] = _initialiser_declarations(
                        fd, init_stmts[g.name], g.name)
                except Exception:
                    init_stmts[g.name] = []
                    init_decls[g.name] = []
        helpers = []
        for index, g in enumerate(m.globals, start_index):
            list_expr = self._global_list_expr(g)
            if list_expr is not None:
                self.emit(f"{g.type.format()} {g.name} = {list_expr};")
                continue
            stmts = init_stmts.get(g.name) or []
            # **A default construction of the global itself is redundant**,
            # because the declaration already performs one -- so BGT's
            # `string gameMode;` came out as a whole helper function:
            #
            #     string gameMode = __nvgt_global_init_49();
            #     string __nvgt_global_init_49() {
            #         string gameMode;
            #         gameMode = string();       <- this line
            #         gameMode = "";
            #         return gameMode;
            #     }
            #
            # Two statements, so the single-statement fold below could not
            # fire and a helper was emitted for a global that holds "".
            # Dropping it is safe for one reason and one only: the next
            # statement overwrites the name without reading it, so the value
            # being dropped is unreachable, and `T()` has nothing to run
            # besides the construction the declaration does anyway.
            stmts = _drop_redundant_construction(g.type, g.name, stmts,
                                                 namespace)
            # A global of a script class whose constructor takes arguments has
            # to be DECLARED with them. `T x = T(a, b);` needs a default
            # constructor and an opAssign, and a class with only an
            # argument-taking constructor has neither -- so this form is not a
            # tidier rendering, it is the only one that compiles. Tried before
            # anything else, because it subsumes the single-statement fold
            # below for exactly the cases that fold cannot express.
            qualified_name = (namespace + "::" if namespace else "") + g.name
            listed = (_fold_element_list(stmts, qualified_name)
                      or _fold_element_list(stmts, g.name))
            if listed is not None:
                self.emit(f"{g.type.format()} {g.name} = {listed};")
                continue
            built = _fold_to_construction(g.type, stmts, qualified_name) \
                or _fold_to_construction(g.type, stmts, g.name)
            if built is not None:
                self.emit(f"{g.type.format()} {g.name}({built});")
                continue
            # fold the final assignment into the declaration
            decl = f"{g.type.format()} {g.name};"
            if len(stmts) == 1:
                last = stmts[-1].strip()
                qualified = (namespace + "::" if namespace else "") + g.name
                if last.startswith(f"{qualified} = "):
                    expr = last[len(qualified) + 3:-1] if last.endswith(";") \
                        else last[len(qualified) + 3:]
                    initialiser = _initialiser(g.type, expr)
                    decl = (f"{g.type.format()} {g.name};" if initialiser is None
                            else f"{g.type.format()} {g.name} = {initialiser};")
                    stmts = stmts[:-1]
            if stmts:
                qualified = (namespace + "::" if namespace else "") + g.name
                # Replace identifier tokens without changing string literals.
                pattern = re.compile(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*[\s\S]*?\*/)|(?<![A-Za-z_0-9:])'''
                                     + re.escape(qualified) + r"\b")
                stmts = [pattern.sub(lambda match: match.group(0) if match.group(1) else g.name, stmt)
                         for stmt in stmts]
                # Executable initializer statements belong in a function;
                # emitting them at module scope is invalid AngelScript.
                helper = f"__nvgt_global_init_{index}"
                self.emit(f"{g.type.format()} {g.name} = {helper}();")
                local_type = copy.copy(g.type)
                local_type.is_readonly = False
                helpers.append((helper, local_type.format(), g.name, stmts,
                                init_decls.get(g.name) or []))
            else:
                self.emit(decl)
        self.emit()
        for helper, typename, name, stmts, decls in helpers:
            self.emit(f"{typename} {helper}() {{")
            self.emit(f"    {typename} {name};")
            for decl in decls:
                self.emit("    " + decl)
            for stmt in stmts:
                self.emit("    " + stmt)
            self.emit(f"    return {name};")
            self.emit("}")
            self.emit()

    @staticmethod
    def _global_list_expr(g) -> str | None:
        """Recover the initializer-list protocol used by AngelScript.

        The list buffer itself is VM bookkeeping. String arrays and the
        dictionary form used by NVGT's settings library can be expressed
        directly in source, preserving their values without leaking those
        low-level instructions into the output.
        """
        f = g.init_func
        if f is None or not any(i.name == "AllocMem" for i in f.bytecode):
            return None
        strings = [i.string_const for i in f.bytecode
                   if i.string_const is not None]
        size = next((i.qw_arg for i in f.bytecode
                     if i.name == "SetListSize"), None)
        typename = g.type.obj_type.name if g.type.obj_type else ""
        if typename == "array" and len(g.type.template_subtypes) == 1 \
                and g.type.template_subtypes[0].format().replace("const ", "") == "string" \
                and size == len(strings):
            return "{" + ", ".join(f'\"{_esc(s)}\"' for s in strings) + "}"
        if typename == "dictionary":
            funcs = [i.func_ref for i in f.bytecode if i.name == "FuncPtr"]
            if size == len(strings) == len(funcs) and all(funcs):
                entries = [f'{{\"{_esc(key)}\", @{fn.name}}}'
                           for key, fn in zip(strings, funcs)]
                return "{" + ", ".join(entries) + "}"
        return None


# --------------------------------------------------------------------------

def decompile_module(m: Module, comments: bool = False) -> str:
    return ModuleDecompiler(m, comments).render()


def load_stream(path: str, raw: bool = False) -> Module:
    data = Path(path).read_bytes()
    if not raw:
        data = unwrap_bytecode(data)
    return read_module(data)


def load_any(path: str) -> Module:
    """Load from anything: raw bytecode, ASBC-wrapped stream, or a packaged
    NVGT executable (delegates the payload to extract.py)."""
    data = Path(path).read_bytes()
    if data[:4] == b"ASBC":
        return load_stream(path, raw=False)
    if data[:2] == b"MZ" or data[:4] == b"\x7fELF":
        try:                      # installed as a package
            from . import extract
        except ImportError:       # run directly from a checkout
            import extract
        info, stream = extract.extract(Path(path))
        module = read_module(info.bytecode)
        module.nvgt_info = info
        return module
    return load_stream(path, raw=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--comments", action="store_true")
    parser.add_argument("--disasm", action="store_true")
    args = parser.parse_args()
    try:
        module = load_stream(args.input, raw=True) if args.raw else load_any(args.input)
        if args.disasm:
            try:                      # installed as a package
                from .disasm import Disassembler
            except ImportError:       # run directly from a checkout
                from disasm import Disassembler
            result = Disassembler(module).render()
        else:
            result = decompile_module(module, comments=args.comments)
        if args.output:
            if args.output.resolve() == Path(args.input).resolve():
                raise ValueError("output must differ from input")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(result, encoding="utf-8", newline="\n")
        else:
            sys.stdout.write(result)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Decompilation failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
