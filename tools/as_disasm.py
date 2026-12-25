"""
as_disasm -- readable disassembly of a recovered AngelScript module.

`as_opcodes.disassemble` decodes a bytecode span into instructions; this turns
that into something a person can read, by resolving every operand that indexes
one of the module's tables:

    CALL 5343        ->  CALL  set_sound_decryption_key
    PGA  10050       ->  PGA   "data.dat"
    ADDSi 412, 88    ->  ADDSi player_object::position
    JMP  32          ->  JMP   L4

Which operand slot indexes which table was fixed by **range analysis against the
real tables**, not by assumption: every slot's observed maximum was checked
against every table's size, and the right answer saturates. Across Manamon 2's
11,085,747 decoded instructions:

    CALL / CALLSYS / CALLINTF  max 8179  vs  usedFunctions        8180   exact
    PGA (even)/2               max 10180 vs  usedStringConstants 10181   exact
    PshG4 (odd-1)/2            max 538   vs  usedGlobalProps       539   exact
    LoadThisR arg0             max 6522  vs  usedObjectProps      6523   exact
    LoadThisR arg1             max 1661  vs  usedTypeIds          1662   exact

A saturating maximum makes an off-by-one impossible: one more and it would not
fit, one fewer and the last entry would be unreachable.

## Global-pointer operands are encoded differently per dialect

This is the piece that fails quietly, in both directions.

In `len2`, `PGA` and friends do not carry a plain index -- they carry
`2 * index + tag`, where tag 0 means the string-constant table and tag 1 means
the global-property table. In Manamon 2, 149,656 `PGA` operands are even (string
literals) and 106 are odd (globals: `player`, `current_map`, `save_data`).
Reading them all as literals resolves the 106 to whatever happens to sit at that
index in the other table -- a real string, from the wrong place.

In `tagged` there is no tag bit: the operand is a plain index into
usedGlobalProps, and string literals have their own `STR` opcode so nothing has
to share the field. Psycho Strike's `PshG4` tops out at 170 against 171 globals
-- saturated -- and its operands are freely odd and even, which is what rules the
tagged-union reading out. Applying the len2 rule here halves every index and
still produces a real global name: `pack_file::open(retreave, ...)` comes out as
`pack_file::open(money_wanted, ...)`.

## Units

Two fields count **instructions, not dwords** -- the bytecode length and jump
offsets. A jump target is

    target_instruction = current_instruction + 1 + operand

(the +1 because the offset is relative to the instruction *after* the branch).
Read as dwords instead, a majority of jumps still land on a valid instruction
boundary and silently point at the wrong one.
"""

import argparse
import decimal
import json
import struct
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence

try:                      # installed as a package
    from . import as_early, as_module, as_opcodes
except ImportError:       # run directly from a checkout
    import as_early
    import as_module
    import as_opcodes


# Primitive token ids, from BGT's own shipped class sources and from member
# access widths -- not guessed. (This cited a per-title document that is not in
# this repository, and per-title findings do not belong here; the evidence is
# the engine's own include folder, which ships with it.)
TOKEN_NAMES: Dict[int, str] = {
    65: "bool", 68: "int", 69: "int8", 70: "int16", 71: "int64",
    75: "uint", 76: "uint8", 77: "uint16", 78: "uint64",
    79: "float", 80: "void", 92: "double",
}

# Which operand slot indexes which table, per opcode. Established by the range
# analysis in the module docstring. Roles:
#   function   -> usedFunctions
#   string     -> usedStringConstants
#   globalptr  -> tagged: even = usedStringConstants, odd = usedGlobalProps
#   objprop    -> usedObjectProps
#   typeid     -> usedTypeIds
#   objtype    -> usedTypes
#   jump       -> instruction-relative branch target
OPERAND_ROLES: Dict[str, Dict[int, str]] = {
    "CALL": {0: "function"}, "CALLSYS": {0: "function"},
    "CALLINTF": {0: "function"}, "CALLBND": {0: "function"},
    "Thiscall1": {0: "function"},

    "STR": {0: "string"},

    "PGA": {0: "globalptr"}, "PshGPtr": {0: "globalptr"}, "LDG": {0: "globalptr"},
    "PshG4": {0: "globalptr"}, "SetG4": {0: "globalptr"},
    "CpyGtoV4": {1: "globalptr"}, "CpyVtoG4": {1: "globalptr"},
    "LdGRdR4": {1: "globalptr"},

    # arg0 is a usedObjectProperties index in the *serialised* form; the loader
    # rewrites it into a byte offset, which is why a runtime dump shows +36.
    # ADDSi and LoadThisR share a branch in TranslateFunction, and so do
    # LoadRObjR and LoadVObjR -- all four run the same two lookups, the object
    # property (FUN_00421D10) and the type id (FUN_00423710), on the same
    # relative fields. LoadVObjR occurs only 36 times in the whole corpus, far
    # too few to settle by range analysis; it does not need to be, because it is
    # literally the same code path as LoadRObjR's 61,421.
    "ADDSi": {0: "objprop", 1: "typeid"},
    "LoadThisR": {0: "objprop", 1: "typeid"},
    "LoadRObjR": {1: "objprop", 2: "typeid"},
    "LoadVObjR": {1: "objprop", 2: "typeid"},

    "TYPEID": {0: "typeid"}, "Cast": {0: "typeid"},

    # ALLOC's second operand is a usedFunctions index that is **one-based**,
    # with 0 meaning "this type has no script constructor". Read straight, it
    # resolves to a real function that is simply the wrong one -- the owner
    # matches the allocated type in 322 of 15,619 sites. Subtracting one takes
    # that to 15,619 of 15,619, and to 1,793/1,793 and 2,460/2,460 on the other
    # two titles. asCReader::TranslateFunction is explicit about it:
    #     else if (op == 0x40) {            // ALLOC
    #         ...FindObjectType(arg0)...
    #         if (arg1 != 0) FindFunction(arg1 - 1);
    "ALLOC": {0: "objtype", 1: "ctorfunc"},
    "FREE": {1: "objtype"}, "REFCPY": {0: "objtype"}, "ObjType": {0: "objtype"},
    # `RefCpyV` is `PSF dest` + `REFCPY`, so its second operand is the same
    # object type `REFCPY` and `FREE` carry -- and it had no role at all, so it
    # printed as a bare index. Checked rather than assumed: all 3,456 of them in
    # two titles resolve to a type, and in every one of the 2,807 cases where the
    # slot is also freed the type AGREES with the paired `FREE`, which is the
    # cross-check that makes it evidence instead of a small integer landing
    # inside a table. `bgt roundtrip` compares named operands BY NAME, so
    # without this a rebuild's reordered type table read as a changed constant.
    "RefCpyV": {1: "objtype"},

    "JMP": {0: "jump"}, "JZ": {0: "jump"}, "JNZ": {0: "jump"},
    "JS": {0: "jump"}, "JNS": {0: "jump"}, "JP": {0: "jump"}, "JNP": {0: "jump"},
    "JLowZ": {0: "jump"}, "JLowNZ": {0: "jump"},
}

JUMP_OPCODES = frozenset(op for op, roles in OPERAND_ROLES.items()
                         if "jump" in roles.values())


def type_name(dt: Optional[Dict[str, Any]]) -> str:
    """Render a ReadDataType record as a type expression."""
    if not isinstance(dt, dict):
        return "?"
    if "ref" in dt and "token" not in dt:
        return "T%d" % dt["ref"]
    obj = dt.get("type")
    base: str
    if obj is not None:
        base = _type_info_name(obj)
    else:
        token = dt.get("token", -1)
        base = TOKEN_NAMES.get(token, "tt%s" % token)
    if dt.get("const"):
        base = "const " + base
    if dt.get("handle"):
        base += "@"
    if dt.get("reference"):
        base += "&"
    return base


def _type_info_name(obj: Optional[Dict[str, Any]]) -> str:
    if obj is None:
        return "void"
    kind = obj.get("kind")
    if kind == "named":
        # Qualified when the type lives in a namespace: two script classes can
        # share a name (Manamon 2 has `sound_pool` and `rhythm::sound_pool`),
        # and every table keyed by this text has to tell them apart.
        name = str(obj.get("name") or "?")
        ns = obj.get("namespace")
        return "%s::%s" % (ns, name) if ns else name
    if kind == "subtype":
        return str(obj.get("name") or "T")
    if kind == "child":
        return "%s::%s" % (_type_info_name(obj.get("owner")), obj.get("name", "?"))
    if kind == "listpattern":
        return "list<%s>" % _type_info_name(obj.get("of"))
    if kind == "template":
        subs = []
        for s in obj.get("subtypes", []):
            subs.append(type_name(s) if "token" in s or "ref" in s
                        else "typeid%s" % s.get("typeid"))
        return "%s<%s>" % (obj.get("name", "?"), ", ".join(subs) or "?")
    return "?"


def function_label(f: Dict[str, Any]) -> str:
    """`owner::name`, or `<global>::name` for a free function."""
    owner = _type_info_name(f["owner"]) if f.get("owner") else "<global>"
    return "%s::%s" % (owner, f.get("name", "?"))


def signature(f: Dict[str, Any]) -> str:
    params = ", ".join(type_name(p) for p in f.get("params", []))
    return "%s %s(%s)" % (type_name(f.get("returns")), function_label(f), params)


def _s32(value: int) -> int:
    """A jump offset as the SIGNED dword it is.

    A backward branch is a negative delta, and the operand arrives as the
    unsigned integer the stream stored -- so without this every loop's back
    edge resolves to nothing and only the forward jumps land.
    """
    return value - 0x100000000 if value >= 0x80000000 else value


class UnsupportedModule(Exception):
    """This path cannot read this module's generation, and says which.

    **An ordinary exception rather than `SystemExit`**, which is the mistake
    this replaces. `SystemExit` derives from `BaseException`, so it walked
    straight through the `except Exception` in `bgt_project._origins` -- the
    catch that exists precisely so a recovery carries on when the library
    attribution cannot read a module -- and `bgt recover` died on every one
    of the five early titles. The message was right and the class was wrong,
    and nothing caught it because nothing was meant to.

    The CLI turns it into a clean refusal; a caller that can do without this
    step catches it and carries on.
    """


class Module:
    """A parsed module plus the tables needed to name things in its bytecode."""

    dialect = as_module.LEN2          # overridden per instance in __init__

    def __init__(self, path: str, opcodes: Dict[int, Dict[str, Any]]) -> None:
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.path = path
        self.opcodes = opcodes
        self.info = self._read(path, opcodes)
        self.dialect = self.info["dialect"]
        self.blocks = self.info["blocks"] or []
        self.tail = self.info["tail"] or {}
        self.parse_errors = self.info.get("parse_errors") or []
        #: Which generation's bytecode storage this module uses, which
        #: decides how an operand is read and what a jump offset counts.
        self.early = bool(self.info.get("early"))

        self.used_functions = self.tail.get("used_functions", [])
        self.used_strings = self.tail.get("used_string_constants", [])
        self.used_global_props = self.tail.get("used_global_props", [])
        self.used_object_props = self.tail.get("used_object_props", [])
        self.used_types = self.tail.get("used_types", [])
        self.used_type_ids = self.tail.get("used_type_ids", [])

        # class name -> its own property table, for naming member accesses
        # Keyed by the namespace-qualified name, the same text _type_info_name
        # renders an owner as -- see the `sound_pool` note there.
        self.properties: Dict[str, List[Dict[str, Any]]] = {
            _qualified(b): b.get("properties", []) for b in self.blocks}
        # Every class and interface the module declares. Script objects are
        # always reference types, which decides how a call returns them.
        self.script_classes = frozenset(b["name"] for b in self.blocks)
        self.script_classes_qualified = frozenset(_qualified(b) for b in self.blocks)
        # Named types that are never returned through a caller-supplied
        # address: script classes (reference types) and the module's own enums
        # and typedefs (scalars, returned in the value register).
        scalars = {e["name"] for e in self.info.get("enums") or []}
        scalars |= {t[0]["name"] if isinstance(t, tuple) else t.get("name", "")
                    for t in self.tail.get("typedefs", []) if t}
        self.non_value_types = self.script_classes | frozenset(scalars)

        self.functions = self._collect_functions()
        self.register_returns = self._register_returns()
        self.plain_global_index = self._plain_global_index()

    @staticmethod
    def _read(path: str, opcodes: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
        """Parse the module, or say precisely why this path cannot.

        **The 2010-2012 generation is a different format, not a third
        dialect**, and `as_module` cannot read it: the tail comes back empty,
        so every tool built on this got a module with **no bodies at all**.
        `bgt audit` then paired 0 of 0 and reported `NOTHING PAIRED -- this
        audit measured nothing`, which is honest and says nothing about why.

        **And reading the records is not enough**, which is the thing worth
        recording here. `as_early` parses those modules end to end, and
        `bgt_asir` already falls back to it -- so giving this class the same
        fallback is four lines, and it makes things worse. It supplies the
        RECORDS and not the BODIES: an early body's operands are raw words
        and quadwords rather than encoded integers, read out of
        `ReadByteCode`'s own switch, which is exactly why
        `as_opcodes.disassemble` cannot step them.

        Tried, and the measurement is why it was taken back out. Palace
        Punch-up's `sound_is_active` decoded as **20 instructions of 91
        declared** with operands like -18375530906935973120, and `bgt audit`
        then compared that against the recovered text and reported **76 lost
        constants on that title and 141 on Perilous Hearts** -- every one of
        them noise, and every row shaped exactly like a real finding.

        An instrument that answers anyway is worse than one that declines,
        and a refusal turned into a wrong number is the worst of the three.
        So it declines, and names the release and the reader that does handle
        it: `bgt early` reads these modules, and `bgt recover` goes through
        `bgt_asir`, which has its own decoder for them.
        """
        info = None
        try:
            info = as_module.summarize(path, opcodes=opcodes)
        except Exception:                            # noqa: BLE001
            info = None
        if info is not None and info.get("tail"):
            return info
        with open(path, "rb") as fh:
            data = fh.read()
        early = as_early.summarize(data, opcodes)
        if early is not None and early.get("eof"):
            return early
        if info is not None:
            return info
        raise UnsupportedModule(
            "neither reader could parse this module: %s"
            % ((early or {}).get("error") or "unknown"))

    def _plain_global_index(self) -> bool:
        """Is a global-pointer operand a plain index, or `2 * index + tag`?

        Decided per BUILD, by `as_opcodes.global_index_is_plain`, from which
        opcode this module's literals arrive through -- not from the string
        dialect. Manamon 1 is `len2` and plain, so the dialect was the wrong
        field to read; it stays as the fallback for a module that carries no
        literals either way.
        """
        str_count = pga_count = 0
        for f in self.functions:
            start, end = f["body"]
            for _off, _op, name, _args in as_opcodes.disassemble(
                    self.data[start:end], self.opcodes):
                if name == "STR":
                    str_count += 1
                elif name == "PGA":
                    pga_count += 1
        answer = as_opcodes.global_index_is_plain(str_count, pga_count)
        return (self.dialect == as_module.TAGGED if answer is None
                else answer)

    def _register_returns(self) -> frozenset:
        """usedFunctions indices whose result is read from the VALUE register.

        A call followed by CpyRtoV4 / CpyRtoV8 takes its result from the value
        register, so nothing was returned through a stack address, whatever
        the declared type looks like. This is how an engine-registered enum
        (`nw_download_state`, say) is told from a registered value type such as
        `string`: the enum's flags are not serialised, but its call sites show
        the protocol. The NVGT decompiler infers registered REF / scalar types
        the same way.
        """
        found = set()
        for f in self.functions:
            start, end = f["body"]
            prev = None
            for _off, _op, name, args in as_opcodes.disassemble(
                    self.data[start:end], self.opcodes):
                if prev is not None and name in ("CpyRtoV4", "CpyRtoV8"):
                    found.add(prev)
                prev = args[0] if name in ("CALL", "CALLSYS", "CALLINTF",
                                           "Thiscall1") and args else None
        return frozenset(found)

    # -- gathering every record that carries a body ------------------------
    def _collect_functions(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen = set()

        def add(f):
            if isinstance(f, dict) and f.get("body") and id(f) not in seen:
                seen.add(id(f))
                out.append(f)

        for b in self.blocks:
            add(b.get("destructor"))
            for ctor, factory in b.get("ctors", []):
                add(ctor)
                add(factory)
            for m in b.get("methods", []):
                add(m)
            for v in b.get("virtuals", []):
                add(v)
        for f in self.tail.get("module_functions", []):
            add(f)
        for f in self.tail.get("global_functions", []):
            add(f)
        for g in self.tail.get("global_properties", []):
            add(g.get("init"))
        return out

    def find(self, needle: str) -> List[Dict[str, Any]]:
        """Functions whose name or `owner::name` contains `needle`."""
        low = needle.lower()
        return [f for f in self.functions
                if low in function_label(f).lower() or low == f.get("name", "").lower()]

    def callers_of(self, needle: str) -> List[Dict[str, Any]]:
        """Function bodies that call something matching `needle`.

        The function you want to read is often not the one you can name. Engine
        functions like `set_sound_decryption_key` are registered by the runtime
        and have no body -- what you actually want is whichever script function
        *calls* it, and that is what names the key. This is the step that
        recovered the pack passwords in both titles.
        """
        low = needle.lower()
        wanted = {i for i, f in enumerate(self.used_functions)
                  if isinstance(f, dict)
                  and (low in function_label(f).lower()
                       or low == (f.get("name") or "").lower())}
        if not wanted:
            return []

        out = []
        for f in self.functions:
            start, end = f["body"]
            for _off, _op, name, args in as_opcodes.disassemble(
                    self.data[start:end], self.opcodes):
                roles = OPERAND_ROLES.get(name, {})
                hit = False
                for j, a in enumerate(args):
                    role = roles.get(j)
                    if role == "function" and a in wanted:
                        hit = True
                    elif role == "ctorfunc" and a and (a - 1) in wanted:
                        hit = True
                if hit:
                    out.append(f)
                    break
        return out

    # -- operand resolution -------------------------------------------------
    def resolve(self, role: str, value: int) -> Optional[str]:
        """Render one operand, or None if it does not resolve.

        Returns None rather than a placeholder so a caller can measure how much
        of a disassembly is actually named -- a resolution rate that quietly
        includes `<invalid>` entries is not a measurement.
        """
        if role == "function":
            f = _at(self.used_functions, value)
            return function_label(f) if isinstance(f, dict) else None
        if role == "ctorfunc":
            # one-based; 0 means the type has no script constructor
            if value == 0:
                return "<no constructor>"
            f = _at(self.used_functions, value - 1)
            return function_label(f) if isinstance(f, dict) else None
        if role == "string":
            s = _at(self.used_strings, value)
            return _quote(s) if s is not None else None
        if role == "globalptr":
            # The two builds encode this differently, and range analysis over a
            # whole module separates them cleanly:
            #
            #   len2    `2 * index + tag`, tag 0 = string constant, 1 = global.
            #           PGA's even operands saturate usedStringConstants exactly
            #           (10180 of 10181) and the odd ones stay inside 539 globals.
            #   tagged  a plain index into usedGlobalProps. Psycho Strike's
            #           PshG4 tops out at 170 against 171 globals -- saturated --
            #           and operands are freely odd and even, so there is no tag
            #           bit to read. String literals get their own STR opcode in
            #           this build, so nothing needs to share the field.
            if self.plain_global_index:
                g = _at(self.used_global_props, value)
                return g["name"] if isinstance(g, dict) else None
            idx, tag = value >> 1, value & 1
            if tag == 0:
                s = _at(self.used_strings, idx)
                return _quote(s) if s is not None else None
            g = _at(self.used_global_props, idx)
            return g["name"] if isinstance(g, dict) else None
        if role == "objprop":
            return self._object_property(value)
        if role == "typeid":
            dt = _at(self.used_type_ids, value)
            return type_name(dt) if dt is not None else None
        if role == "objtype":
            ti = _at(self.used_types, value)
            return _type_info_name(ti) if ti is not None else None
        return None

    def alloc_ctor_translated(self, args: Sequence[int]) -> bool:
        """Is this `ALLOC`'s second operand a constructor index at all?

        **It is not always one, and which builds translate it differs.**
        `TranslateFunction` reads the type first, and BGT 1.3 then looks the
        callee up whenever the operand is non-zero, while the 2010-2012 and
        2012-03 builds skip the lookup entirely unless the type is a SCRIPT
        object -- so for a registered type those leave the field holding
        whatever the compiler put there.

        Both readings are in the corpus, so this is settled **per site by
        the OWNER** rather than per build by a table, which is the same
        evidence that settled the one-based rule itself: there the owner
        matched the allocated type in 15,619 of 15,619 sites once the minus
        one was applied, and in 322 without it.

        | | what the one-based rule names for a registered type |
        |---|---|
        | The Gate | `string::_beh_0_`, **1,592 of 1,592** |
        | Perilous Hearts | `sound_pool::sound_is_active` x633 |

        A function whose owner is the type being allocated is that type's
        constructor; one that belongs to something else is not a
        constructor at all, and naming it is the worst thing a resolver can
        do -- Perilous Hearts' 633 made `bgt audit` report a real method as
        LOST from 104 bodies, across the whole of BGT's own `sound_pool`.

        A script class keeps the reading it has always had, which is the one
        measured at 15,619 of 15,619. True wherever the operands cannot be
        read, because a module whose `usedTypes` cannot be indexed has
        bigger problems than one operand.
        """
        if len(args) < 2 or args[1] == 0:
            return True
        ti = _at(self.used_types, args[0])
        type_name = _type_info_name(ti) if ti is not None else None
        if type_name is None:
            return True
        if (type_name in self.script_classes
                or type_name in self.script_classes_qualified):
            return True
        label = self.resolve("ctorfunc", args[1])
        if label is None:
            return True
        return label.startswith(type_name + "::")

    def object_property_type(self, value: int) -> Optional[Dict[str, Any]]:
        """The declared data type of a usedObjectProps entry, if recoverable."""
        rec = _at(self.used_object_props, value)
        if not isinstance(rec, dict):
            return None
        props = self.properties.get(_type_info_name(rec.get("owner"))) or []
        prop = next((p for p in props if p.get("name") == rec.get("name")), None)
        return prop.get("type") if isinstance(prop, dict) else None

    def global_property_type(self, value: int) -> Optional[Dict[str, Any]]:
        """Declared type of a global-pointer operand, or None for a literal.

        Same encoding rules as resolve("globalptr"): a plain usedGlobalProps
        index in `tagged`, `2 * index + tag` in `len2` with tag 1 = global.
        """
        if self.plain_global_index:
            g = _at(self.used_global_props, value)
        elif value & 1:
            g = _at(self.used_global_props, value >> 1)
        else:
            return None
        return g.get("type") if isinstance(g, dict) else None

    def funcdef_signature(self, dt: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """The signature behind a funcdef-typed value, or None.

        The two dialects store it differently (see CLAUDE.md): the older one
        embeds a whole nested signature in the data type of a
        `_builtin_function_` value, the newer one names the funcdef, whose
        signature is in the module's funcdef section.
        """
        if not isinstance(dt, dict):
            return None
        if isinstance(dt.get("funcdef"), dict):
            return dt["funcdef"]
        obj = dt.get("type")
        if isinstance(obj, dict) and obj.get("kind") == "named":
            for f in self.info.get("funcdefs") or []:
                if isinstance(f, dict) and f.get("name") == obj.get("name"):
                    return f
        return None

    def _object_property(self, value: int) -> Optional[str]:
        rec = _at(self.used_object_props, value)
        if not isinstance(rec, dict):
            return None
        # Both builds store the property's NAME (see
        # as_module.Reader.used_object_prop). A record without one is
        # unresolved, and says so: returning a placeholder such as
        # `owner::prop[11939]` here once counted as "named" and hid a reader
        # bug behind a 100% resolution rate.
        if not rec.get("name"):
            return None
        return "%s::%s" % (_type_info_name(rec.get("owner")), rec["name"])


def _qualified(block: Dict[str, Any]) -> str:
    ns = block.get("namespace")
    return "%s::%s" % (ns, block["name"]) if ns else block["name"]


#: a table index is serialised through a SIGNED 16-bit field, so a module
#: with more than 32,767 entries in a table writes every index above that as
#: a negative number. The compiler's own overflow, faithfully serialised --
#: not a corrupt operand -- so the honest reading is the low 16 bits.
WRAP = 0x10000


def _at(table: List[Any], i: int) -> Any:
    """One table entry, or None.

    A NEGATIVE index is read as an unsigned 16-bit one, but only where the
    table is big enough to hold it. That guard is the whole of why this is
    safe: in a table that cannot reach index 32,768 a negative can never be
    a wrap, so it stays unresolved and a genuinely bad operand is still
    reported as one. Every title in the corpus whose pool is small --
    Psycho Strike 2,660 constants, Manamon 1 7,802, Manamon 2 10,181 --
    is therefore untouched by construction rather than by measurement.

    Crazy Party is the title that needs it: beta 77 carries 51,847 string
    constants and beta 78 carries 52,792, so 423 and 435 `STR` operands in
    their card-definition bodies came back negative and the literal was
    lost. Those literals are the card TAG LISTS and passive effects --
    `plante, -3, croc, 3` is a damage modifier -- so a disassembly that
    drops them is missing what the card does, and it did so while
    reporting 98.8% of operands resolved.

    Proven rather than assumed, on beta 78's `ajouteCarte`: 435 operands
    are negative, `v + 0x10000` lands inside the pool for every one of
    them, and NO non-negative operand in that body reaches 32,768 -- so a
    high index cannot be written any other way.
    """
    if 0 <= i < len(table):
        return table[i]
    #: only a value a SIGNED WORD could hold is a candidate. A signed 16-bit
    #: field spans -32768..32767, so an index below -32768 did not come from
    #: one and wrapping it would invent an entry -- which the test for this
    #: pins, because the first version of the rule did exactly that.
    if -(WRAP // 2) <= i < 0 and len(table) > WRAP // 2:
        j = i + WRAP
        if 0 <= j < len(table):
            return table[j]
    return None


def _quote(s: bytes, limit: int = 60) -> str:
    """A string literal, with embedded NULs shown -- BGT literals really do
    contain them, and rendering them as spaces has misread a key before."""
    text = s.decode("latin1")
    cut = len(text) > limit
    if cut:
        text = text[:limit]
    return '"%s"%s' % ("".join(_escape_char(c) for c in text), "..." if cut else "")


_ESCAPES = {"\\": "\\\\", '"': '\\"', "\x00": "\\0", "\n": "\\n", "\r": "\\r",
            "\t": "\\t"}


def _escape_char(c: str) -> str:
    """Every control byte escaped, so a literal never spans lines.

    Only \\n and \\0 used to be escaped: form.bgt's `"\\r\\n"` printed as a raw
    carriage return followed by `\\n`, which is a different string to anyone
    reading it. The truncation marker now sits OUTSIDE the quotes, so a cut
    literal is not mistaken for one that ends in three dots.

    The same goes for bytes that are there but cannot be seen: 0x80-0x9F
    decode (as latin1) to C1 control characters, which terminals and editors
    drop silently, 0xA0 looks like a space and 0xAD (soft hyphen) is invisible.
    A 16-byte binary key printed raw read as eleven characters.
    """
    if c in _ESCAPES:
        return _ESCAPES[c]
    o = ord(c)
    if o < 0x20 or 0x7F <= o <= 0xA0 or o == 0xAD:
        return "\\x%02x" % o
    return c


# Token ids whose values take two dwords on the stack: int64, uint64, double.
WIDE_TOKENS = frozenset((71, 78, 92))

# `?` -- AngelScript's variable type. A `?&in` argument is passed as the value's
# address AND its type id, so it occupies two slots for one declared parameter.
VAR_TYPE_TOKEN = 59


def returns_on_stack(f: Dict[str, Any],
                     not_value_types: Iterable[str] = ()) -> bool:
    """asCScriptFunction::DoesReturnOnStack -- does the caller supply the result?

    A function returning a **value type by value** writes its result through a
    hidden address the caller pushes; everything else comes back in a register
    (primitives in the value register, handles and references in the object
    register). The type's flags are not serialised, so "value type" is decided
    by elimination, each step read rather than guessed:

    * handles and references never return on the stack;
    * script classes are always reference types (asOBJ_SCRIPT_OBJECT is a ref
      type), so returning one "by value" still goes through the register;
    * enums and typedefs are scalars, returned in the value register. The
      module's own are passed in `not_value_types` with the script classes;
      engine-registered enums are told apart at the call site instead
      (Module.register_returns);
    * `array<T>` and every other template in BGT is a reference type -- its
      factory is the stub GenerateTemplateFactoryStub builds, returning `T@`.

    What remains are the registered value types: `string`, `vector` and their
    kin. Applied to every call kind, not only CALLSYS -- script functions
    return value types the same way. Measured over four titles this took
    Manamon 2 from 95.8% to 99.8% of bodies ending with an empty stack, but it
    was adopted because it is AngelScript's rule, not because of the metric.
    """
    ret = f.get("returns")
    if not isinstance(ret, dict) or ret.get("handle") or ret.get("reference"):
        return False
    rtype = ret.get("type")
    if not isinstance(rtype, dict) or rtype.get("kind") in ("template", "subtype",
                                                            "listpattern"):
        return False
    return rtype.get("name") not in set(not_value_types)


def frame_layout(f: Dict[str, Any],
                 not_value_types: Iterable[str] = ()) -> Dict[int, str]:
    """Stack offsets of `this`, the hidden return address and each parameter.

    asCCompiler::SetupParametersAndReturnVariable lays a frame out downward
    from zero: a method's object pointer at 0; then, if the function returns
    on the stack, the caller-supplied return address; then each parameter in
    declaration order, each taking its own size (two dwords for int64 /
    uint64 / double, one for everything else in a 32-bit build). Locals and
    temporaries live at POSITIVE offsets.

    Concretely, for `int dynamic_menu::add_item(string filename, string name)`:
    `PshVPtr -1` is `filename` and `PshVPtr -2` is `name` -- the two copies the
    body makes of them land in slots 1 and 3, which are temporaries, not
    parameters. Naming slots 1..n as parameters, as an earlier version did,
    gives every temporary a parameter's name.
    """
    layout: Dict[int, str] = {}
    pos = 0
    if f.get("owner"):
        layout[0] = "this"
        pos = -1
    if returns_on_stack(f, not_value_types):
        layout[pos] = "result"
        pos -= 1
    for i, p in enumerate(f.get("params", [])):
        layout[pos] = "a%d" % i
        token = p.get("token") if isinstance(p, dict) else None
        by_value = isinstance(p, dict) and not (p.get("reference") or p.get("handle"))
        pos -= 2 if (by_value and token in WIDE_TOKENS) else 1
    return layout


def variable_name(f: Dict[str, Any], slot: int,
                  layout: Optional[Dict[int, str]] = None) -> str:
    """Name for a variable slot.

    `noDebugInfo = 1`, so the real names are gone. Parameters and `this` are
    named from the frame layout (see `frame_layout`), which is exact; every
    positive slot is a local or temporary and reads as `vN`. They are labelled
    `a`/`v` rather than invented names precisely so nobody mistakes them for
    recovered data. Any other negative slot -- outside the parameter area --
    renders as `sN` rather than `v-1`, which reads like an expression.
    """
    if layout is None:
        layout = frame_layout(f)
    name = layout.get(slot)
    if name is not None:
        return name
    if slot < 0:
        return "s%d" % (-slot)
    return "v%d" % slot


def disassemble_function(mod: Module, f: Dict[str, Any]) -> Dict[str, Any]:
    """Decode and annotate one function body."""
    start, end = f["body"]
    #: `getattr`, because a caller may hand this a module-like object that
    #: predates the flag -- the known-answer tests build one, and a reader
    #: with no generation of its own is the newer form by default.
    is_early = bool(getattr(mod, "early", False))
    raw = as_opcodes.disassemble(mod.data[start:end], mod.opcodes,
                                 early=is_early)

    targets: Dict[int, int] = {}          # instruction index -> label number
    resolved = unresolved = 0
    #: **A jump offset is counted in DWORDS in the 2010-2012 generation and
    #: in instructions in every later one.** Measured over the jumps where
    #: the two readings disagree: 4,304 of Aliens attack's 4,310 land 99.5%
    #: as dwords against 85.9% as instructions, where the controls land 100%
    #: the other way. So an early jump is resolved through the dword offset
    #: `disassemble` reports for each instruction, and the newer form keeps
    #: the index arithmetic it always had.
    by_dword = {off: i for i, (off, _op, _n, _a) in enumerate(raw)} \
        if is_early else {}
    dword_after = [0] * len(raw)
    if is_early:
        for i, (off, op, _n, _a) in enumerate(raw):
            dword_after[i] = off + mod.opcodes[op]["dwords"]

    instrs: List[Dict[str, Any]] = []
    for i, (off, op, name, args) in enumerate(raw):
        roles = OPERAND_ROLES.get(name, {})
        rendered: List[Dict[str, Any]] = []
        for j, a in enumerate(args):
            role = roles.get(j)
            item: Dict[str, Any] = {"value": a, "role": role}
            if role == "jump":
                if is_early:
                    #: a DWORD delta from the instruction after the branch,
                    #: so the target is looked up rather than counted
                    tgt = by_dword.get(_s32(a) + dword_after[i], -1)
                else:
                    # instructions, not dwords, and relative to the NEXT
                    # instruction
                    tgt = i + 1 + a
                item["target"] = tgt
                if 0 <= tgt < len(raw):
                    targets.setdefault(tgt, len(targets))
                    item["text"] = None       # filled in below, once numbered
                    resolved += 1
                else:
                    unresolved += 1
            elif role == "ctorfunc" and not mod.alloc_ctor_translated(args):
                #: **`ALLOC`'s callee operand is not always a callee**, and
                #: the engine's own `TranslateFunction` says when: it reads
                #: the type first and, when that type is not a SCRIPT
                #: object, never translates the second operand at all --
                #: `je done` before `FindFunction`. So for `ALLOC string`
                #: the field holds whatever the compiler left there.
                #:
                #: Resolved anyway it names a real function that the program
                #: never calls, which is the worst shape a resolver has:
                #: Perilous Hearts' `ALLOC 3 33` rendered as
                #: `sound_pool::sound_is_active`, and `bgt audit` then
                #: reported that callee as LOST from 104 bodies -- one
                #: phantom per `ALLOC` of a registered type, across the
                #: whole of BGT's own `sound_pool`.
                #:
                #: This file records the same artifact on Screaming Strike
                #: and records it as open because *"the one-based rule lives
                #: in `as_disasm`, which is not told which build it is
                #: reading"*. It does not need to be: it is told which TYPE
                #: is being allocated, and the module says whether it
                #: declares that type.
                item["text"] = "<untranslated>"
                item["untranslated"] = True
            elif role:
                text = mod.resolve(role, a)
                item["text"] = text
                if text is None:
                    unresolved += 1
                else:
                    resolved += 1
            rendered.append(item)
        ins = {"index": i, "offset": off, "opcode": op,
               "name": name, "args": rendered}
        # The declared type of what a reference load points at, so a constant
        # written through it (WRTV4/WRTV8) can be printed as that type.
        if name in _REF_LOADS and len(args) > _REF_LOADS[name][1]:
            kind, k = _REF_LOADS[name]
            lookup = (mod.object_property_type if kind == "objprop"
                      else getattr(mod, "global_property_type", lambda v: None))
            ins["ref_type"] = lookup(args[k])
        instrs.append(ins)

    for ins in instrs:                        # now that every label has a number
        for item in ins["args"]:
            if item.get("role") == "jump" and "target" in item:
                lab = targets.get(item["target"])
                item["text"] = "L%d" % lab if lab is not None else None

    return {"function": f, "label": function_label(f), "signature": signature(f),
            "layout": frame_layout(f, getattr(mod, "non_value_types", ())),
            #: **The declared length is a count of DWORDS in the 2010-2012
            #: generation and of INSTRUCTIONS in every later one**, which is
            #: this file's own units trap read from the other side: the
            #: header reported `292 decoded / 428 declared  <-- MISMATCH` on
            #: a body that decoded perfectly, because 292 instructions
            #: really are 428 dwords. So the decoded figure is given in
            #: whatever unit the module declared, and the unit is named.
            "declared_instructions": f.get("instructions"),
            "decoded_instructions": (
                sum(mod.opcodes[op]["dwords"] for _p, op, _n, _a in raw)
                if is_early else len(raw)),
            "length_unit": "dword" if is_early else "instruction",
            "stack_needed": f.get("stackNeeded"),
            "span": [start, end], "labels": targets, "instructions": instrs,
            "resolved": resolved, "unresolved": unresolved}


def float_literal(bits: int, width: int) -> Optional[str]:
    """An IEEE-754 bit pattern as an AngelScript literal: `16.0`, `-1.0f`.

    AngelScript has no float-constant opcode. `16.0` compiles to SetV8 / PshC8
    carrying the double's bits, and `-1.0f` to SetV4 / PshC4 / CMPIf carrying
    the float's -- so read as integers they print as 4625196817309499392 and
    -1082130432. The shortest text that round-trips to the same bits is used,
    so nothing is rounded. None for NaN and infinities, which have no literal.

    Also None for a subnormal reading (smaller in magnitude than the type's
    least normal value): those bits are almost always a small integer that the
    inference mislabelled a float, and the integer `9125` reads back as the
    denormal double `4.5083e-320`. Returning None keeps the caller's integer
    rendering, which is right for the integer and close to harmless for a real
    denormal constant (vanishingly rare in a game, and only then mis-rendered).
    """
    if width == 4:
        raw = struct.pack("<I", bits & 0xFFFFFFFF)
        v = struct.unpack("<f", raw)[0]
        if v != v or v in (float("inf"), float("-inf")):
            return None
        if 0.0 < abs(v) < 1.1754943508222875e-38:   # least normal float
            return None
        for p in range(1, 10):
            s = "%.*g" % (p, v)
            if struct.pack("<f", float(s)) == raw:
                break
    else:
        v = struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]
        if v != v or v in (float("inf"), float("-inf")):
            return None
        if 0.0 < abs(v) < 2.2250738585072014e-308:   # least normal double
            return None
        s = repr(v)
    # Same digits, written out in full unless the magnitude makes that silly:
    # `100.0f`, not `1e+02f`.
    if v == 0 or 1e-5 <= abs(v) < 1e16:
        s = format(decimal.Decimal(s), "f")
        if "." not in s:
            s += ".0"
    else:
        mant, _, exp = s.partition("e")
        s = "%s%se%d" % (mant, "" if "." in mant else ".0", int(exp))
    return s + ("f" if width == 4 else "")


# Immediates that are floats by the opcode's own definition: operand index.
FLOAT_IMMEDIATES = {"CMPIf": 1, "ADDIf": 2, "SUBIf": 2, "MULIf": 2}

# Opcodes whose variable operands are read as float or double, and which
# operand positions those reads are. A constant stored into a slot takes the
# type of the first instruction that reads it.
_TYPED_READS = {}
for _op in ("ADD", "SUB", "MUL", "DIV", "MOD"):
    _TYPED_READS[_op + "f"] = ("float", (1, 2))
    _TYPED_READS[_op + "d"] = ("double", (1, 2))
_TYPED_READS.update({"CMPf": ("float", (0, 1)), "CMPd": ("double", (0, 1)),
                     "NEGf": ("float", (0,)), "NEGd": ("double", (0,)),
                     "CMPIf": ("float", (0,)), "ADDIf": ("float", (1,)),
                     "SUBIf": ("float", (1,)), "MULIf": ("float", (1,))})
# Integer arithmetic and comparisons read their operands as integers: a
# constant one of these reads is not a float, whatever another path says.
# (None is the "not a float" type; see constant_type.)
for _op in ("ADD", "SUB", "MUL", "DIV", "MOD", "BAND", "BOR", "BXOR", "BSLL", "BSRL", "BSRA"):
    for _t in ("i", "u", "i64", "u64", "64", ""):
        if _op.startswith("B") != (_t in ("", "64")):
            continue
        _TYPED_READS.setdefault(_op + _t, (None, (1, 2)))
for _op in ("CMPi", "CMPu", "CMPi64", "CMPu64"):
    _TYPED_READS[_op] = (None, (0, 1))
for _op in ("CMPIi", "CMPIu", "NEGi", "NEGi64", "BNOT", "BNOT64"):
    _TYPED_READS[_op] = (None, (0,))
for _op in ("ADDIi", "SUBIi", "MULIi"):
    _TYPED_READS[_op] = (None, (1,))
_CONVERSION_SOURCE = {"f": "float", "d": "double"}

# Instructions that load the reference register, and which operand names the
# property (or global) it will point at.
_REF_LOADS = {"LoadThisR": ("objprop", 0), "LoadRObjR": ("objprop", 1),
              "LoadVObjR": ("objprop", 1), "LDG": ("global", 0)}


def _float_kind(dt: Any) -> Optional[str]:
    """'float' / 'double' for a by-value primitive of that type, else None."""
    if (not isinstance(dt, dict) or dt.get("type") is not None
            or dt.get("handle") or dt.get("reference")):
        return None
    return {79: "float", 92: "double"}.get(dt.get("token"))


def constant_type(instrs: List[Dict[str, Any]], at: int, slot: int,
                  returns: Any = None) -> Optional[str]:
    """'float' / 'double' when the value stored into `slot` by instrs[at] is
    next read as one, else None.

    Control flow is followed: an unconditional jump goes to its target, a
    conditional one down both ways. `if (h > 900) v = -100.0; if (v < -100.0)`
    stores the constant in one arm and reads it after the join, so a
    straight-line scan never reached the reader.

    Deliberately conservative: each path stops at the first instruction that
    mentions the slot in any other way -- an overwrite, an untyped copy, or an
    immediate that merely equals the slot number -- and a type is returned only
    if every typed reader that was reached agrees. Anything less leaves the
    integer rendering, which is what every constant got before; it never
    assigns a type the bytecode does not show.
    """
    found = set()
    seen = set()
    todo = [(at + 1, frozenset((slot,)))]         # position, slots holding the value
    budget = 96                                   # instructions visited, all paths
    while todo and budget > 0:
        pos, slots = todo.pop()
        while 0 <= pos < len(instrs) and (pos, slots) not in seen and budget > 0:
            seen.add((pos, slots))
            budget -= 1
            ins = instrs[pos]
            name = ins["name"]
            vals = [a["value"] for a in ins["args"]]
            typed = _TYPED_READS.get(name)
            if typed is None and "TO" in name and name[:1].islower():
                src = name.partition("TO")[0]
                typed = (_CONVERSION_SOURCE.get(src), (1,) if len(vals) > 1 else (0,))
            if typed is not None and any(k < len(vals) and vals[k] in slots
                                         for k in typed[1]):
                found.add(typed[0])
                break
            if name in JUMP_OPCODES:
                target = next((a.get("target") for a in ins["args"]
                               if a.get("role") == "jump"), None)
                if target is not None:
                    todo.append((target, slots))
                if name == "JMP":
                    break
            elif name in ("RET", "JMPP"):
                break
            elif name in ("CpyVtoR4", "CpyVtoR8") and vals and vals[0] in slots:
                # into the value register on the way out: the function's return
                # type. The register also carries `if` tests, so only a copy
                # that goes straight to the exit counts.
                nxt = instrs[pos + 1]["name"] if pos + 1 < len(instrs) else "RET"
                found.add(_float_kind(returns) if nxt in ("JMP", "RET") else None)
                break
            elif name in ("WRTV4", "WRTV8") and vals and vals[0] in slots:
                # stored through the reference register: the declared type of
                # the property or global the instruction just before loaded
                prev = instrs[pos - 1] if pos > 0 else {}
                found.add(_float_kind(prev.get("ref_type")))
                break
            elif name in ("CpyVtoV4", "CpyVtoV8") and len(vals) == 2:
                # `v35 = v32` moves the value on; overwriting a holder drops it
                dst, src = vals
                if src in slots:
                    slots = slots | {dst}
                elif dst in slots:
                    slots = slots - {dst}
                    if not slots:
                        break
            elif any(v in slots for v in vals):
                break
            pos += 1
    if budget <= 0:
        return None                               # an unexplored path could disagree
    return found.pop() if len(found) == 1 and None not in found else None


def _constant_comment(instrs: List[Dict[str, Any]], pos: int,
                      returns: Any = None) -> Optional[str]:
    """The float/double reading of an immediate, when the bytecode shows one."""
    ins = instrs[pos]
    name, vals = ins["name"], [a["value"] for a in ins["args"]]
    k = FLOAT_IMMEDIATES.get(name)
    if k is not None and k < len(vals):
        return float_literal(vals[k], 4)
    if name in ("SetV4", "SetV8") and len(vals) > 1:
        typ = constant_type(instrs, pos, vals[0], returns)
        if typ:
            return float_literal(vals[1], 4 if typ == "float" else 8)
    return None


def format_function(dis: Dict[str, Any]) -> str:
    """Render one disassembled function as text."""
    f = dis["function"]
    out = []
    out.append("; === %s ===" % dis["signature"])
    params = f.get("params", [])
    if params:
        out.append("; params: %s" % ", ".join(
            "a%d=%s" % (i, type_name(p)) for i, p in enumerate(params)))
    layout = dis.get("layout") or {}
    if layout:
        out.append("; frame: %s   (locals are positive)" % "  ".join(
            "%s@%d" % (name, off) for off, name in sorted(layout.items(), reverse=True)))
    if dis["stack_needed"] is not None:
        out.append("; stack needed: %s" % dis["stack_needed"])
    declared, decoded = dis["declared_instructions"], dis["decoded_instructions"]
    flag = "" if declared == decoded else "   <-- MISMATCH"
    out.append("; %ss: %s decoded / %s declared%s"
               % (dis.get("length_unit", "instruction"), decoded, declared,
                  flag))
    out.append("")
    out.append("%s:" % dis["label"])

    labels = dis["labels"]
    instrs = dis["instructions"]
    for pos, ins in enumerate(instrs):
        if ins["index"] in labels:
            out.append("L%d:" % labels[ins["index"]])
        operands, comments = [], []
        for item in ins["args"]:
            operands.append(str(item["value"]))
            if item.get("text"):
                comments.append(item["text"])
        lit = _constant_comment(instrs, pos, f.get("returns"))
        if lit:
            comments.append(lit)
        line = "    %-10s %s" % (ins["name"], " ".join(operands))
        if comments:
            line = "%-32s ; %s" % (line.rstrip(), "  ".join(comments))
        out.append(line.rstrip())
    return "\n".join(out)


def load(module_path: str, exe: Optional[str] = None,
         table_json: Optional[str] = None) -> Module:
    """Parse a module, taking the opcode table from an exe or a JSON dump."""
    if table_json:
        with open(table_json) as fh:
            table = {int(k): v for k, v in json.load(fh).items()}
    elif exe:
        table = as_opcodes.extract(exe)["table"]
    else:
        raise SystemExit("an opcode table is required: pass the game .exe or "
                         "--opcodes table.json (as_opcodes.py writes one)")
    return Module(module_path, table)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("module", help="recovered bytecode (from bgt_unpack)")
    ap.add_argument("exe", nargs="?", help="the game executable, for its opcode table")
    ap.add_argument("--opcodes", help="opcode table as JSON, instead of the exe")
    ap.add_argument("-f", "--function", help="only functions matching this name")
    ap.add_argument("--calls", metavar="NAME",
                    help="functions that CALL this one -- use it when the "
                         "name you have is an engine function with no body")
    ap.add_argument("-o", "--output", help="write here instead of stdout")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--limit", type=int, help="stop after this many functions")
    args = ap.parse_args()

    mod = load(args.module, args.exe, args.opcodes)

    if not mod.functions:
        # Distinguish "this module has no code" from "this dialect's bodies do
        # not parse yet", which is the case for the older `tagged` builds.
        print("no function bodies were recovered from %s (dialect %s)."
              % (mod.path, mod.dialect), file=sys.stderr)
        if mod.dialect == as_module.TAGGED:
            print("The tagged dialect's ReadFunction is not modelled yet -- its "
                  "headers,\nenums, class declarations and funcdefs parse, but "
                  "bodies do not, so the\nused* tables are never reached. See "
                  "'Extending the reader' in CLAUDE.md.", file=sys.stderr)
        if mod.parse_errors:
            first = mod.parse_errors[0]
            print("first failure: %s at 0x%X -- %s"
                  % (first["context"] or "<unnamed>", first["offset"],
                     first["error"]), file=sys.stderr)
        return 1

    if args.calls:
        chosen = mod.callers_of(args.calls)
        if not chosen:
            print("nothing calls %r" % args.calls, file=sys.stderr)
            return 1
        print("%d caller(s) of %r" % (len(chosen), args.calls),
              file=sys.stderr)
    else:
        chosen = mod.find(args.function) if args.function else mod.functions
    if args.function and not chosen:
        print("no function matching %r (%d with bodies were recovered)"
              % (args.function, len(mod.functions)), file=sys.stderr)
        return 1
    if args.limit:
        chosen = chosen[:args.limit]

    dis = [disassemble_function(mod, f) for f in chosen]

    if args.json:
        payload = {
            "module": mod.path, "dialect": mod.dialect,
            "functions_with_bodies": len(mod.functions),
            "parse_errors": mod.parse_errors,
            "disassembly": [_jsonable(d) for d in dis],
        }
        text = json.dumps(payload, indent=1)
    else:
        text = "\n\n".join(format_function(d) for d in dis)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")

    res = sum(d["resolved"] for d in dis)
    unres = sum(d["unresolved"] for d in dis)
    total = res + unres
    exact = sum(1 for d in dis
                if d["declared_instructions"] == d["decoded_instructions"])
    print("\n%d function(s), %d/%d with the declared instruction count, "
          "%d/%d operands resolved (%.1f%%)"
          % (len(dis), exact, len(dis), res, total,
             100.0 * res / total if total else 0.0), file=sys.stderr)
    if mod.parse_errors:
        print("%d function(s) failed to parse (see the errors list)"
              % len(mod.parse_errors), file=sys.stderr)
    return 0


def _jsonable(d: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in d.items() if k != "function"}
    out["labels"] = {str(k): v for k, v in d["labels"].items()}
    return out


if __name__ == "__main__":
    sys.exit(main())
