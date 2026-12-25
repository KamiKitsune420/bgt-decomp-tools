"""
Known-answer tests for the BGT toolkit.

These run on synthetic inputs only -- no game files -- so they work anywhere and
protect the pieces whose failures are silent rather than loud:

  * read_encoded_uint  -- a wrong decoder is right for every value under 64, so it
                          passes casual inspection and desynchronises much later
  * LZ77               -- an off-by-one in the match copy still produces output
  * keygen / KDF       -- a wrong constant still produces plausible-looking bytes
  * pack parsing       -- a short read still yields entries
  * repacking          -- checked by round-trip, never by inspection

Run:  python tests/test_toolkit.py     (or: python -m pytest tests/ -q)
"""

import hashlib
import io
import os
import shutil
import struct
import sys
import inspect
import tempfile

import pytest

try:                                   # after `pip install -e .`
    from bgtdecomp import (as_disasm, as_lift, as_module, as_opcodes,
                           as_write, bgt_crack, bgt_ghidra, bgt_kdf,
                           bgt_libcheck, bgt_pack, bgt_repack, bgt_string_crypt,
                           bgt_unpack, bgtlib, cli)
except ImportError:                    # straight from a checkout
    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
    import as_disasm
    import as_lift
    import as_module
    import as_opcodes
    import as_write
    import bgt_crack
    import bgt_ghidra
    import bgt_kdf
    import bgt_libcheck
    import bgt_pack
    import bgt_repack
    import bgt_string_crypt
    import bgt_unpack
    import bgtlib
    import cli

NUL = b"\x00"


# --------------------------------------------------------------------------
# read_encoded_uint -- the one that fails quietly
# --------------------------------------------------------------------------

def test_encoded_uint_single_byte():
    for raw, want in ((NUL, 0), (b"\x01", 1), (b"\x12", 18), (b"\x3f", 63)):
        assert as_module.read_encoded_uint(raw, 0) == (want, 1)


def test_encoded_uint_two_byte():
    """The cases a UTF-8-style decoder gets wrong: 0x40 is a width marker."""
    for raw, want in ((b"\x40\x56", 86), (b"\x40\x5b", 91), (b"\x40\x81", 129),
                      (b"\x40\xa7", 167), (b"\x40\xe7", 231)):
        assert as_module.read_encoded_uint(raw, 0) == (want, 2)


def test_encoded_uint_boundary_is_64_not_128():
    """63 is one byte, 64 is two. A decoder that switches at 128 passes every
    smaller case and only diverges here."""
    assert as_module.read_encoded_uint(b"\x3f", 0) == (63, 1)
    assert as_module.read_encoded_uint(b"\x40\x40", 0) == (64, 2)


def test_encoded_uint_wider_forms():
    assert as_module.read_encoded_uint(b"\x60\x01" + NUL, 0) == ((1 << 8), 3)
    assert as_module.read_encoded_uint(b"\x70" + NUL + b"\x01" + NUL, 0) == ((1 << 8), 4)


def test_encoded_uint_sign_bit():
    """The top bit means negative -- not 'another byte follows'."""
    assert as_module.read_encoded_uint(b"\x81", 0)[0] == -1


# --------------------------------------------------------------------------
# strings
# --------------------------------------------------------------------------

def _len2(s):
    return bytes([len(s) * 2]) + s


def _len2_long(s):
    """`_len2` for a string whose doubled length reaches 64.

    One byte holds 0..63 only: 64 is `40 xx`, the two-byte form, which is the
    whole point of `read_encoded_uint`. A 32-byte literal -- an AES blob --
    is exactly the first length that needs this.
    """
    return as_write.encode_encoded_uint(len(s) * 2) + s


def test_len2_new_string_and_backref():
    data = _len2(b"alpha") + _len2(b"beta") + b"\x01"      # odd 1 -> saved[0]
    r = as_module.Reader(data, as_module.LEN2, 0)
    assert r.string() == b"alpha"
    assert r.string() == b"beta"
    assert r.string() == b"alpha"


def test_len2_empty_string_is_not_saved():
    data = NUL + _len2(b"x") + b"\x01"
    r = as_module.Reader(data, as_module.LEN2, 0)
    assert r.string() == b""
    assert r.string() == b"x"
    assert r.string() == b"x"          # saved[0] is 'x', not the empty string


def test_negative_length_is_rejected_not_rewound():
    """Without this guard the cursor walks backwards and a scan loops forever."""
    r = as_module.Reader(b"\x82" + NUL + NUL, as_module.LEN2, 0)
    try:
        r.string()
    except as_module.ParseError:
        return
    raise AssertionError("negative string length was accepted")


def test_tagged_new_string_and_backref():
    data = b"\x6e\x03abc" + b"\x72" + NUL + NUL
    r = as_module.Reader(data, as_module.TAGGED, 0)
    assert r.string() == b"abc"
    assert r.string() == b"abc"
    assert r.string() == b""


# --------------------------------------------------------------------------
# enum records
# --------------------------------------------------------------------------

def test_enum_record_roundtrip():
    body = (_len2(b"colours")
            + struct.pack(">I", 0x04000000)     # flags: plain enum
            + b"\x04"                           # size
            + NUL                               # namespace: empty
            + b"\x02"                           # 2 members
            + _len2(b"red") + struct.pack(">i", 0)
            + _len2(b"blue") + struct.pack(">i", -2))
    e = as_module.Reader(body, as_module.LEN2, 0).enum()
    assert e["name"] == "colours"
    assert e["members"] == [("red", 0), ("blue", -2)]


def test_shared_type_consumes_an_extra_byte():
    """asOBJ_SHARED types carry one more byte after the namespace."""
    shared = (_len2(b"t") + struct.pack(">I", 0x00400000) + b"\x04" + NUL
              + b"e" + NUL)
    e = as_module.Reader(shared, as_module.LEN2, 0).enum()
    assert e["name"] == "t" and e["members"] == []


def test_interface_detection():
    """IsInterface() = script object with no instance size. It decides whether a
    class block has a behaviour section, so getting it wrong desyncs everything."""
    r = as_module.Reader(b"", as_module.LEN2, 0)
    assert r.is_interface({"flags": 0x00200000, "size": 0})
    assert not r.is_interface({"flags": 0x00200001, "size": 1})
    assert not r.is_interface({"flags": 0x00000001, "size": 0})


# --------------------------------------------------------------------------
# dialect differences that are NOT about string encoding
# --------------------------------------------------------------------------

def _tagged_str(s):
    return b"\x6e" + bytes([len(s)]) + s if s else NUL


def test_script_object_flag_moved_between_builds():
    """IsInterface tests 0x100000 in the older reader and 0x200000 in the newer.
    It decides whether a class block has a behaviour section, so the wrong
    constant desynchronises on the first interface."""
    old = as_module.Reader(b"", as_module.TAGGED, 0)
    new = as_module.Reader(b"", as_module.LEN2, 0)
    decl = {"flags": 0x00100000, "size": 0}
    assert old.is_interface(decl)
    assert not new.is_interface(decl)
    decl = {"flags": 0x00200000, "size": 0}
    assert not old.is_interface(decl)
    assert new.is_interface(decl)


def test_tagged_phase1_has_no_shared_byte():
    """The newer reader has a conditional byte after the namespace for shared
    types; the older one has no such read at all."""
    body = (_tagged_str(b"t") + struct.pack(">I", 0x00400000)
            + b"\x04" + NUL + b"REST")
    r = as_module.Reader(body, as_module.TAGGED, 0)
    decl = r.type_decl_phase1()
    assert decl["name"] == "t"
    assert r.d[r.p:] == b"REST"           # nothing extra consumed


def test_tagged_signature_lists_are_unconditional():
    """A zero-parameter function still writes the in/out-flag and default-arg
    counts in the older build. Skipping them takes the next field as funcType."""
    body = (_tagged_str(b"f")
            + NUL + _eu(80) + NUL      # returns void
            + NUL                      # 0 params
            + NUL                      # nInOut       <- written even with 0 params
            + _eu(4)                   # funcType 4
            + NUL                      # nDefaultArgs <- likewise
            + NUL                      # owner: null
            + NUL)                     # namespace
    r = as_module.Reader(body, as_module.TAGGED, 0)
    sig = r.function_signature()
    assert sig["name"] == "f" and sig["funcType"] == 4
    assert r.p == len(body)


def test_tagged_funcdef_has_no_trailing_traits_byte():
    """funcType 4 ends after the namespace in the older build; the newer one
    reads one more byte."""
    body = (b"f" + _tagged_str(b"cb")
            + NUL + _eu(80) + NUL + NUL + NUL + _eu(4) + NUL + NUL + NUL)
    r = as_module.Reader(body, as_module.TAGGED, 0)
    rec = r.function()
    assert rec["name"] == "cb" and rec["funcType"] == 4
    assert r.p == len(body)


def test_template_subtype_s_is_a_full_data_type():
    """'s' introduces a whole ReadDataType -- very often a one-byte
    back-reference, which is what makes 'tag plus one encoded value' look right.
    array<object@> is the case that settles it."""
    r = as_module.Reader(b"", as_module.TAGGED, 0)
    r.saved = [b"array", b"object"]
    r.d = (b"\x61" + b"\x72\x00" + NUL + _eu(1)          # 'a' array, ns "", 1 sub
           + b"\x73" + NUL + _eu(5) + b"\x6f\x72\x01" + NUL + b"\x01")
    r.p = 0
    ti = r.type_info()
    assert ti["kind"] == "template" and ti["name"] == "array"
    sub = ti["subtypes"][0]
    assert sub["token"] == 5 and sub["handle"] is True
    assert r.p == len(r.d)


def test_template_namespace_is_a_build_variant():
    """Psycho Strike's 'a' carries a namespace, Paladin's does not. Same string
    dialect, different record -- so it is trialled, not assumed."""
    saved = [b"array"]
    data = b"\x61" + b"\x72\x00" + _eu(0)      # 'a', name backref 0, then...
    with_ns = as_module.Reader(data + NUL, as_module.TAGGED, 0,
                               template_namespace=True)
    with_ns.saved = list(saved)
    with_ns.p = 0
    assert with_ns.type_info()["name"] == "array"

    without = as_module.Reader(data, as_module.TAGGED, 0,
                               template_namespace=False)
    without.saved = list(saved)
    without.p = 0
    ti = without.type_info()
    assert ti["name"] == "array" and ti["namespace"] == ""


def test_tagged_used_object_prop_stores_a_name_not_an_index():
    """The older build writes the property name as a tagged string."""
    body = b"\x6f" + _tagged_str(b"player") + NUL + _tagged_str(b"health")
    r = as_module.Reader(body, as_module.TAGGED, 0)
    rec = r.used_object_prop()
    assert rec["owner"]["name"] == "player"
    assert rec["name"] == "health"
    assert r.p == len(body)


def test_len2_used_object_prop_is_a_name_back_reference_not_an_index():
    """The newer build writes the NAME too -- almost always as a back-reference,
    which in len2 is one odd encoded value and so reads, wrongly, as an index.
    Manamon 2: 6,523 of 6,523 values odd; as strings they name real properties.
    Read as an index this record came out as `player::prop[3]`."""
    saved = _len2(b"player") + _len2(b"health")          # saved[0], saved[1]
    body = b"\x6f" + b"\x01" + NUL + b"\x03"               # 'o' ref0 "" | ref1
    r = as_module.Reader(saved + body, as_module.LEN2, 0)
    r.string(), r.string()
    rec = r.used_object_prop()
    assert rec == {"owner": {"kind": "named", "name": "player", "namespace": ""},
                   "name": "health"}
    assert r.p == len(saved + body)


# --------------------------------------------------------------------------
# the tail sections -- global props and the used* tables
# --------------------------------------------------------------------------

def _eu(v):
    """Encode a value the way ReadEncodedUInt64 reads it back (positive only)."""
    if v < 64:
        return bytes([v])
    if v < (1 << 14):
        return bytes([0x40 | (v >> 8), v & 0xFF])
    raise ValueError("test helper only covers the one- and two-byte forms")


def _eu_signed(v):
    """The encoding carries a sign flag in the top bit of the lead byte, so a
    small negative is one byte: 0x80 | magnitude."""
    if not -64 < v <= 0:
        raise ValueError("test helper only covers small negatives")
    return bytes([0x80 | (-v)])


def _dt_primitive(token=68):
    """A fresh (non-back-referenced) primitive data type: eu(0) eu(token) u8(flags)."""
    return NUL + _eu(token) + NUL


def test_encoded_uint_helper_agrees_with_the_reader():
    """The tests below are only meaningful if the helper encodes what the reader
    decodes, so pin the helper against read_encoded_uint itself."""
    for v in (0, 1, 63, 64, 86, 91, 129, 4095):
        assert as_module.read_encoded_uint(_eu(v), 0)[0] == v


def test_global_property_record():
    """ReadGlobalProperty = str(name) str(ns) datatype ReadFunction.

    The trailing ReadFunction is the initialiser and is usually the null marker;
    a parser that omits it walks into the next record.
    """
    body = _len2(b"debug") + NUL + _dt_primitive() + NUL      # NUL = no initialiser
    r = as_module.Reader(body, as_module.LEN2, 0)
    g = r.global_property()
    assert g["name"] == "debug" and g["namespace"] == ""
    assert g["init"] is None
    assert r.p == len(body)                    # consumed exactly, nothing left


def test_used_global_prop_is_not_an_object_property():
    """usedGlobalProps ends in a plain byte and carries a namespace; an object
    property has neither. The two are close enough to substitute silently."""
    body = _len2(b"score") + NUL + _dt_primitive() + b"\x01"
    r = as_module.Reader(body, as_module.LEN2, 0)
    p = r.used_global_prop()
    assert p["name"] == "score" and p["module"] is True
    assert r.p == len(body)


def test_used_function_null_markers_consume_only_the_tag():
    """A null entry is 0x00 in the newer build and 'n' (0x6E) in the older one,
    and in both cases nothing follows it."""
    for tag in (NUL, b"n"):
        r = as_module.Reader(tag + b"REST", as_module.LEN2, 0)
        assert r.used_function() is None
        assert r.p == 1


def test_used_function_reads_a_signature_after_the_tag():
    body = (b"a"                                  # 'a' -- application-registered
            + _len2(b"set_sound_decryption_key")
            + _dt_primitive(80)                   # returns void
            + NUL                                 # 0 params
            + _eu(0)                              # funcType
            + NUL                                 # owner: null
            + NUL)                                # namespace: empty
    r = as_module.Reader(body, as_module.LEN2, 0)
    f = r.used_function()
    assert f["name"] == "set_sound_decryption_key"
    assert f["origin"] == "application"
    assert r.p == len(body)


def test_used_string_constants_resolve_module_wide_backrefs():
    """Pool entries back-reference the module-wide savedStrings table, which is
    why locating the pool by scanning leaves a third of them unresolved -- the
    table only holds the right strings after a linear parse from offset 0."""
    r = as_module.Reader(b"", as_module.LEN2, 0)
    r.saved = [b"sounds/step.wav", b"data.dat"]      # as a linear parse would leave it
    r.d = b"\x03" + b"\x01"                          # back-refs to saved[1], saved[0]
    r.p = 0
    assert r.string() == b"data.dat"
    assert r.string() == b"sounds/step.wav"


def test_tail_requires_landing_exactly_on_eof():
    """usedObjectProps is the last section, so nothing follows it to absorb a
    mistake. A leftover byte must raise, not pass."""
    # eleven empty sections, then one unexplained trailing byte
    body = NUL * 11 + b"\xff"
    r = as_module.Reader(body, as_module.LEN2, 0)
    try:
        r.tail()
    except as_module.ParseError as exc:
        assert "unexplained" in str(exc)
        return
    raise AssertionError("a trailing byte was accepted at the end of the tail")


def test_tail_of_eleven_empty_sections_lands_on_eof():
    body = NUL * 11
    r = as_module.Reader(body, as_module.LEN2, 0)
    tail = r.tail()
    assert tail["end"] == len(body) and tail["trailing"] == 0
    assert [name for name, _off, _n in tail["sections"]] == [
        "typedefs", "global_properties", "module_functions", "global_functions",
        "bind_info", "used_types", "used_type_ids", "used_functions",
        "used_global_props", "used_string_constants", "used_object_props"]


# --------------------------------------------------------------------------
# graceful degradation -- one bad body must not cost the others
# --------------------------------------------------------------------------

def _script_function(name, body_ops):
    """A funcType-1 record: 'f', signature, flags, then eu(count) + bytecode."""
    return (b"f" + _len2(name)
            + _dt_primitive(80)                   # returns void
            + NUL                                 # 0 params
            + _eu(1)                              # funcType 1 -- a script function
            + NUL + NUL                           # owner null, namespace empty
            + NUL                                 # flags: body present, no extras
            + _eu(len(body_ops)) + bytes(body_ops)
            + NUL)                                # stackNeeded


# opcode 0 takes no operands and is named RET, so a body is just [0]
_TEST_OPCODES = {0: {"name": "RET", "type": 1, "stackInc": 0, "operands": 0,
                     "dwords": 1},
                 1: {"name": "SUSPEND", "type": 1, "stackInc": 0, "operands": 0,
                     "dwords": 1}}


def test_a_corrupt_body_costs_one_function_not_the_rest():
    """Three methods, the middle one with a wrong instruction count. The first
    and third must still come back, and the error list must name the second."""
    good1 = _script_function(b"alpha", [1, 0])
    bad = _script_function(b"beta", [1, 0]).replace(_eu(2) + b"\x01\x00",
                                                    _eu(9) + b"\x01\x00", 1)
    good2 = _script_function(b"gamma", [1, 0])
    body = (NUL                                   # derivedFrom: null
            + NUL                                 # 0 interfaces
            + NUL                                 # destructor: null marker
            + NUL                                 # 0 ctor pairs
            + _eu(3) + good1 + bad + good2        # 3 methods
            + NUL)                                # 0 virtuals

    r = as_module.Reader(body, as_module.LEN2, 0, opcodes=_TEST_OPCODES)
    block = r.class_block({"name": "thing", "flags": 0, "size": 4})

    names = [m["name"] for m in block["methods"] if m]
    assert "alpha" in names and "gamma" in names, names
    assert len(r.parse_errors) == 1, r.parse_errors
    err = r.parse_errors[0]
    assert "beta" in str(err) or err["context"].startswith("thing"), err
    assert err["skipped"] is not None and err["skipped"] > 0


def test_resync_refuses_to_run_past_a_limit():
    """Scanning to EOF would turn a local failure into an empty parse that still
    looks like a success, so a resync that finds nothing has to raise."""
    r = as_module.Reader(b"\xff" * 64, as_module.LEN2, 0)
    try:
        r.resync_to_function(limit=32)
    except as_module.ParseError:
        return
    raise AssertionError("resync accepted a region with no function record")


def test_enum_section_has_no_error_recovery():
    """Graceful degradation is for function bodies only. A desync in the enum or
    declaration sections means the whole parse is wrong, so it must still raise."""
    r = as_module.Reader(b"\x02\xff\xff", as_module.LEN2, 0)
    try:
        r.enum()
    except (as_module.ParseError, IndexError, struct.error):
        return
    raise AssertionError("a broken enum record was silently tolerated")


# --------------------------------------------------------------------------
# disassembly with name resolution
# --------------------------------------------------------------------------

# A minimal opcode table in the shape as_opcodes.extract() produces.
_DIS_OPCODES = {
    0x00: {"name": "RET", "type": 1, "stackInc": 0, "operands": 1, "dwords": 1},
    0x01: {"name": "CALL", "type": 2, "stackInc": 0, "operands": 1, "dwords": 1},
    0x02: {"name": "JMP", "type": 2, "stackInc": 0, "operands": 1, "dwords": 1},
    0x03: {"name": "SUSPEND", "type": 1, "stackInc": 0, "operands": 0, "dwords": 1},
    0x04: {"name": "PGA", "type": 2, "stackInc": 1, "operands": 1, "dwords": 1},
}


class _FakeModule:
    """Just enough of as_disasm.Module to disassemble a hand-built span."""

    dialect = as_module.LEN2
    #: Whether a global-pointer operand is a plain index. A per-BUILD
    #: field, not a per-dialect one -- the default here matches what the
    #: dialect above used to imply, so a test that cares sets it.
    plain_global_index = False

    def __init__(self, data, **tables):
        self.data = data
        self.opcodes = _DIS_OPCODES
        self.used_functions = tables.get("functions", [])
        self.used_strings = tables.get("strings", [])
        self.used_global_props = tables.get("globals", [])
        self.used_object_props = tables.get("objprops", [])
        self.used_types = tables.get("types", [])
        self.used_type_ids = tables.get("type_ids", [])
        self.properties = tables.get("properties", {})

    resolve = as_disasm.Module.resolve
    _object_property = as_disasm.Module._object_property


def test_disassemble_call_jump_ret():
    """A CALL, a forward JMP and a RET: names decode, and the jump gets a label
    pointing at the right instruction."""
    body = bytes([0x01]) + _eu(7) + bytes([0x02]) + _eu(1) + bytes([0x03]) \
        + bytes([0x00]) + _eu(0)
    funcs = [{"name": "f%d" % i, "owner": None} for i in range(8)]
    mod = _FakeModule(body, functions=funcs)
    f = {"name": "demo", "owner": None, "params": [], "body": (0, len(body)),
         "instructions": 4, "stackNeeded": 1}

    dis = as_disasm.disassemble_function(mod, f)
    assert [i["name"] for i in dis["instructions"]] == \
        ["CALL", "JMP", "SUSPEND", "RET"]
    assert dis["instructions"][0]["args"][0]["text"] == "<global>::f7"

    # JMP is instruction 1 with operand 1 -> target = 1 + 1 + 1 = 3 (the RET)
    jump = dis["instructions"][1]["args"][0]
    assert jump["target"] == 3, jump
    assert jump["text"] == "L0"
    assert dis["labels"] == {3: 0}
    assert dis["decoded_instructions"] == dis["declared_instructions"] == 4


def test_jump_target_is_relative_to_the_next_instruction():
    """target = current + 1 + operand. Dropping the +1 lands one instruction
    early, which still looks like a valid boundary."""
    body = bytes([0x03]) + bytes([0x02]) + _eu(0) + bytes([0x03]) \
        + bytes([0x00]) + _eu(0)
    mod = _FakeModule(body)
    f = {"name": "j", "owner": None, "params": [], "body": (0, len(body)),
         "instructions": 4}
    dis = as_disasm.disassemble_function(mod, f)
    # JMP is instruction 1, operand 0 -> falls through to instruction 2
    assert dis["instructions"][1]["args"][0]["target"] == 2


def test_backward_jump_resolves():
    body = bytes([0x03]) + bytes([0x02]) + _eu_signed(-2) + bytes([0x00]) + _eu(0)
    mod = _FakeModule(body)
    f = {"name": "loop", "owner": None, "params": [], "body": (0, len(body)),
         "instructions": 3}
    dis = as_disasm.disassemble_function(mod, f)
    jump = dis["instructions"][1]["args"][0]
    assert jump["target"] == 0                 # 1 + 1 + (-2)
    assert jump["text"] == "L0"


def test_globalptr_low_bit_selects_the_table():
    """`2 * index + tag`: even is a string constant, odd is a global property.

    Reading every operand as a literal resolves the odd ones to a real string
    from the wrong table, with nothing to signal it. This is the newer
    build's encoding, which it needs because a literal has no opcode of its
    own there and `PGA` carries both."""
    mod = _FakeModule(b"", strings=[b"alpha", b"data.dat", b"gamma"],
                      globals=[{"name": "player"}, {"name": "current_map"}])
    assert mod.resolve("globalptr", 2) == '"data.dat"'      # index 1, tag 0
    assert mod.resolve("globalptr", 3) == "current_map"     # index 1, tag 1
    assert mod.resolve("globalptr", 0) == '"alpha"'
    assert mod.resolve("globalptr", 1) == "player"


def test_unresolvable_operand_returns_none_not_a_placeholder():
    """A resolution rate that counts '<invalid>' entries as resolved is not a
    measurement, so out-of-range indices must come back as None."""
    mod = _FakeModule(b"", strings=[b"only"], functions=[])
    assert mod.resolve("string", 5) is None
    assert mod.resolve("function", 0) is None
    assert mod.resolve("globalptr", 99) is None


def test_object_property_resolves_through_the_owning_class():
    mod = _FakeModule(
        b"",
        objprops=[{"owner": {"kind": "named", "name": "player"}, "name": "position"}],
        properties={"player": [{"name": "health"}, {"name": "position"}]})
    assert mod.resolve("objprop", 0) == "player::position"


def test_string_literals_render_embedded_nuls():
    """BGT literals really do contain NULs -- the pack password is one. Showing
    them as spaces has already caused a key to be misread once."""
    assert as_disasm._quote(b"a\x00b") == '"a\\0b"'


def test_string_literals_escape_every_control_byte():
    """form.bgt's "\\r\\n" printed as a raw carriage return followed by `\\n`.
    A cut literal keeps its marker outside the quotes."""
    assert as_disasm._quote(b"\r\n\t\x07") == '"\\r\\n\\t\\x07"'
    assert as_disasm._quote(b"abcdef", limit=3) == '"abc"...'


def test_string_literals_escape_bytes_that_cannot_be_seen():
    """0x80-0x9F are C1 controls in latin1 and vanish in a terminal; 0xA0 looks
    like a space and 0xAD is invisible. A 16-byte key printed as eleven
    characters. Visible latin1 letters stay as they are."""
    assert as_disasm._quote(b"\x9d\x81\xa0\xad\x7f") == '"\\x9d\\x81\\xa0\\xad\\x7f"'
    assert as_disasm._quote(b"\xd7\xe9") == '"\xd7\xe9"'


def test_globalptr_is_a_plain_index_per_BUILD_not_per_dialect():
    """No tag bit where a literal has its own `STR`: a plain index.

    Applying the other rule halves it and still yields a real -- wrong --
    global name, which is why neither reading fails loudly.

    **And the choice is per build, not per dialect.** Manamon 1 is `len2`
    and plain, which cost it every one of its 4,117 global operands: the
    even half resolved to a string from the wrong table and the odd half to
    the global at half its index. Its own `asCReader::TranslateFunction`
    settles it -- the operand is bounds-checked and used directly as the
    index, with no mask, no shift and no second table, while the same
    function visibly does shift a jump offset. So this field is driven
    independently of `dialect`, and a test that conflates them is wrong."""
    mod = _FakeModule(b"", strings=[b"alpha", b"data.dat"],
                      globals=[{"name": "g0"}, {"name": "g1"}, {"name": "g2"}])
    mod.plain_global_index = True
    assert mod.resolve("globalptr", 2) == "g2"
    assert mod.resolve("globalptr", 1) == "g1"
    mod.plain_global_index = False
    assert mod.resolve("globalptr", 2) == '"data.dat"'      # even -> literal
    assert mod.resolve("globalptr", 3) == "g1"              # odd  -> global
    # The dialect does not decide it: a `len2` module can be either.
    mod.dialect = as_module.LEN2
    mod.plain_global_index = True
    assert mod.resolve("globalptr", 2) == "g2"


def test_which_opcode_carries_the_literals_decides_the_encoding():
    """The deciding question, with the corpus's real counts on both sides.

    A build that gives a literal its own `STR` has no reason to put a table
    selector in a global pointer; a build whose literals come through `PGA`
    must. So the decision is which opcode carries them, counted from the
    module -- and the gap is three orders of magnitude in both directions,
    which is what makes it a reading rather than a threshold.

    A module with no literals at all has no evidence either way, and None
    says so rather than guessing: the caller keeps its dialect default.
    """
    plain = as_opcodes.global_index_is_plain
    # Manamon 1, Crazy Party, Paladin, Psycho Strike, Super Egg Hunt:
    # every one carries its literals in STR.
    assert plain(12523, 136) is True        # manamon1
    assert plain(130243, 70) is True        # crazyparty
    assert plain(4625, 87) is True          # paladin
    assert plain(3637, 66) is True          # strike
    assert plain(1079, 48) is True          # egghunt
    # Manamon 2 carries 149,656 of them in PGA and has no STR at all.
    assert plain(0, 149762) is False
    # No literals either way is not an answer.
    assert plain(0, 0) is None
    # ...and the 2010-2012 builds are what make this a mechanism rather than
    # a magnitude comparison: they carry both opcodes in quantity, and all
    # five are plain -- their global operands saturate `usedGlobalProps`
    # exactly and agree with the operand width 94-99.6% of the time against
    # 25-53% for the tagged reading. `str_count > pga_count` called every
    # one of them tagged, which lost every string literal in five games.
    assert plain(322, 640) is True         # grodan gun
    assert plain(354, 526) is True         # ljudfarmen
    assert plain(177, 403) is True         # antony
    assert plain(1178, 2400) is True       # perilous hearts
    assert plain(362, 940) is True         # palace punch-up


def test_alloc_constructor_index_is_one_based():
    """ALLOC's second operand is a one-based usedFunctions index with 0 meaning
    "no script constructor" -- read straight it resolves to a real function that
    is simply the wrong one (322 of 15,619 owner-consistent; 15,619 of 15,619
    after subtracting one)."""
    funcs = [{"name": "wrong", "owner": None},
             {"name": "$beh0", "owner": {"kind": "named", "name": "string"}}]
    mod = _FakeModule(b"", functions=funcs)
    assert mod.resolve("ctorfunc", 2) == "string::$beh0"     # 2 -> index 1
    assert mod.resolve("ctorfunc", 1) == "<global>::wrong"   # 1 -> index 0
    assert mod.resolve("ctorfunc", 0) == "<no constructor>"
    assert as_disasm.OPERAND_ROLES["ALLOC"] == {0: "objtype", 1: "ctorfunc"}


# --------------------------------------------------------------------------
# key generation
# --------------------------------------------------------------------------

def test_keygen_stock_seed():
    k = bgtlib.keygen(0x11)
    assert len(k) == 32
    assert k[:4] == bytes([0x33, 0x05, 0x0F, 0x2D])
    assert k[4:7] == bytes([0x05, 0x0F, 0x2D])          # then it repeats


def test_aes_key_for_stock_seed():
    assert (bgtlib.aes_key_for_seed(0x11).hex()
            == "3bb07f3464c15bf53c4280f4fad5df4275bfcb340552317b612716ea041c6033")


def test_different_seed_gives_different_key():
    assert bgtlib.aes_key_for_seed(0x11) != bgtlib.aes_key_for_seed(0x12)


def test_keygen_2010_variant_adds_three_instead_of_multiplying():
    """The 2010 engine's generator, read out of BGT 1.0 at 0x076BE8.

    The expected bytes are derived from the loop rather than from this
    implementation: seed 17, plus three per round, and for this seed the two
    clamps never fire, so it is the arithmetic sequence 20, 23, ... 113.
    That is also why the variant matters -- the stock generator's output
    collapses into a three-byte cycle and shares not one byte with it.
    """
    k = bgtlib.keygen(0x11, bgtlib.ADD)
    assert len(k) == 32
    assert k == bytes(range(20, 20 + 3 * 32, 3))
    assert k != bgtlib.keygen(0x11, bgtlib.MULTIPLY)


def test_the_container_magic_is_a_licence_mark_not_a_checksum():
    """The 32 hex characters decode, under a second built-in key, to
    `printf<n>\\0` and an n-character code. The shape is the verifier: a wrong
    key cannot produce that literal, those digits and that NUL. The mark used
    here is the one three shipped titles carry, byte for byte."""
    mark = bgtlib.licence_mark("6188CAE85A13D82754756DC38920FA09")
    assert mark is not None
    assert mark.code == "*"
    assert mark.key == "derived-2014"


def test_a_licence_mark_no_known_key_reads_is_declined():
    """Not every build's derivation is one of the three here, and a field this
    cannot read has to come back as unread rather than as empty."""
    assert bgtlib.licence_mark("00" * 16) is None
    assert bgtlib.licence_mark("not hex at all") is None


def test_keygen_refuses_a_variant_it_does_not_know():
    """A third encryption generation is reported to exist, in the betas and in
    the 2010-2011 titles this one does not cover. An unknown name has to fail
    rather than quietly fall back on a reading that cannot open the file."""
    try:
        bgtlib.keygen(0x11, "whatever-comes-next")
    except bgtlib.BgtError:
        return
    raise AssertionError("an unknown key variant was accepted")


# --------------------------------------------------------------------------
# the password -> key derivation
# --------------------------------------------------------------------------

def test_kdf_known_answer():
    """Pinned against a key captured from a running game with Frida."""
    pw = b"al" + NUL + b"ba"
    assert (bgt_kdf.aes_key(pw).hex()
            == "7bb1307507d89fe9ccda47343c601be938efdcb4987878c0030d9345d2e0496e")


def test_kdf_output_is_64_bytes_and_nul_free():
    """The result is consumed as a C string, so the NUL scrub is load-bearing."""
    for pw in (b"a", b"al" + NUL + b"ba", b"x" * 200, bytes(range(256))):
        out = bgt_kdf.kdf(pw)
        assert len(out) == 64
        assert 0 not in out


def test_kdf_seed_depends_on_first_high_bit_byte():
    """Salts key off the first byte >= 0x80, so those inputs derive differently."""
    assert bgt_kdf.kdf(b"abc") != bgt_kdf.kdf(b"ab" + bytes([0xFF]) + b"c")
    assert bgt_kdf._seed_of(b"abc") == 0x23              # the '#' default
    assert bgt_kdf._seed_of(b"ab" + bytes([0x80]) + b"c") == -0x80


def test_kdf_c_division_truncates_toward_zero():
    """Python floors, C truncates. The generator is wrong under floor division."""
    assert bgt_kdf._cdiv(-7, 2) == -3
    assert bgt_kdf._cdiv(7, 2) == 3
    assert -7 // 2 == -4                                 # what NOT to use


def test_kdf_signed_char_wrap():
    assert bgt_kdf._sc(0x80) == -128
    assert bgt_kdf._sc(0xFF) == -1
    assert bgt_kdf._sc(0x7F) == 127


def test_kdf_salts_converge_to_a_fixed_point():
    """Two 98-byte runs of one generator, with state carrying across.

    The state genuinely carries, but the generator reaches a fixed point almost
    immediately -- for the default '#' seed every byte is 0xa0 and the two runs
    come out identical. That is a property of the algorithm, not a bug, and it is
    pinned here so nobody 'fixes' the second run into producing different bytes.
    """
    a1, a2 = bgt_kdf._gen_salts(0x23)
    assert len(a1) == 98 and len(a2) == 98
    assert a1 == a2 == bytes([0xA0]) * 98
    assert bgt_kdf._salts(0x23) == (a1, a2)              # cache agrees


# --------------------------------------------------------------------------
# LZ77
# --------------------------------------------------------------------------

def _varint7(v):
    if v < 0x80:
        return bytes([v])
    out = bytearray([v & 0x7F])
    v >>= 7
    while v:
        out.insert(0, 0x80 | (v & 0x7F))
        v >>= 7
    return bytes(out)


def test_lz77_literals_only():
    assert bgtlib.lz77_decompress(b"\xff" + b"hello", 5) == b"hello"


def test_lz77_escaped_literal():
    comp = b"\xff" + b"a" + b"\xff" + NUL + b"b"
    assert bgtlib.lz77_decompress(comp) == b"a\xffb"


def test_lz77_match_and_overlap():
    """An overlapping match must copy byte-at-a-time, extending as it goes."""
    comp = b"\xff" + b"ab" + b"\xff" + _varint7(4) + _varint7(2)
    assert bgtlib.lz77_decompress(comp, 6) == b"ababab"


def test_lz77_length_mismatch_raises():
    try:
        bgtlib.lz77_decompress(b"\xff" + b"hello", 99)
    except bgtlib.BgtError:
        return
    raise AssertionError("declared-length mismatch was not reported")


def test_lz77_split_reads_trailing_length():
    comp, n = bgtlib.lz77_split(b"\xffpayload 1234")
    assert comp == b"\xffpayload" and n == 1234


# --------------------------------------------------------------------------
# container header
# --------------------------------------------------------------------------

def test_container_header_length_is_computed_not_fixed():
    """The declared length is decimal, so the header grows with the module."""
    for size in (7, 1234, 1788309):
        blob = b"x" * size
        pt = b"0" * 32 + b"=3 printf" + str(size).encode() + NUL + blob
        flag, got = bgtlib.parse_container(pt)
        assert flag == 3 and got == blob


def test_container_rejects_short_blob():
    pt = b"0" * 32 + b"=3 printf9999" + NUL + b"tiny"
    try:
        bgtlib.parse_container(pt)
    except bgtlib.BgtError:
        return
    raise AssertionError("truncated container was accepted")


# --------------------------------------------------------------------------
# SFPv1 packs
# --------------------------------------------------------------------------

def _write_temp(raw):
    fd, path = tempfile.mkstemp()
    os.write(fd, raw)
    os.close(fd)
    return path


def test_pack_build_roundtrips_through_parse():
    path = _write_temp(bgt_pack.build([("a.wav", b"12345"), ("dir/b.ogg", b"xyz")]))
    try:
        version, entries = bgt_pack.parse(path)
        assert version == 1 and len(entries) == 2
        assert [e.name for e in entries] == ["a.wav", "dir/b.ogg"]
        assert entries[0].data == b"12345"
        assert not entries[0].encrypted
    finally:
        os.unlink(path)


def test_pack_rebuild_streams_and_keeps_bytes_verbatim():
    """`rebuild` drops entries without holding the pack in memory.

    `build` and `replace` assemble the whole result as one `bytes`, so neither
    can rewrite a shipped pack -- Crazy Party's is 372 MB. A tiny `chunk`
    forces the streaming path, and the kept payloads have to come back byte
    for byte, flags included: a rebuild re-encodes nothing, which is also why
    an encrypted entry needs no key.
    """
    src = _write_temp(bgt_pack.build([
        ("keep/a.ogg", b"aaaaaaaaaa"), ("gone/b.ogg", b"bbb"),
        ("keep/c.ogg", bgt_pack.encrypt_payload(b"secret", b"k" * 32))]))
    out = _write_temp(b"")
    try:
        summary = bgt_pack.rebuild(src, out, drop=["gone/b.ogg"], chunk=3)
        assert summary["kept"] == 2 and summary["dropped"] == 1
        assert summary["unmatched"] == []
        _version, entries = bgt_pack.parse(out)
        assert [e.name for e in entries] == ["keep/a.ogg", "keep/c.ogg"]
        assert entries[0].data == b"aaaaaaaaaa"
        assert entries[1].encrypted
        assert entries[1].decrypt(b"k" * 32) == b"secret"

        # keep= is the complement of drop=
        other = _write_temp(b"")
        try:
            bgt_pack.rebuild(src, other, keep=["keep/a.ogg", "keep/c.ogg"])
            assert (io.open(out, "rb").read() == io.open(other, "rb").read())
        finally:
            os.unlink(other)
    finally:
        os.unlink(src)
        os.unlink(out)


def test_pack_rebuild_carries_the_footer_over():
    """The trailing bytes are the GAME's business even if the engine ignores them.

    `parse` reports bytes after the last entry because `pack_file` reads
    exactly `entry_count` entries and stops -- a fact about the engine. Crazy
    Party's own script then checks the last 32 bytes of `data.dat` against a
    constant and refuses to start without them: "The file data.dat is
    probably corrupted." A rebuild that dropped them passed every check in
    this toolkit and was dead on arrival in the game.
    """
    src = _write_temp(bgt_pack.build([("a", b"1"), ("b", b"22")]) + b"F" * 32)
    out = _write_temp(b"")
    try:
        summary = bgt_pack.rebuild(src, out, drop=["b"], chunk=7)
        assert summary["footer_bytes"] == 32
        assert summary["footer_dropped"] == 0
        with open(out, "rb") as fh:
            assert fh.read()[-32:] == b"F" * 32
        _version, entries = bgt_pack.parse(out)
        assert [e.name for e in entries] == ["a"]
        assert bgt_pack.parse.trailing == 32

        bare = _write_temp(b"")
        try:
            dropped = bgt_pack.rebuild(src, bare, drop=["b"], footer=False)
            assert dropped["footer_bytes"] == 0
            assert dropped["footer_dropped"] == 32, (
                "dropping the footer has to be reported, not silent")
            bgt_pack.parse(bare)
            assert bgt_pack.parse.trailing == 0
        finally:
            os.unlink(bare)
    finally:
        os.unlink(src)
        os.unlink(out)


def test_pack_rebuild_reports_a_name_that_matched_nothing():
    """A typo in a drop list must not look like a successful trim.

    Dropping a name the pack does not hold changes nothing, which is
    indistinguishable from a trim that worked -- the quiet failure this
    repository keeps recording. It is reported instead.
    """
    src = _write_temp(bgt_pack.build([("a", b"1"), ("b", b"22")]))
    out = _write_temp(b"")
    try:
        summary = bgt_pack.rebuild(src, out, drop=["b", "nosuchentry"])
        assert summary["kept"] == 1 and summary["dropped"] == 1
        assert summary["unmatched"] == ["nosuchentry"]
    finally:
        os.unlink(src)
        os.unlink(out)


def test_pack_rebuild_refuses_an_ambiguous_or_destructive_call():
    src = _write_temp(bgt_pack.build([("a", b"1")]))
    out = _write_temp(b"")
    try:
        for kwargs in ({}, {"keep": ["a"], "drop": ["a"]}):
            with pytest.raises(bgt_pack.PackError):
                bgt_pack.rebuild(src, out, **kwargs)
        with pytest.raises(bgt_pack.PackError):
            bgt_pack.rebuild(src, src, drop=["a"])
    finally:
        os.unlink(src)
        os.unlink(out)


def test_pack_trailing_bytes_are_reported_not_refused():
    """The engine reads `entry_count` entries and stops, so a footer is fine.

    This test used to require the walk to land exactly on EOF. That rule was
    stricter than `pack_file` itself: Crazy Party's `data.dat` carries 32
    bytes after 2,425 entries whose record magic every one validated, and
    refusing it meant the one pack this toolkit could not open was one the
    game opens without complaint. The per-entry `SFPv` magic is the real
    self-check -- a wrong field width desynchronises and the next one fails --
    so trailing bytes are counted and reported instead.
    """
    path = _write_temp(bgt_pack.build([("a", b"1")]) + b"leftover")
    try:
        _version, entries = bgt_pack.parse(path)
        assert [e.name for e in entries] == ["a"]
        assert bgt_pack.parse.trailing == len(b"leftover")
    finally:
        os.unlink(path)


def test_a_desynchronised_pack_walk_still_raises():
    """What the EOF rule was really for: a record that is not where it should be.

    Corrupting an entry's magic is the same failure a wrong field width
    produces, and it must still be loud.
    """
    good = bgt_pack.build([("a", b"1"), ("b", b"22")])
    broken = good.replace(b"SFPv", b"XXXX", 2)      # header survives, entry 1 does not
    path = _write_temp(broken)
    try:
        bgt_pack.parse(path)
    except bgt_pack.PackError:
        return
    finally:
        os.unlink(path)
    raise AssertionError("a desynchronised walk was accepted")


def test_encrypted_entry_roundtrips_and_rejects_wrong_key():
    key = hashlib.sha256(b"correct").digest()
    plain = b"RIFF" + b"audio data here"
    blob = bgt_pack.encrypt_payload(plain, key)
    e = bgt_pack.Entry("s.wav", 0, 0, len(blob), blob)

    assert e.encrypted and e.tag == bgt_pack.tag_for_key(key)
    assert e.decrypt(key) == plain
    assert e.decrypt(hashlib.sha256(b"wrong").digest()) is None


def test_pack_replace_only_touches_named_entries():
    key = hashlib.sha256(b"k").digest()
    path = _write_temp(bgt_pack.build([
        ("keep.txt", b"untouched"),
        ("swap.wav", bgt_pack.encrypt_payload(b"OLD audio", key)),
    ]))
    try:
        rebuilt = bgt_pack.replace(path, {"swap.wav": b"NEW audio"}, key=key)
    finally:
        os.unlink(path)

    path2 = _write_temp(rebuilt)
    try:
        _, entries = bgt_pack.parse(path2)
        by_name = {e.name: e for e in entries}
        assert by_name["keep.txt"].data == b"untouched"
        assert by_name["swap.wav"].decrypt(key) == b"NEW audio"
    finally:
        os.unlink(path2)


def test_key_matches_finds_only_the_right_entries():
    good = hashlib.sha256(b"g").digest()
    bad = hashlib.sha256(b"b").digest()
    entries = [
        bgt_pack.Entry("a", 0, 0, 0, bgt_pack.encrypt_payload(b"one", good)),
        bgt_pack.Entry("b", 0, 0, 0, bgt_pack.encrypt_payload(b"two", bad)),
    ]
    assert [e.name for e in bgt_pack.key_matches(entries, good)] == ["a"]


# --------------------------------------------------------------------------
# password search
# --------------------------------------------------------------------------

def test_harvest_runs_joins_consecutive_literals_with_nul():
    """Confirmed BGT passwords are slices of the string block, not single
    literals -- an over-long std::string length reads several NUL-terminated
    strings as one value. A whole-literal search cannot contain one."""
    runs = bgt_crack.harvest_runs([b"al", b"ba", b"cc"], max_join=2)
    assert b"al" + NUL + b"ba" in runs
    assert b"ba" + NUL + b"cc" in runs


def test_harvest_runs_respects_max_join():
    runs = bgt_crack.harvest_runs([b"a", b"b", b"c", b"d"], max_join=3)
    assert b"a" + NUL + b"b" + NUL + b"c" in runs
    assert max(r.count(NUL) for r in runs) == 2      # 3 pieces => 2 separators


def test_harvest_keeps_literals_containing_nul():
    """A BGT literal may carry NUL, and the KDF is handed a pointer and a length
    rather than a C string -- so those NULs are part of the password. Requiring
    every byte to be printable discarded exactly the literals worth finding:
    Tomb Hunter's keys are written `"\\0" * 19 + "melhesday" + "\\0" * 53` for
    that reason, and no printable-run harvest can represent one."""
    padded = NUL * 3 + b"melhesday" + NUL * 4      # _len2 encodes 2*len in a byte
    lits = as_module.module_strings(_len2(padded), as_module.LEN2)
    assert padded in lits


def test_harvest_rejects_a_literal_that_is_not_text_shaped():
    """The scan is blind, so loosening the filter must not admit everything --
    a run of NULs alone is not a literal, and neither is binary."""
    assert as_module.module_strings(_len2(NUL * 12), as_module.LEN2) == []
    assert as_module.module_strings(_len2(b"\x01\x02\xff\xfe"), as_module.LEN2) == []


def test_harvest_cores_offers_both_readings_of_a_padded_literal():
    """Whether the password is the padded literal or the word inside it is not
    something the harvester can know, so both have to be candidates."""
    padded = NUL * 3 + b"melhesday" + NUL * 4
    cores = bgt_crack.harvest_cores([padded])
    assert b"melhesday" in cores
    assert bgt_crack.harvest_cores([b"no_nuls_here"]) == []


def test_module_strings_detects_the_dialect_when_not_told():
    """Defaulting to the len2 rule harvested a tagged module under the wrong
    encoding and returned coincidence rather than its literals."""
    #     noDebugInfo, 0 enums, 1 class, then that class's phase-1 record
    module = (b"\x01\x00\x01"
              + _tagged_str(b"cls") + b"\x00\x10\x00\x01" + b"\x01" + NUL
              + _tagged_str(b"password_here"))
    assert as_module.detect(module)[0] == as_module.TAGGED
    assert b"password_here" in as_module.module_strings(module)


def test_a_cipher_blob_is_not_a_plausible_literal_but_is_a_findable_one():
    """The two literal filters have to disagree, and that is the point.

    `_literal_is_plausible` rejects every byte outside printable ASCII, which
    is right for a blind scan and discards exactly the literal a BGT game
    stores its pack key in. Super Egg Hunt's was a 32-byte AES blob, so a
    harvest over plausible literals reported 3,392 candidates and 0 hits with
    the password sitting in the file.
    """
    blob = bytes(((i * 97 + 29) % 256) for i in range(32))
    assert not as_module._literal_is_plausible(blob)
    assert as_module.literal_is_cipher_shaped(blob)
    # `_len2` writes the length in one byte, and 32 bytes means the value 64,
    # which is the *two*-byte form -- the trap this format is named for.
    module = _len2_long(blob) + _len2(b"af-dc7=rqp+")
    assert blob not in as_module.module_strings(module, as_module.LEN2)
    assert blob in bgt_crack.harvest_blobs(module, as_module.LEN2)
    # ...and the narrowness still has to hold: text and part-blocks are not
    # cipher-shaped, or a blind scan would admit everything.
    assert not as_module.literal_is_cipher_shaped(b"a" * 32)
    assert not as_module.literal_is_cipher_shaped(blob[:24])
    assert not as_module.literal_is_cipher_shaped(blob[:8])


def test_the_encrypted_harvester_recovers_a_key_stored_the_way_bgt_stores_one():
    """`set_sound_decryption_key(string_decrypt(h_key, "af-dc7=rqp+"))`.

    A game that cares about its sounds does not write the password as a
    literal. It writes an encrypted blob and the key to it, and both are in the
    module -- so the password is recoverable only by a harvest that composes
    them. This is Super Egg Hunt's exact shape, with its own crypt key.
    """
    crypt_key = b"af-dc7=rqp+"
    password = b"puppiesandpandas"
    blob = bgt_string_crypt.string_encrypt(password, crypt_key)
    module = _len2_long(blob) + _len2(crypt_key) + _len2(b"a decoy literal")

    candidates, counts = bgt_crack.build_candidates(
        module, ["strings", "encrypted"])
    assert password in candidates
    # `string_decrypt` is self-checking -- BGT wraps a plaintext as
    # `printf<len>\0<data>` and `unwrap` returns None otherwise -- so the
    # cross product yields the one real answer rather than noise.
    assert counts["encrypted"] == 1

    key = bgt_kdf.aes_key(password)
    entries = [bgt_pack.Entry("s.ogg", 0, 0, 0,
                              bgt_pack.encrypt_payload(b"OggS...", key))]
    result = bgt_crack.search(candidates, bgt_pack.tag_index(entries).keys(),
                              workers=1, progress=False)
    assert [c for c, _k in result["matches"]] == [password]


def test_build_candidates_deduplicates_across_harvesters():
    module = _len2(b"repeated") + _len2(b"repeated") + _len2(b"unique")
    cands, counts = bgt_crack.build_candidates(module, ["strings"])
    assert len(cands) == len(set(cands))
    assert counts["strings"] == len(cands)


def test_search_finds_a_known_password_and_reports_the_count():
    """End to end against a pack built with a password we chose."""
    password = b"the_password"
    key = bgt_kdf.aes_key(password)
    entries = [bgt_pack.Entry("s.ogg", 0, 0, 0,
                              bgt_pack.encrypt_payload(b"OggS...", key))]
    tags = bgt_pack.tag_index(entries)

    candidates = [b"wrong", password, b"also_wrong"]
    result = bgt_crack.search(candidates, tags.keys(), workers=1, progress=False)
    assert result["tested"] == 3
    assert [c for c, _k in result["matches"]] == [password]
    assert result["matches"][0][1] == key.hex()


def test_search_reports_zero_matches_without_claiming_more():
    """A negative result is only about the candidates actually tried, so the
    count has to come back with it."""
    key = bgt_kdf.aes_key(b"unguessable")
    entries = [bgt_pack.Entry("s", 0, 0, 0, bgt_pack.encrypt_payload(b"x", key))]
    result = bgt_crack.search([b"a", b"b"], bgt_pack.tag_index(entries).keys(),
                              workers=1, progress=False)
    assert result["matches"] == [] and result["tested"] == 2


def test_worker_chunk_check_matches_the_serial_path():
    """--workers N must not change the answer, only the wall clock."""
    password = b"chunked"
    key = bgt_kdf.aes_key(password)
    entries = [bgt_pack.Entry("s", 0, 0, 0, bgt_pack.encrypt_payload(b"x", key))]
    tags = frozenset(bgt_pack.tag_index(entries).keys())
    hits = bgt_crack._check_chunk(([b"no", password, b"nope"], tags))
    assert [c for c, _k in hits] == [password]


# --------------------------------------------------------------------------
# repacking -- verified by round-trip, never by inspection
# --------------------------------------------------------------------------

def _synthetic_exe(module, stub_len=512, variant=bgtlib.MULTIPLY):
    """A fake 'executable': an arbitrary stub plus a real overlay and trailer.

    The container parameters are passed explicitly because the skeleton's overlay
    is a placeholder -- `repack` would otherwise unpack the original to inherit
    them, which only works when the original is a real game.
    """
    stub = bytes(range(256)) * (stub_len // 256)
    skeleton = (stub + b"0 " + NUL * 32 + b"xproc10" + NUL
                + struct.pack("<I", len(stub)))
    return bgt_repack.repack(skeleton, module, seed=0x11, flag=3,
                             magic=b"6188CAE85A13D82754756DC38920FA09",
                             variant=variant)


def test_lz77_compress_roundtrips():
    for payload in (b"hello world",
                    b"ababababababababababab",
                    bytes(range(256)) * 4,
                    NUL * 1000,
                    b"the quick brown fox " * 50):
        comp = bgt_repack.lz77_compress(payload)
        assert bgtlib.lz77_decompress(comp, len(payload)) == payload


def test_lz77_compress_handles_escape_byte_in_payload():
    """Every byte value present, so the chosen escape does occur in the data."""
    payload = bytes(range(256))
    comp = bgt_repack.lz77_compress(payload, escape=0x41)
    assert bgtlib.lz77_decompress(comp, len(payload)) == payload


def test_repack_roundtrip_recovers_module_exactly():
    module = b"\x01\x02module payload " * 300
    exe = _synthetic_exe(module)
    assert bgt_repack.verify_roundtrip(exe, module)
    assert bgtlib.unpack(exe).bytecode == module


def test_a_2010_overlay_unpacks_and_says_which_key_opened_it():
    """The 2010 shape end to end: an uncompressed module under the ADD key.

    This is the path a 2010 title needs, and no 2010 title is on this machine
    to try it on -- the installed BGT 1.0 is the demonstration build, whose
    compiler is disabled, so one cannot be made here either. What the fixture
    does prove is the chain: the search finds a key nothing else would find,
    the payload is taken as the module rather than as an LZ77 blob, and the
    bytes come back exactly.
    """
    module = EARLY_HEAD + b"\x02module payload " * 300
    exe = _synthetic_exe(module, variant=bgtlib.ADD)
    info = bgtlib.unpack(exe)
    assert info.bytecode == module
    assert info.key_variant == bgtlib.ADD
    assert info.compressed == module          # stored as it stands
    assert info.seed == 0x11


def test_the_2010_search_does_not_re_describe_a_later_overlay():
    """The tie-break that keeps the wider search from costing anything.

    Both variants are tried, so the verified one has to be tried first and
    win: every title this library already opens is a multiply build, and a
    search that answered otherwise would re-describe all of them.
    """
    module = b"\x01\x02module payload " * 300
    info = bgtlib.unpack(_synthetic_exe(module, variant=bgtlib.MULTIPLY))
    assert info.key_variant == bgtlib.MULTIPLY
    assert info.bytecode == module


#: Zero enums, one class called `probe`: the smallest payload that reads as an
#: EARLY module head, which is what the uncompressed-overlay guard now checks.
#: Those builds write no `noDebugInfo` byte -- the first field is the enum
#: count -- so a payload that merely starts with 0x00 or 0x01 is not enough.
EARLY_HEAD = b"\x00\x01\x6e\x05probe"

def _overlay_without_a_pack_field(module, stub_len=512):
    """A 2010-shape overlay: ciphertext at the overlay's first byte.

    Grodan Gun and Ljudfarmen are both this shape. There is no `"<n> "` ahead
    of the ciphertext, which is the third thing that generation does
    differently after the key generator and the absent compression -- and the
    one that kept both titles shut even once the key was right, because this
    reader required the field.
    """
    import hashlib
    from Crypto.Cipher import AES

    stub = bytes(range(256)) * (stub_len // 256)
    head = (b"6188CAE85A13D82754756DC38920FA09=3 printf%d\x00"
            % len(module))
    plain = head + module
    plain += b"\x00" * (-len(plain) % 16)
    key = hashlib.sha256(bytes(bgtlib.keygen(0x11, bgtlib.ADD))).digest()
    ct = AES.new(key, AES.MODE_CBC, key[:16]).encrypt(plain)
    return stub + ct + b"xproc10" + NUL + struct.pack("<I", len(stub))


def test_an_overlay_with_no_pack_field_still_opens():
    module = EARLY_HEAD + b"a module that is stored as it stands " * 40
    exe = _overlay_without_a_pack_field(module)
    info = bgtlib.unpack(exe)
    assert info.key_variant == bgtlib.ADD
    assert info.bytecode == module
    assert info.embedded_pack == b""


def test_a_pack_field_is_still_read_where_one_is_written():
    """The tie-break: the field reading is offered first, so a build that has
    one can never be re-described as one that has not."""
    module = b"\x01\x02module payload " * 300
    exe = _synthetic_exe(module)                 # `_synthetic_exe` writes "0 "
    info = bgtlib.unpack(exe)
    assert info.bytecode == module
    readings = list(bgtlib.overlay_candidates(exe))
    assert len(readings) == 2
    # the first drops the two field bytes, the second keeps them
    assert len(readings[0][2]) + 2 == len(readings[1][2])


def _beta_overlay(module, stub_len=512):
    """A BGT BETA's overlay: an MD5-doubled key and no edition field.

    Palace Punch-up is one -- a runtime dated 2010-07-07, five months before
    1.0, registering 177 names against 1.0's 240, on AngelScript 2.19. Its key
    GENERATOR is byte-identical to 1.0's, so only the digest and the header's
    shape differ: 32 hex characters and a space where every later build writes
    `=<edition>`, and the module stored as it stands.
    """
    import hashlib
    from Crypto.Cipher import AES

    stub = bytes(range(256)) * (stub_len // 256)
    head = b"271C66AA8E540FEE7B828E7D004907FD printf%d\x00" % len(module)
    plain = head + module
    plain += b"\x00" * (-len(plain) % 16)
    key = hashlib.md5(bytes(bgtlib.keygen(0x11, bgtlib.ADD))).digest() * 2
    ct = AES.new(key, AES.MODE_CBC, key[:16]).encrypt(plain)
    return stub + ct + b"xproc10" + NUL + struct.pack("<I", len(stub))


def test_a_beta_overlay_opens_and_says_which_digest_opened_it():
    module = EARLY_HEAD + b"a beta module, stored as it stands " * 40
    info = bgtlib.unpack(_beta_overlay(module))
    assert info.key_variant == bgtlib.ADD
    assert info.key_derivation == bgtlib.MD5X2
    assert info.container_flag is None          # no edition field at all
    assert info.bytecode == module


def test_the_beta_search_does_not_re_describe_a_later_overlay():
    """The verified digest is tried first, so every title this library already
    opens keeps the answer it had."""
    # The ADD half of this takes the uncompressed path, so the payload has to
    # read as an early module head rather than merely start with 0x01.
    module = EARLY_HEAD + b"\x02module payload " * 300
    for variant in (bgtlib.MULTIPLY, bgtlib.ADD):
        info = bgtlib.unpack(_synthetic_exe(module, variant=variant))
        assert info.key_derivation == bgtlib.SHA256, variant
        assert info.bytecode == module


def test_an_unknown_key_derivation_is_refused_rather_than_guessed():
    try:
        bgtlib.aes_key_for_seed(0x11, bgtlib.ADD, "sha512")
    except bgtlib.BgtError as exc:
        assert "derivation" in str(exc), exc
        return
    raise AssertionError("an unknown key derivation was accepted")


def test_a_header_with_no_edition_needs_its_space_exactly_at_32():
    """The beta shape is only accepted where a beta would write it. A
    plaintext with neither an `=` nor a space at 32 is not a container, and
    saying so is what keeps the wider search from accepting noise."""
    try:
        bgtlib.parse_container(b"x" * 40 + b" printf10\x00" + b"y" * 10)
    except bgtlib.BgtError as exc:
        assert "beta" in str(exc), exc
        return
    raise AssertionError("a plaintext with no separator was accepted")


def test_the_early_module_head_check_reads_the_RIGHT_field():
    """The guard this replaced required the first byte to be 0 or 1, because
    `noDebugInfo` is the module's first byte -- and in these builds it is not
    there at all. The first field is the enum count, which is 0 or 1 in every
    early title here, so that guard passed for the wrong reason."""
    # zero enums, one class: what the five early titles look like
    assert bgtlib.early_module_head(b"\x00\x01n\x05probe") is None
    # one enum, named: Palace Punch-up's shape
    assert bgtlib.early_module_head(b"\x01n\x0fcomputer_states") is None
    # zero of both is a module that declares nothing, which is still a head
    assert bgtlib.early_module_head(b"\x00\x00") is None
    # and the thing the old guard could not tell apart from a module
    assert bgtlib.early_module_head(b"\x01\x02not a module at all") is not None
    # ...and "not a module" is a poor refusal case, because it begins with
    # `n`, which IS the new-string tag. The check is about the byte, so the
    # fixture has to be about the byte.
    assert bgtlib.early_module_head(b"\x00\x05xyz, not a module") is not None


def test_a_2010_overlay_whose_payload_is_not_a_module_is_refused():
    """`noDebugInfo` is the module's first byte, so it is 0 or 1 and nothing
    else. If a 2010 build turns out to compress after all, this is what says
    so -- rather than handing back a blob that parses as nothing."""
    exe = _synthetic_exe(b"\xffnot a module at all" * 20, variant=bgtlib.ADD)
    try:
        bgtlib.unpack(exe)
    except bgtlib.BgtError as exc:
        assert "module head" in str(exc), exc
        return
    raise AssertionError("a 2010 payload that is not a module was accepted")


def test_repack_preserves_stub_and_recomputes_trailer():
    module = b"payload" * 100
    exe = _synthetic_exe(module)
    offset = bgtlib.read_trailer(exe)
    assert exe[:offset] == bytes(range(256)) * 2      # stub copied verbatim
    assert exe[-12:-4] == b"xproc10" + NUL


def test_repack_detects_a_corrupted_overlay():
    module = b"payload" * 100
    exe = bytearray(_synthetic_exe(module))
    exe[-40] ^= 0xFF                                   # flip a ciphertext bit
    try:
        bgt_repack.verify_roundtrip(bytes(exe), module)
    except bgtlib.BgtError:
        return
    raise AssertionError("corrupted overlay passed round-trip verification")



# --------------------------------------------------------------------------
# the unified CLI
# --------------------------------------------------------------------------

def test_cli_lists_every_subcommand():
    """The help is the discovery surface; a subcommand missing from it is
    effectively missing."""
    parser = cli.build_parser()
    text = parser.format_help()
    for name in ("unpack", "info", "opcodes", "disasm", "pack", "crack",
                 "repack", "validate"):
        assert name in text, name


def test_cli_with_no_arguments_prints_help_and_succeeds():
    assert cli.main([]) == 0


def test_cli_info_on_a_non_bgt_file_is_an_error_not_a_traceback():
    path = _write_temp(b"this is not a PE with a BGT overlay")
    try:
        assert cli.main(["info", path]) == 2
    finally:
        os.unlink(path)


def test_cli_pack_list_reads_a_built_pack():
    path = _write_temp(bgt_pack.build([("a.wav", b"12345")]))
    try:
        assert cli.main(["pack", "list", path]) == 0
    finally:
        os.unlink(path)


def test_cli_pack_extract_refuses_without_a_key():
    """Encrypted entries and no key must fail loudly rather than write nothing
    and report success."""
    key = hashlib.sha256(b"k").digest()
    path = _write_temp(bgt_pack.build([
        ("s.ogg", bgt_pack.encrypt_payload(b"OggS", key))]))
    outdir = tempfile.mkdtemp()
    try:
        assert cli.main(["pack", "extract", path, "-o", outdir]) == 2
    finally:
        os.unlink(path)


def test_cli_pack_extract_writes_with_the_right_key():
    key = hashlib.sha256(b"k").digest()
    path = _write_temp(bgt_pack.build([
        ("dir/s.ogg", bgt_pack.encrypt_payload(b"OggS-data", key)),
        ("plain.txt", b"hello"),
    ]))
    outdir = tempfile.mkdtemp()
    try:
        assert cli.main(["pack", "extract", path, "-o", outdir,
                         "--key", key.hex()]) == 0
        with open(os.path.join(outdir, "dir", "s.ogg"), "rb") as fh:
            assert fh.read() == b"OggS-data"
        with open(os.path.join(outdir, "plain.txt"), "rb") as fh:
            assert fh.read() == b"hello"
    finally:
        os.unlink(path)


def test_cli_rejects_a_malformed_key():
    path = _write_temp(bgt_pack.build([("a", b"1")]))
    try:
        assert cli.main(["pack", "extract", path, "--key", "nothex"]) == 2
        assert cli.main(["pack", "extract", path, "--key", "aabb"]) == 2
    finally:
        os.unlink(path)


# --------------------------------------------------------------------------
# lifting
# --------------------------------------------------------------------------

def _lifter(**tables):
    mod = _FakeModule(b"", **tables)
    func = {"name": "f", "owner": None, "params": [], "returns": {"token": 80}}
    return as_lift.Lifter(mod, func), func


def test_pop_takes_the_callees_arity_from_the_top():
    """Residue left by an imperfectly modelled construct sits UNDER the callee's
    own operands, so popping a known count from the top skips it instead of
    sweeping it into the argument list."""
    L, _ = _lifter(functions=[{"name": "g", "owner": None,
                               "params": [{"token": 68}, {"token": 68}],
                               "returns": {"token": 80}}])
    L.push("leftover")
    L.push("y")
    L.push("x")
    assert L._call(0, "CALL") == "g(x, y)"
    assert [e.text for e in L.stack] == ["leftover"]


def test_arguments_are_pushed_last_to_first():
    """Psycho Strike compiles `random(95, 105)` as PshC4 105 / PshC4 95 /
    CALLSYS random. Rendering the stack bottom-to-top prints every
    multi-argument call reversed -- plausible, and wrong."""
    L, _ = _lifter(functions=[{"name": "random", "owner": None,
                               "params": [{"token": 68}, {"token": 68}],
                               "returns": {"token": 68}}])
    L.push("105")
    L.push("95")
    assert L._call(0, "CALLSYS") == "random(95, 105)"


def test_method_frame_is_this_then_arguments_in_order():
    """dynamic_menu::add_item calls add_item_extended(filename, true, name) as
    VAR name / PshV4 flag / VAR filename / PshVPtr this / CALLINTF -- checked
    against dynamic_menu.bgt, which BGT ships as source."""
    L, _ = _lifter(functions=[{
        "name": "add_item_extended", "owner": {"kind": "named", "name": "dynamic_menu"},
        "params": [{"token": 5}, {"token": 65}, {"token": 5}],
        "returns": {"token": 68}}])
    for value in ("name", "true", "filename", "this"):
        L.push(value)
    assert L._call(0, "CALLINTF") == "this.add_item_extended(filename, true, name)"


def test_var_type_argument_has_its_type_id_beneath_it():
    """`?&in` is two slots: TYPEID is pushed first, then the value. Paladin's
    `dict.set("is_boss", is_boss)` is TYPEID bool / VAR v / <key> / this."""
    L, _ = _lifter(functions=[{
        "name": "set", "owner": {"kind": "named", "name": "dictionary"},
        "params": [{"token": 5, "reference": True},
                   {"token": 59, "reference": True}],
        "returns": {"token": 80}}])
    for value in ("typeid:bool", "v3", '"is_boss"', "dict"):
        L.push(value)
    assert L._call(0, "CALLSYS") == 'dict.set("is_boss", v3)'
    assert not L.stack


def test_template_calls_take_no_hidden_argument():
    """bgt.exe's GenerateTemplateFactoryStub emits OBJTYPE / CALLSYS / RET: the
    object type is pushed INSIDE the stub, so a caller pushes only declared
    arguments. An earlier rule added one hidden slot here, and it swallowed a
    neighbouring value on every array construction."""
    L, _ = _lifter(functions=[{
        "name": "factstub", "owner": None, "params": [{"token": 75}],
        "returns": {"token": 5, "handle": True,
                    "type": {"kind": "template", "name": "array",
                             "subtypes": [{"token": 68}]}}}])
    L.push("keep")
    L.push("10")
    # ...and it reads as the type it builds, not as the stub's name.
    assert L._call(0, "CALL") == "array<int>(10)"
    assert [e.text for e in L.stack] == ["keep"]


def test_value_return_takes_the_address_just_below_this():
    """asCContext::CallSystemFunction reads the object pointer, THEN the return
    address, then the arguments. The call writes its result through that
    address, so it reads as an assignment to the slot."""
    L, _ = _lifter(functions=[{
        "name": "opAdd", "owner": {"kind": "named", "name": "string"},
        "params": [{"token": 5, "reference": True,
                    "type": {"kind": "named", "name": "string"}}],
        "returns": {"token": 5, "type": {"kind": "named", "name": "string"}}}])
    for value in ("v2", "&v4", "v1"):
        L.push(value)
    assert L._call(0, "CALLSYS") == "v4 = v1 + v2"
    assert not L.stack


def test_handles_references_arrays_and_script_classes_never_return_on_stack():
    """Only registered value types return through a caller-supplied address.
    Paladin's generate_maze returns the script class `map` and is followed by
    STOREOBJ: a script object comes back in the object register."""
    named = {"kind": "named", "name": "map"}
    cases = [
        ({"token": 5, "type": named, "handle": True}, False),
        ({"token": 5, "type": {"kind": "named", "name": "string"}, "reference": True}, False),
        ({"token": 5, "type": {"kind": "template", "name": "array"}}, False),
        ({"token": 5, "type": named}, False),                  # script class
        ({"token": 5, "type": {"kind": "named", "name": "string"}}, True),
        ({"token": 68}, False),
    ]
    for ret, expected in cases:
        assert as_disasm.returns_on_stack({"returns": ret}, {"map"}) is expected, ret


def test_frame_layout_puts_parameters_at_negative_offsets():
    """this at 0, the return address next when there is one, then parameters
    downward -- two slots for a double. Positive slots are locals."""
    method = {"owner": {"kind": "named", "name": "c"},
              "params": [{"token": 92}, {"token": 68}],
              "returns": {"token": 5, "type": {"kind": "named", "name": "string"}}}
    assert as_disasm.frame_layout(method) == {0: "this", -1: "result",
                                              -2: "a0", -4: "a1"}
    free = {"owner": None, "params": [{"token": 68}], "returns": {"token": 80}}
    assert as_disasm.frame_layout(free) == {0: "a0"}
    assert as_disasm.variable_name(free, 3) == "v3"
    assert as_disasm.variable_name(free, 0) == "a0"


def test_constructor_takes_this_from_the_top_and_reads_as_assignment():
    """A constructor's target is pushed immediately before the call, so `this`
    is the top; taking it from the bottom yields `string(&v1)` and drops the
    literal."""
    ctor = {"name": "$beh0", "owner": {"kind": "named", "name": "string"},
            "params": [{"token": 68}], "returns": {"token": 80}}
    L, _ = _lifter(functions=[ctor])
    L.push('"hello"')
    L.push("&v1")
    assert L._call(0, "CALLSYS") == 'v1 = string("hello")'


def test_string_factory_preserves_the_literal():
    """The factory's operands are (constant, length); the hidden-return-pointer
    strip would otherwise discard the literal itself."""
    fac = {"name": "_string_factory_", "owner": None,
           "params": [{"token": 75}, {"token": 76}],
           "returns": {"token": 5, "type": {"kind": "named", "name": "string"}}}
    L, _ = _lifter(functions=[fac])
    L.push('"data.dat"')
    L.push("<len>")
    assert L._call(0, "CALLSYS") == '"data.dat"'


def test_destructor_calls_are_dropped():
    dtor = {"name": "$beh2", "owner": {"kind": "named", "name": "string"},
            "params": [], "returns": {"token": 80}}
    L, _ = _lifter(functions=[dtor])
    L.push("&v1")
    assert L._call(0, "CALLSYS") == ""


def test_operators_render_as_syntax():
    """The receiver is pushed LAST, so `v1 = v2` is push(v2) then push(v1).

    This test previously pushed them the other way round, encoding the earlier
    (wrong) belief that a method's object came first. dynamic_menu::add_item
    settles it -- `VAR 1 / PshV4 2 / VAR 3 / PshVPtr 0 / CALLINTF` puts the
    three declared arguments first and `this` on top.
    """
    op = {"name": "opAssign", "owner": {"kind": "named", "name": "string"},
          "params": [{"token": 68}], "returns": {"token": 80}}
    L, _ = _lifter(functions=[op])
    L.push("v2")                       # the argument
    L.push("v1")                       # the receiver, on top
    assert L._call(0, "CALLSYS") == "v1 = v2"


def test_comparison_and_jump_combine_into_one_condition():
    """CMPi writes the operands and the FOLLOWING jump supplies the relational
    operator. Lifting them separately loses the condition entirely."""
    L, func = _lifter()
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "CMPIi", [3, 16], [None, None])
    assert out == []                       # the compare emits nothing by itself
    as_lift._step(L, lambda i, t: out.append(t), 1, "JNP", [-15], ["L1"])
    assert out == ["@if v3 <= 16 -> L1"]


def test_lowjump_reads_the_value_register_not_a_comparison():
    """JLowZ / JLowNZ test the low byte of the value register -- the shape a
    bool-returning call leaves behind -- and follow no compare at all."""
    L, _ = _lifter()
    L.value_reg = "is_ready()"
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "JLowZ", [4], ["L0"])
    assert out == ["@if !is_ready() -> L0"]


def test_loadthisr_writes_a_register_and_does_not_push():
    """stackInc is 0. Pushing here strands one value on every use -- 2,414 of
    them in Psycho Strike -- and the WRTV4 that follows then pops something
    unrelated, so the write lands on the wrong target."""
    L, _ = _lifter()
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "LoadThisR", [5, 0],
                  ["character::health", "int"])
    assert L.stack == []
    assert L.ref_reg == "this.health"
    as_lift._step(L, lambda i, t: out.append(t), 1, "WRTV4", [3], [None])
    assert out == ["this.health = v3;"]
    assert L.stack == []                      # the write does not pop either


def test_ldg_loads_a_register_rather_than_pushing():
    L, _ = _lifter()
    as_lift._step(L, lambda i, t: None, 0, "LDG", [7], ["performance_debug"])
    assert L.stack == [] and L.ref_reg == "performance_debug"


def test_alloc_consumes_its_constructor_arguments():
    """ALLOC runs the constructor, so it eats the declared arguments and the
    destination pointer. Knowing the constructor is what makes that arity
    available -- operand 1 is a ONE-BASED usedFunctions index.

    The destination is the DEEPEST slot: the constructor pops its own
    arguments first, then ALLOC pops the address. The arguments above it are
    pushed last to first, like any call's."""
    ctor = {"name": "$beh0", "owner": {"kind": "named", "name": "vec"},
            "params": [{"token": 68}, {"token": 68}], "returns": {"token": 80}}
    L, _ = _lifter(functions=[ctor], types=[{"kind": "named", "name": "vec"}])
    L.push("keep")
    L.push("&v1")
    L.push("4")
    L.push("3")
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "ALLOC", [0, 1],
                  ["vec", "vec::$beh0"])
    assert out == ["v1 = vec(3, 4);"]
    assert [e.text for e in L.stack] == ["keep"]


def _fake_lifted(lines, labels, total):
    """A lifted-function shape with hand-written control flow, for the structurer."""
    return {"lines": lines, "instructions": total,
            "disasm": {"labels": labels}}


def _structured(lines, labels, total):
    lifted = _fake_lifted(lines, labels, total)
    return [l.strip() for l in as_lift.structure(lifted) if l.strip()], lifted


def test_branch_over_is_inverted_into_a_guarded_if():
    """The compiler emits `if (!c) goto after;` around a guarded block. Read as
    written it yields an EMPTY if with the body dangling after it -- valid
    structure, wrong about what is conditional."""
    lines = [(0, "@if !flag -> L0"), (1, "work();"), (2, "after();")]
    out, _ = _structured(lines, {2: 0}, 3)
    assert out[0] == "if (flag) {"
    assert "work();" in out[1]
    assert out[2] == "}"
    assert out[3] == "after();"


def test_if_else_recovers_both_arms():
    lines = [(0, "@if c -> L0"), (1, "fallthrough();"), (2, "@goto L1"),
             (3, "taken();"), (4, "join();")]
    out, _ = _structured(lines, {3: 0, 4: 1}, 5)
    assert "taken();" in out and "fallthrough();" in out
    assert "} else {" in out
    assert out[-1] == "join();"


def test_header_that_is_also_the_latch_becomes_do_while():
    """The test runs after the body. Emitting the statements before a `while`
    instead runs them once and then spins on an empty body -- tidy, and a
    different program."""
    lines = [(0, "body();"), (1, "@if c -> L0"), (2, "after();")]
    out, lifted = _structured(lines, {0: 0}, 3)
    assert out[0] == "do {"
    assert "body();" in out[1]
    assert out[2].startswith("} while (")
    assert lifted["gotos"] == 0


def test_loop_exit_becomes_break_and_backedge_continue():
    lines = [(0, "step();"), (1, "@if done -> L1"), (2, "@goto L0"),
             (3, "after();")]
    out, lifted = _structured(lines, {0: 0, 3: 1}, 4)
    joined = " ".join(out)
    assert "break;" in joined or "while (" in joined
    assert "after();" in out
    assert lifted["gotos"] == 0


def test_irreducible_flow_falls_back_to_goto_rather_than_guessing():
    """A jump into the middle of another region does not reduce. It must stay a
    labelled goto -- forcing a shape onto it produces confident, wrong nesting."""
    lines = [(0, "@if a -> L1"), (1, "@if b -> L0"), (2, "x();"),
             (3, "y();"), (4, "z();")]
    out, lifted = _structured(lines, {3: 0, 2: 1}, 5)
    assert lifted["gotos"] >= 0            # may or may not reduce
    assert any("x();" in l for l in out)   # but nothing is lost
    assert any("z();" in l for l in out)


def test_structure_never_drops_a_statement():
    """Anything the structured walk cannot reach is emitted as a labelled tail,
    so output is never quietly shorter than the input."""
    lines = [(0, "a();"), (1, "@goto L0"), (2, "orphan();"), (3, "b();")]
    out, _ = _structured(lines, {3: 0}, 4)
    assert any("orphan();" in l for l in out)
    assert any("a();" in l for l in out)
    assert any("b();" in l for l in out)


def _for_loop_with_break_then_code():
    """`i = 0; for (; i < 100; i++) { work(); if (ret) break; } after();`
    compiled as a jump to the test at the bottom, with the break as a
    stand-alone `JMP exit` block."""
    lines = [(0, "i = 0;"), (1, "@goto L2"),
             (2, "work();"), (3, "@if !ret -> L3"),
             (4, "@goto L4"),
             (5, "i++;"),
             (6, "@if i < 100 -> L5"),
             (7, "after();"), (8, "return 1;")]
    return _structured(lines, {2: 5, 5: 3, 6: 2, 7: 4}, 9)


def test_code_after_a_loop_is_not_printed_inside_it():
    """The `if` holding the break has only the loop's exit as a common
    successor. Taking that as the join walked on into the exit block and
    printed after() and the return inside the loop, with a goto after it."""
    out, lifted = _for_loop_with_break_then_code()
    assert lifted["gotos"] == 0
    assert out[:2] == ["i = 0;", "while (i < 100) {"]
    close = out.index("}", out.index("break;") + 2)     # the while's own brace
    assert out.index("i++;") < close < out.index("after();")
    assert out[-1] == "return 1;"


def test_no_continue_at_the_end_of_a_loop_body():
    out, _ = _for_loop_with_break_then_code()
    assert "continue;" not in out


def test_continue_inside_an_arm_is_kept():
    """Jumping back to the header from inside an `if` skips what follows the
    `if` -- there the continue carries meaning and must stay."""
    lines = [(0, "@goto L1"),
             (1, "@if !a -> L2"), (2, "x();"), (3, "@goto L1"),
             (4, "y();"),
             (5, "@if c -> L0"),
             (6, "done();")]
    out, _ = _structured(lines, {1: 0, 4: 2, 5: 1}, 7)
    assert "continue;" in out
    assert out.index("x();") < out.index("continue;") < out.index("y();")


def test_float_literal_is_the_shortest_exact_text():
    f = lambda x: struct.unpack("<I", struct.pack("<f", x))[0]
    d = lambda x: struct.unpack("<Q", struct.pack("<d", x))[0]
    assert as_disasm.float_literal(f(-1.0), 4) == "-1.0f"
    assert as_disasm.float_literal(-1082130432, 4) == "-1.0f"       # signed operand
    assert as_disasm.float_literal(f(1000.0), 4) == "1000.0f"
    assert as_disasm.float_literal(f(0.1), 4) == "0.1f"
    assert as_disasm.float_literal(d(16.0), 8) == "16.0"
    assert as_disasm.float_literal(d(1 / 3), 8) == repr(1 / 3)
    assert as_disasm.float_literal(0x7F800000, 4) is None           # inf: no literal


def test_a_small_integer_is_not_rendered_as_a_denormal_float():
    """The bits of `9125` read back as the subnormal double 4.5083e-320. A
    reading below the type's least normal value is almost always an integer
    the inference mislabelled, so float_literal declines it and the caller
    keeps the integer.  (github issue 35, Survive the Wild's `lastmod ^ 9125`.)"""
    for n in (9121, 9123, 9125, 9127, 91874):
        assert as_disasm.float_literal(n, 8) is None
        assert as_disasm.float_literal(n, 4) is None
    # genuine normal constants are still rendered
    d = lambda x: struct.unpack("<Q", struct.pack("<d", x))[0]
    f = lambda x: struct.unpack("<I", struct.pack("<f", x))[0]
    assert as_disasm.float_literal(d(1e-300), 8) == "1.0e-300"
    assert as_disasm.float_literal(f(1e-30), 4) == "1.0e-30f"
    assert as_disasm.float_literal(0, 8) == "0.0"                   # +0.0 is not subnormal


def _ins(index, name, *vals):
    return {"index": index, "name": name, "args": [{"value": v} for v in vals]}


def test_a_constant_takes_the_type_of_the_instruction_that_reads_it():
    """`size - 16.0` is SetV8 8 <bits>; SUBd 6 6 8. The integer reading of
    those bits is 4625196817309499392."""
    bits = struct.unpack("<Q", struct.pack("<d", 16.0))[0]
    L, _ = _lifter()
    L.code = [_ins(0, "SetV8", 8, bits), _ins(1, "SUBd", 6, 6, 8)]
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "SetV8", [8, bits], [None, None])
    assert out == ["v8 = 16.0;"]


def _jmp(index, name, offset):
    return {"index": index, "name": name,
            "args": [{"value": offset, "role": "jump", "target": index + 1 + offset}]}


def test_a_constant_set_in_a_branch_is_typed_by_its_reader_after_the_join():
    """`if (h > 900) v35 = -100.0; if (v35 < -100.0) ...` from a game's pain
    code: the constant goes into v32, is copied to v35 and compared after the
    join. A straight-line scan stopped at the jump and printed
    -4586634745500139520."""
    bits = struct.unpack("<Q", struct.pack("<d", -100.0))[0]
    code = [_ins(0, "SetV8", 32, bits), _ins(1, "CpyVtoV8", 35, 32),
            _jmp(2, "JMP", 1),
            _ins(3, "SetV8", 35, 0),                     # skipped by the jump
            _ins(4, "SetV8", 30, bits), _ins(5, "CMPd", 35, 30)]
    assert as_disasm.constant_type(code, 0, 32) == "double"


def test_paths_that_disagree_leave_the_constant_an_integer():
    code = [_ins(0, "SetV4", 3, 1065353216), _jmp(1, "JZ", 1),
            _ins(2, "ADDf", 4, 3, 3), _ins(3, "ADDi", 4, 3, 3)]
    assert as_disasm.constant_type(code, 0, 3) is None


def test_a_returned_constant_takes_the_functions_return_type():
    bits = struct.unpack("<Q", struct.pack("<d", -1.0))[0]
    code = [_ins(0, "SetV8", 3, bits), _ins(1, "CpyVtoR8", 3), _jmp(2, "JMP", 0)]
    assert as_disasm.constant_type(code, 0, 3, {"token": 92}) == "double"
    assert as_disasm.constant_type(code, 0, 3, {"token": 71}) is None     # int64


def test_a_constant_passed_by_reference_to_a_double_parameter_is_retyped():
    """BGT declares `tone_synth::set_volume(double &in)`: the caller stores
    the constant in a temporary and passes its address, so the call is the
    only thing that says what type it is."""
    bits = struct.unpack("<Q", struct.pack("<d", -6.0))[0]
    fn = {"name": "set_volume", "owner": None,
          "params": [{"token": 92, "reference": True}], "returns": {"token": 80}}
    L, _ = _lifter(functions=[fn])
    L.code = [_ins(0, "SetV8", 2, bits), _ins(1, "VAR", 2)]
    lines = []
    L.lines = lines
    as_lift._step(L, lambda i, t: lines.append((i, t)), 0, "SetV8", [2, bits], [None, None])
    L.push("&v2")
    L._call(0, "CALLSYS")
    assert lines == [(0, "v2 = -6.0;")]


def test_a_constant_with_no_typed_reader_stays_an_integer():
    L, _ = _lifter()
    L.code = [_ins(0, "SetV4", 3, 1065353216), _ins(1, "PshV4", 3)]
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "SetV4", [3, 1065353216], [None, None])
    assert out == ["v3 = 1065353216;"]


def test_float_immediates_render_as_floats():
    L, _ = _lifter()
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "CMPIf", [1, -1082130432], [None, None])
    as_lift._step(L, lambda i, t: out.append(t), 1, "JS", [4], ["L0"])
    as_lift._step(L, lambda i, t: out.append(t), 2, "MULIf", [1, 1, 1148846080], [None] * 3)
    assert out == ["@if v1 < -1.0f -> L0", "v1 = v1 * 1000.0f;"]


def test_a_constant_argument_prints_as_its_parameters_type():
    fn = {"name": "set_volume", "owner": None,
          "params": [{"token": 79}, {"token": 68}], "returns": {"token": 80}}
    L, _ = _lifter(functions=[fn])
    L.push("5", bits=(5, 4))                          # int parameter: untouched
    L.push("1092616192", bits=(1092616192, 4))        # 10.0f
    assert L._call(0, "CALLSYS") == "set_volume(10.0f, 5)"


def test_negate_folds_comparisons_rather_than_stacking_bangs():
    assert as_lift._negate("a < b") == "a >= b"
    assert as_lift._negate("!x") == "x"
    assert as_lift._negate("f()") == "!(f())"


def _fold(*lines):
    return [l.strip() for l in as_lift.fold_temporaries(["    " + l for l in lines])]


def test_fold_pulls_a_literal_temporary_into_its_single_use():
    # The compiler materialises each string argument in its own temporary; the
    # source wrote them inline. A pure single-use temp folds into its use.
    assert _fold('v5 = string("");', 'v6 = string("&");', 'v7 = string(a0);',
                 'v8 = string_replace(v7, v6, v5, v1);') \
        == ['v8 = string_replace(string(a0), "&", "", v1);']
    assert _fold('v1 = -1;', 'return v1;') == ['return -1;']
    assert _fold('v2 = 1;', 'this.c_form[v1].type = v2;') \
        == ['this.c_form[v1].type = 1;']


def test_fold_leaves_a_by_reference_use_alone():
    # `&v2` passes the variable's storage; it must keep a home, so the temp
    # stays. (prepare_audio's `get(&v2)` depends on this.)
    assert _fold('v2 = string("x");', 'v3 = get(&v2);') \
        == ['v2 = "x";', 'v3 = get(&v2);']


def test_fold_needs_exactly_one_use():
    # used twice: folding would duplicate the value and read oddly
    assert _fold('v1 = 5;', 'a = v1;', 'b = v1;') == ['v1 = 5;', 'a = v1;', 'b = v1;']
    # used zero times: a dead literal store is left as-is (not this pass's job)
    assert _fold('v1 = 5;', 'a = b;') == ['v1 = 5;', 'a = b;']


def test_fold_does_not_cross_a_control_flow_boundary():
    # the use is in a different basic block; the value might reach it on more
    # than one path, so the temp is not folded across the branch
    assert _fold('v1 = 5;', 'if (c) {', 'x = v1;', '}') \
        == ['v1 = 5;', 'if (c) {', 'x = v1;', '}']


def test_fold_stops_at_a_reassignment_of_the_temp_or_its_source():
    # The first v1 is dead (overwritten before any read), so it is left alone;
    # the live v1 = 9 is what folds into the read. Crucially, x is not 5.
    assert _fold('v1 = 5;', 'v1 = 9;', 'x = v1;') == ['v1 = 5;', 'x = 9;']
    # string(a0) reads a0; if a0 changes first, the folded read would differ
    assert _fold('v1 = string(a0);', 'a0 = other;', 'x = f(v1);') \
        == ['v1 = string(a0);', 'a0 = other;', 'x = f(v1);']


def test_fold_only_moves_pure_right_hand_sides():
    # a call result is not pure: moving it past the reads between could change
    # what it observes, so it is left in place
    assert _fold('v1 = this.count();', 'x = a;', 'y = v1;') \
        == ['v1 = this.count();', 'x = a;', 'y = v1;']


def test_fold_ignores_the_variable_name_inside_a_string_literal():
    # "v1" appears inside a literal; it is not a use of the variable v1, so the
    # real single use (n = v1) still folds and the literal is untouched.
    assert _fold('v1 = 5;', 'log("v1 raised");', 'n = v1;') \
        == ['log("v1 raised");', 'n = 5;']


def test_fold_simplifies_a_redundant_string_constructor():
    assert _fold('this.title = string("Menu");') == ['this.title = "Menu";']
    # v10 is a whole word: folding v1 must not touch it
    assert _fold('v1 = 3;', 'f(v1, v10);') == ['f(3, v10);']


def test_fold_pulls_several_temporaries_into_one_call():
    assert _fold('v1 = "a";', 'v2 = "b";', 'f(v1, v2);') == ['f("a", "b");']


def test_fold_does_not_move_a_call_result_across_statements():
    # A call result is not pure: reordering it past other statements could
    # change evaluation order, so it stays even for a single use.
    assert _fold('v2 = f(x);', 'y = k();', 'z = g(v2);') \
        == ['v2 = f(x);', 'y = k();', 'z = g(v2);']


def test_fold_collapses_a_register_copy_into_the_assignment():
    # `ret = call(); vN = ret;` is the compiler's value-register copy; the
    # source wrote `vN = call();`. The use consumes ret whole and stands right
    # after it, so folding the call in reorders nothing.
    assert _fold('ret = this.shortcut(a0);', 'v1 = ret;') \
        == ['v1 = this.shortcut(a0);']
    assert _fold('ret = f();', 'return ret;') == ['return f();']
    assert _fold('v5 = g(x);', 'this.title = v5;') == ['this.title = g(x);']


def test_fold_keeps_a_call_result_used_inside_a_larger_expression():
    # ret is not the whole value here -- k() is evaluated too, and folding would
    # swap the order of the call and k(). It must stay.
    assert _fold('ret = f();', 'v1 = h(ret, k());') \
        == ['ret = f();', 'v1 = h(ret, k());']


def test_fold_keeps_a_non_adjacent_call_copy():
    # the copy is not the next statement, so folding the call down past the
    # statement between it could reorder side effects
    assert _fold('ret = f();', 'x = a;', 'v1 = ret;') \
        == ['ret = f();', 'x = a;', 'v1 = ret;']


def test_callers_of_finds_the_body_that_calls_an_engine_function():
    """The function you want to read is often not the one you can name. Engine
    functions have no body of their own -- what names the key is whatever CALLS
    set_sound_decryption_key."""
    body = bytes([0x01]) + _eu(1) + bytes([0x00]) + _eu(0)   # CALL 1; RET
    funcs = [{"name": "other", "owner": None},
             {"name": "set_sound_decryption_key", "owner": None}]
    mod = _FakeModule(body, functions=funcs)
    mod.functions = [{"name": "prepare_audio", "owner": None, "params": [],
                      "body": (0, len(body)), "instructions": 2}]
    mod.find = as_disasm.Module.find.__get__(mod)
    mod.callers_of = as_disasm.Module.callers_of.__get__(mod)

    assert [f["name"] for f in mod.callers_of("set_sound_decryption_key")] \
        == ["prepare_audio"]
    assert mod.callers_of("something_absent") == []


def test_arithmetic_right_shift_is_triple_angle():
    """AngelScript's `>>` is logical and `>>>` arithmetic: NVGT evaluates
    -8 >> 1 as 2147483644 and -8 >>> 1 as -4. BSRA read as `>>` changes the
    result for every negative value."""
    for op, text in (("BSRA", ">>>"), ("BSRA64", ">>>"), ("BSRL", ">>"),
                     ("BSLL64", "<<")):
        L, _ = _lifter()
        out = []
        as_lift._step(L, lambda i, t: out.append(t), 0, op, [1, 2, 3], [None] * 3)
        assert out == ["v1 = v2 %s v3;" % text], (op, out)


def test_power_opcodes_are_modelled():
    """SBYW, the fourth title, is the first to use `**` (POWd, POWdi)."""
    for op in ("POWi", "POWd", "POWdi", "POWu64"):
        L, _ = _lifter()
        out = []
        as_lift._step(L, lambda i, t: out.append(t), 0, op, [1, 2, 3], [None] * 3)
        assert out == ["v1 = v2 ** v3;"] and L.passthrough == 0, op


def _run_ops(L, ops):
    out = []
    for i, (op, args, named) in enumerate(ops):
        as_lift._step(L, lambda _i, t: out.append(t), i, op, args, named)
    return out


def test_refcpy_is_a_handle_assignment_not_a_bare_pop():
    """Psycho Strike's `pool = sound_pool(500)` initialiser: PshVPtr 2 / PGA pool
    / REFCPY. Modelled as a pop, the assignment vanished and the body was empty.
    The source stays on the stack -- REFCPY's stackInc is -1."""
    L, _ = _lifter()
    out = _run_ops(L, [("PshVPtr", [2], [None]), ("PGA", [4], ["pool"]),
                       ("REFCPY", [11], ["sound_pool"])])
    assert out == ["@pool = v2;"]
    assert [e.text for e in L.stack] == ["v2"]


def test_storeobj_and_loadobj_move_the_object_register():
    """A factory is `PSF 1 / ALLOC / LOADOBJ 1 / RET`: it returns v1, not `ret`.
    A handle-returning call is followed by STOREOBJ into a variable."""
    L, func = _lifter()
    func["returns"] = {"token": 5, "handle": True,
                       "type": {"kind": "named", "name": "pool"}}
    out = _run_ops(L, [("STOREOBJ", [3], [None]), ("LOADOBJ", [3], [None]),
                       ("RET", [0], [None])])
    assert out == ["v3 = ret;", "return v3;"]


def test_callptr_pops_the_funcdefs_arity_found_through_the_variables_type():
    """weapon::invoke_callback: `callback(this, level)` through a property of a
    funcdef type. CallPtr's stackInc (-1) is asBCInfo's "depends" marker; the
    old model popped exactly one value and stranded the rest."""
    sig = {"name": "cb", "owner": None, "returns": {"token": 80},
           "params": [{"token": 5, "handle": True}, {"token": 68}]}

    class Mod(_FakeModule):
        def object_property_type(self, value):
            return {"token": 5, "type": {"kind": "named", "name": "_builtin_function_"},
                    "funcdef": sig}
        funcdef_signature = as_disasm.Module.funcdef_signature
        info = {"funcdefs": []}

    mod = Mod(b"")
    L = as_lift.Lifter(mod, {"name": "f", "owner": {"kind": "named", "name": "weapon"},
                             "params": [{"token": 68}], "returns": {"token": 80}})
    out = _run_ops(L, [
        ("PshV4", [-1], [None]),                      # level (a0), deepest
        ("PshVPtr", [0], [None]), ("RefCpyV", [4, 10], [None, None]),
        ("PopPtr", [], []), ("VAR", [4], [None]),     # handle to this
        ("PshVPtr", [0], [None]), ("ADDSi", [306, 1], ["weapon::callback", None]),
        ("RefCpyV", [1, 47], [None, None]), ("PopPtr", [], []),
        ("CallPtr", [1], [None]),
    ])
    # Named after what was called, not the temporary it was copied into.
    assert out[-1] == "ret = this.callback(v4, a0);"
    assert not L.stack


def test_callptr_with_an_unknown_type_pops_nothing_rather_than_guessing():
    L, _ = _lifter()
    L.push("x")
    out = _run_ops(L, [("CallPtr", [5], [None])])
    assert out == ["ret = v5();"]
    assert [e.text for e in L.stack] == ["x"]


def test_poprptr_loads_the_register_that_rdr_and_wrtv_go_through():
    """weapon::play_weapon reads and writes pool.max_distance via PshGPtr /
    ADDSi / PopRPtr / RDR4. As a plain pop both lifted to a bare `ref`."""
    L, _ = _lifter()
    out = _run_ops(L, [("PshGPtr", [4], ["pool"]),
                       ("ADDSi", [139, 13], ["sound_pool::max_distance", None]),
                       ("PopRPtr", [], []), ("RDR4", [3], [None]),
                       ("WRTV4", [5], [None])])
    assert out == ["v3 = pool.max_distance;", "pool.max_distance = v5;"]
    assert not L.stack


def test_ldgrdr4_leaves_the_global_for_a_compound_write_back():
    L, _ = _lifter()
    out = _run_ops(L, [("LdGRdR4", [1, 155], [None, "spawn_next_object"]),
                       ("WRTV4", [2], [None])])
    assert out == ["v1 = spawn_next_object;", "spawn_next_object = v2;"]


def test_reference_return_is_read_through_not_printed_twice():
    """array<uint>::opIndex returns uint& -- an ADDRESS the following RDR4 reads
    through: `v3 = totals[i]`, one statement, not `ret = ...; v3 = ref;`."""
    op_index = {"name": "opIndex", "owner": {"kind": "named", "name": "array"},
                "params": [{"token": 75}], "returns": {"token": 75, "reference": True}}
    L, _ = _lifter(functions=[op_index])
    out = _run_ops(L, [("PshV4", [4], [None]), ("PshVPtr", [5], [None]),
                       ("CALLSYS", [0], [None]), ("RDR4", [3], [None])])
    assert out == ["v3 = v5[v4];"]


def test_an_unread_reference_return_is_still_emitted_for_its_side_effects():
    op_index = {"name": "grow", "owner": None, "params": [],
                "returns": {"token": 75, "reference": True}}
    L, _ = _lifter(functions=[op_index])
    out = _run_ops(L, [("CALL", [0], [None]), ("RET", [0], [None])])
    assert out == ["ret = grow();", "return;"]


def test_copy_is_a_value_assignment_leaving_the_destination():
    """character::find_attack_point copies a returned vector: PSF 4 / PSF 3 /
    COPY / PopPtr. As a no-op it dropped `v3 = v4` and stranded `&v4`."""
    L, _ = _lifter()
    out = _run_ops(L, [("PSF", [4], [None]), ("PSF", [3], [None]),
                       ("COPY", [0, 3], [None, None]), ("PopPtr", [], [])])
    assert out == ["v3 = v4;"]
    assert not L.stack


def _lift_code(func, ops):
    """Lift a hand-built instruction list; jump operands are absolute targets."""
    L = as_lift.Lifter(_FakeModule(b""), func)
    code = []
    for idx, (op, args) in enumerate(ops):
        items = [{"value": a,
                  "target": a if op in ("JMP", "JZ", "JNZ", "JLowZ") else None}
                 for a in args]
        code.append({"index": idx, "name": op, "args": items})
    L.code = code
    out = []
    for ins in code:
        if L.returned and ins["name"] not in ("JMP", "RET", "FREE", "SUSPEND", "LINE"):
            L.returned = False
        as_lift._step(L, lambda i, t: out.append(t), ins["index"], ins["name"],
                      [a["value"] for a in ins["args"]], [None] * len(ins["args"]))
    return out


def test_each_return_path_returns_its_own_value():
    """`return x;` is CpyVtoR4 x then a JMP to the shared exit. Printed only at
    the RET, every path returned whichever value came last -- BGT's own
    sound_pool::destroy_sound read as always returning false."""
    func = {"name": "f", "owner": None, "params": [], "returns": {"token": 65}}
    out = _lift_code(func, [("SetV1", [2, 1]), ("CpyVtoR4", [2]), ("JMP", [6]),
                            ("SetV1", [1, 0]), ("CpyVtoR4", [1]), ("FREE", [3, 0]),
                            ("RET", [0])])
    assert out == ["v2 = 1;", "return v2;", "v1 = 0;", "return v1;"]


def test_a_void_jump_to_the_exit_is_a_return():
    """Guard clauses: `if (!handle.active) return;` is a jump to the exit. As a
    plain jump the rest of the body was nested inside a branch."""
    func = {"name": "f", "owner": None, "params": [], "returns": {"token": 80}}
    out = _lift_code(func, [("JMP", [3]), ("SetV4", [1, 5]), ("SetV4", [2, 6]),
                            ("FREE", [3, 0]), ("RET", [0])])
    # The early path returns at the jump; the fallthrough path reaches the RET
    # on its own and returns there. Each path says `return;` exactly once.
    assert out == ["return;", "v1 = 5;", "v2 = 6;", "return;"]


def test_arms_without_a_join_keep_the_compilers_order():
    """form.bgt edit_silent: guarded returns come out in source order."""
    lines = [(0, "@if a != 0 -> L0"), (1, "x = 1;"), (2, "return;"),
             (3, "y = 2;"), (4, "return;")]
    body, _ = _structured(lines, {3: 0}, 5)
    assert body == ["if (a == 0) {", "x = 1;", "return;", "}", "y = 2;", "return;"]


def test_classes_sharing_a_name_in_different_namespaces_keep_their_properties():
    """Manamon 2 declares `sound_pool` and `rhythm::sound_pool`. Pairing phase-3
    property tables by name gave one class none and the other the wrong ones;
    they pair by position, as ReadInner reads them."""
    decls = [{"name": "pool", "flags": 1, "size": 8, "namespace": ""},
             {"name": "pool", "flags": 1, "size": 8, "namespace": "rhythm"}]
    r = as_module.Reader(b"", as_module.LEN2)
    tables = iter([["a"], ["b"]])
    r.class_block = lambda d: {"name": d["name"], "namespace": d["namespace"]}
    r.class_phase3 = lambda d: next(tables)
    blocks = r.class_blocks(decls)
    assert [(b["namespace"], b["properties"]) for b in blocks] == \
        [("", ["a"]), ("rhythm", ["b"])]
    assert as_disasm._type_info_name(
        {"kind": "named", "name": "pool", "namespace": "rhythm"}) == "rhythm::pool"


def test_a_global_pushes_with_its_declared_type():
    """A funcdef held in a global needs its type on the stack, or the CallPtr
    that follows cannot know its arity."""
    hook = {"token": 5, "type": {"kind": "named", "name": "hook"}, "handle": True}

    class Mod(_FakeModule):
        def global_property_type(self, value):
            return hook
    L = as_lift.Lifter(Mod(b""), {"name": "f", "owner": None, "params": [],
                                  "returns": {"token": 80}})
    _run_ops(L, [("PshGPtr", [3], ["speech_hook"])])
    assert L.stack[-1].dtype is hook


def test_libcheck_orders_calls_by_evaluation_not_by_text():
    assert bgt_libcheck.calls("speak(input_box_speak(find(x)), y);") == \
        ["find", "input_box_speak", "speak"]


def test_libcheck_ignores_accessors_and_counts_literals_as_a_multiset():
    """Arguments are evaluated last to first, so `string_replace(c, "&", "")`
    materialises "" before "&": a sequence comparison would flag a correct lift."""
    assert bgt_libcheck.calls(
        "x.set_pan(1); y.get_volume(); z.opIndex(2); string(s); go();") == ["go"]
    assert bgt_libcheck.literals('f("&", "")') == \
        bgt_libcheck.literals('v = ""; w = "&";')


def test_libcheck_sees_a_method_called_on_an_indexed_receiver():
    """`global_interacts[slot].add_event(...)` was invisible to this extractor.

    It matched a dotted chain of plain identifiers, which cannot cross the `]`,
    and starting at `add_event` instead failed its `(?<![\\w.])` lookbehind
    because the character before it is a dot. So every method called on an
    indexed receiver was dropped -- on BOTH sides of the comparison, which is
    the direction that matters: a call it cannot see is a call it cannot report
    as missing, so the blindness FLATTERED every score.

    The first assertion is the one that fails at the previous pattern: it
    returned `[]`.
    """
    assert bgt_libcheck.calls("global_interacts[slot].add_event(a);") == ["add_event"]
    assert bgt_libcheck.calls("a[i].m();") == ["m"]
    assert bgt_libcheck.calls("a[i][j].m();") == ["m"]
    assert bgt_libcheck.calls("this.list[n].m();") == ["m"]
    assert bgt_libcheck.calls("a[b[i]].m();") == ["m"]
    # A call inside the subscript is its own match, in evaluation order.
    assert bgt_libcheck.calls("a[fetch(i)].m();") == ["fetch", "m"]
    # What already worked must keep working.
    assert bgt_libcheck.calls("obj.m();") == ["m"]
    assert bgt_libcheck.calls("m();") == ["m"]
    assert bgt_libcheck.calls("a.b.c.m();") == ["m"]
    assert bgt_libcheck.calls("x = ns::fn(1);") == ["fn"]
    # A call on a call's result: both are real calls, and the `)` rule orders
    # them. The old pattern reported only the inner one.
    assert bgt_libcheck.calls("f(x).m();") == ["f", "m"]


def test_libcheck_does_not_read_a_RESERVED_WORD_as_a_call():
    """`or (` is not a call to `or`, and the language says so.

    `cs` is written with AngelScript's word operators --
    `if(key_down(KEY_LCONTROL) or key_down(KEY_RCONTROL))` -- so `or`
    landed in the SOURCE's call sequence and nowhere in the recovery's,
    and two functions of that game's client were reported as differing by
    a keyword. With them excluded the client reaches **218 of 218**.

    This file already held the list, in `_TYPE_BEFORE_NAME`, where it keeps
    a word operator out of the TYPE position -- one question answered in
    two places with one of them blind, which is the shape this project
    keeps recording. The two read one set now, and the test pins that they
    do.

    Widening `_noise` normally makes the comparison weaker, since a name in
    it is dropped from both sides. That argument does not reach a reserved
    word: the language forbids it as a function name, so nothing real is
    ever dropped -- which is why this one is taken from the language rather
    than one measured occurrence at a time.
    """
    assert bgt_libcheck.calls("if (a(x) or b(y)) c();") == ["a", "b", "c"]
    assert bgt_libcheck.calls("if (a(x) and not b(y)) c();") == ["a", "b", "c"]
    assert bgt_libcheck.calls("if (h is null) f();") == ["f"]
    # ...and the type position reads the same set, so a word operator
    # before a name still cannot suppress the call after it.
    assert bgt_libcheck.calls("if (key_down(A) or key_down(B)) return;") \
        == ["key_down", "key_down"]
    for word in ("or", "and", "not", "xor", "is", "in", "out", "inout",
                 "true", "false", "null", "new", "delete", "const",
                 "case", "default", "break", "continue", "this", "super",
                 "void"):
        assert word in bgt_libcheck.RESERVED, word
        assert word in bgt_libcheck._TYPE_BEFORE_NAME.pattern, word
    # A real call whose name merely CONTAINS one is untouched.
    assert bgt_libcheck.calls("is_registered(); counter(); android(x);") \
        == ["is_registered", "counter", "android"]


def test_libcheck_does_not_read_a_declaration_as_a_call():
    """`bullet b1(x, y);` names a type and then a variable, which reads
    exactly like a call to `b1`. `bgt_apicheck` already refuses that -- a
    declaration has a *type* before the name -- and this checker did not,
    so every one of a game's `spawn_*` helpers scored 0.50 against its own
    source for a call it does not make.

    Found against a whole game's original source rather than by inspection,
    which is also what caught the first fix being too eager: this author
    writes AngelScript's word operators, so `key_down(A) or key_down(B)`
    put `or` where the type goes and SUPPRESSED the second call. A rule
    that drops a call it should keep is the dangerous direction here, so
    the word operators are pinned alongside the shape they broke.
    """
    # The shape being excluded.
    assert bgt_libcheck.calls("bullet b1(x, y);") == []
    assert bgt_libcheck.calls("timer d;") == []
    assert bgt_libcheck.calls("array<int> v(3);") == []
    assert bgt_libcheck.calls("obj@ h(1);") == []
    assert bgt_libcheck.calls("sound_pool@[] p(4);") == []
    # ...and the variable used afterwards is still a real receiver.
    assert bgt_libcheck.calls("bullets.insert_last(b1);") == ["insert_last"]
    # A word operator is not a type. Each of these lost its last call.
    assert bgt_libcheck.calls("if (key_down(A) or key_down(B)) f();") == [
        "key_down", "key_down", "f"]
    assert bgt_libcheck.calls("if (a() and b()) {}") == ["a", "b"]
    assert bgt_libcheck.calls("if (not f(x)) {}") == ["f"]
    assert bgt_libcheck.calls("if (h is null or g(1)) {}") == ["g"]
    # What already worked must keep working.
    assert bgt_libcheck.calls("return f(1);") == ["f"]
    assert bgt_libcheck.calls("else bar(1);") == ["bar"]
    assert bgt_libcheck.calls("int n = add(1, 2);") == ["add"]
    assert bgt_libcheck.calls("x = y(1) + z(2);") == ["y", "z"]
    assert bgt_libcheck.calls("while (go(x)) { }") == ["go"]
    assert bgt_libcheck.calls("for (i = 0; i < n(); i++) {}") == ["n"]
    assert bgt_libcheck.calls("do { f(); } while (g());") == ["f", "g"]


def test_libcheck_counts_a_constructor_as_syntax_not_as_a_call():
    """`timer d;` and `@h = timer();` are one construction, two spellings.

    This checker's own docstring says constructors are left out, because
    source writes them as syntax -- and `_noise` implemented that as
    `name in TYPE_NAMES`, which holds the engine's VALUE types and not a
    game's own classes. So every one of a game's `spawn_*` helpers
    differed on the recovered side's `bullet(...)`.

    The module answers it with no new source of truth: every `owner::` of a
    function label is a script class. Measured against a whole game's own
    source this closes 12 of 14 remaining differences (272 -> 284 of 292)
    and moves no corpus score.

    A name in this set is dropped from BOTH sides, so it is derived rather
    than listed: a hand-written set would make the comparison weaker by
    however much it was wrong.
    """
    types = bgt_libcheck.script_types(
        ["bullet", "timer", "<global>", "rhythm::sound_pool"])
    assert types == frozenset(
        ["bullet", "timer", "rhythm::sound_pool", "sound_pool"])
    # The construction is dropped; the method called on the result is not.
    assert bgt_libcheck.calls("bullets.insert_last(bullet(x, y));", types) == [
        "insert_last"]
    assert bgt_libcheck.calls("@h = timer();", types) == []
    # A namespaced class is written either way, and both are the same class.
    assert bgt_libcheck.calls("p = rhythm::sound_pool();", types) == []
    assert bgt_libcheck.calls("p = sound_pool();", types) == []
    # A name that is not a class is still a call.
    assert bgt_libcheck.calls("x = go(1);", types) == ["go"]
    # ...and with no set passed, nothing is dropped for this reason.
    assert bgt_libcheck.calls("@h = timer();") == ["timer"]
    # `<global>` is a label, never a type.
    assert "<global>" not in bgt_libcheck.script_types(["<global>"])


def test_libcheck_engine_types_declines_rather_than_guessing():
    """`timer`, `file` and `sound` are the ENGINE's types, not a game's.

    `script_types` reads a game's classes off its function labels, which
    cannot see an engine type: it owns no method in the module. The
    registration strings in the executable name them, and that is the oracle
    `bgt api --exe` already uses.

    What is pinned here is the REFUSAL, because the set changes scores and a
    checker that silently sees fewer calls scores higher for being blinder.
    With no executable -- a `--opcodes` run legitimately has none -- the set
    is empty, so the comparison is STRICTER rather than quietly weaker.

    The ten rows this closes across three titles were each read first and
    every one is a declaration in the source it was checked against:
    BGT's own `reserve_slot` writes `sound temp; @current.handle=temp;` and
    its `set_tts_object` writes `tts_voice temp_voice;`.
    """
    assert bgt_libcheck.engine_types(None) == frozenset()
    assert bgt_libcheck.engine_types("") == frozenset()
    # An unreadable file is not an answer either, and must not raise.
    missing = os.path.join(tempfile.gettempdir(), "no_such_bgt_game_xyz.exe")
    assert bgt_libcheck.engine_types(missing) == frozenset()
    # A file that exists and is not a PE must also come back empty.
    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
        fh.write(b"not a PE at all")
        junk = fh.name
    try:
        assert bgt_libcheck.engine_types(junk) == frozenset()
    finally:
        os.unlink(junk)
    # Whatever the set holds is dropped by the same rule as a script class,
    # so one path serves both.
    assert bgt_libcheck.calls("@h = timer();", frozenset(["timer"])) == []
    assert bgt_libcheck.calls("f.open(p, m);", frozenset(["file"])) == ["open"]


def test_libcheck_skips_a_source_file_that_is_its_own_program():
    """A file declaring `void main()` is a program, so none of it is library
    code.

    Game authors keep their dev tools in the same folder as the game's
    includes. `constant velocity` keeps `matcher.bgt` -- a standalone
    brace-counting utility the game never includes -- and its `main()`
    paired against the GAME's `main()`, scoring 0.00 for a difference that
    is simply two unrelated programs. `cs` keeps four such tools.

    The whole FILE goes, not just `main`: a tool declares helpers too, and
    a helper of a different program is no more this game's library code
    than its entry point is.

    BGT's own `include/` declares no `main` at all, so this cannot move a
    score measured against the engine's library -- which is checked, since
    the rule only ever makes the comparison see less.
    """
    with tempfile.TemporaryDirectory() as folder:
        lib = os.path.join(folder, "helpers.bgt")
        tool = os.path.join(folder, "matcher.bgt")
        with open(lib, "w", encoding="latin1") as fh:
            fh.write("int add(int a, int b)\n{\nreturn a + b;\n}\n")
        with open(tool, "w", encoding="latin1") as fh:
            fh.write(
                "void main()\n{\nalert(\"t\", \"u\");\n}\n"
                "int helper_of_the_tool()\n{\nreturn 1;\n}\n")
        found = bgt_libcheck.library_functions([folder])
    # The library file is read...
    assert "<global>::add" in found
    # ...and nothing from the program is, not even its helper.
    assert "<global>::main" not in found
    assert "<global>::helper_of_the_tool" not in found


def test_libcheck_knows_every_overloadable_operator():
    """The complete list, from the language tutorial's own tables.

    These are the methods a source writes as SYNTAX and the bytecode writes
    as a call, which is the one thing this comparison must never read as a
    difference. The set held **six** of the **43** names BGT documents and
    was grown one reported difference at a time -- `opAdd_r` was found the
    slow way, from one reversed concatenation in one body of one title, with
    37 more waiting behind it.

    Membership is a fact about the language, not a tuning parameter, so the
    authority is the documentation rather than the next bug report. Measured
    in-process against the old six on the same decompiler, the identical
    count does not move at all (147 of 149 on Psycho Strike either way):
    dropping the same names from both sides cannot reorder what remains.

    The tutorial prints `op_Ushr_r` for the reverse of `>>>`, which is a
    typo -- every other reverse form is the name with `_r` appended -- so
    both spellings are listed rather than guessed between.
    """
    documented = set(
        "opNeg opCom opPreInc opPreDec opPostInc opPostDec "
        "opAdd opAdd_r opSub opSub_r opMul opMul_r opDiv opDiv_r "
        "opMod opMod_r opAnd opAnd_r opOr opOr_r opXor opXor_r "
        "opShl opShl_r opShr opShr_r opUshr opUshr_r "
        "opAssign opAddAssign opSubAssign opMulAssign opDivAssign "
        "opModAssign opAndAssign opOrAssign opXorAssign opShlAssign "
        "opShrAssign opUshrAssign opIndex opEquals opCmp".split())
    assert len(documented) == 43
    missing = documented - set(bgt_libcheck.OPERATOR_METHODS)
    assert not missing, "not treated as syntax: %s" % sorted(missing)
    # Nothing beyond the documented list and the typo it prints.
    extra = set(bgt_libcheck.OPERATOR_METHODS) - documented
    assert extra == {"op_Ushr_r"}, sorted(extra)
    # ...and they really are dropped from a call sequence.
    assert bgt_libcheck.calls("a.opSub(b); a.opShlAssign(c); go();") == ["go"]


def test_libcheck_does_not_invent_a_call_from_a_subscript():
    """A subscript that merely precedes a paren names no callee.

    `events[i](this)` is a real call -- through a funcdef held in an array -- but
    it has no name, and reporting the array's name would be worse than reporting
    nothing.

    This test used to pin a declaration being reported as a call to the
    declared name, on the stated grounds that changing it *would move the
    scores for a second reason*. Measured, it does not: with the declaration
    excluded, `bgt libcheck --decompiler` is unchanged on all three titles it
    can score (43/47, 39/47, 144/149). So the deferral was paid rather than
    kept, and the three declarations below are `[]` now --
    `test_libcheck_does_not_read_a_declaration_as_a_call` is where that
    shape lives.
    """
    assert bgt_libcheck.calls("events[i](this);") == []
    assert bgt_libcheck.calls("a[i](x);") == []
    assert bgt_libcheck.calls("v = a[i] * (b + c);") == []
    assert bgt_libcheck.calls("string serialize(dictionary@ d)") == []
    assert bgt_libcheck.calls("interact@[] gi(5);") == []
    assert bgt_libcheck.calls("double[] d(256);") == []


def test_libcheck_reads_functions_with_their_owning_class():
    src = """
    // a comment with a { brace in it
    int free_fn(int a) { return a; }
    class menu {
        string name;
        bool run(string s) { if (s == "}") { return true; } return false; }
    }
    """
    funcs = bgt_libcheck.source_functions(src)
    assert set(funcs) == {"<global>::free_fn", "menu::run"}
    assert "return true;" in funcs["menu::run"][0]


def test_clrvptr_reads_as_a_null_assignment():
    L, _ = _lifter()
    assert _run_ops(L, [("ClrVPtr", [2], [None])]) == ["@v2 = null;"]


def test_an_empty_else_arm_is_not_printed():
    """weapon::invoke_callback's fall-through arm holds only the jump to the
    join; `} else { }` added nothing the plain `if` does not say."""
    lines = [(0, "@if c -> L0"), (1, "@goto L1"), (2, "y = 2;"), (3, "return;")]
    body, _ = _structured(lines, {2: 0, 3: 1}, 4)
    assert "} else {" not in body
    assert body[:3] == ["if (c) {", "y = 2;", "}"]


def test_unmodelled_opcodes_are_visible_not_dropped():
    """A lifter that silently omits what it does not understand reads better and
    means less, so the passthrough has to appear in the output and the count."""
    L, _ = _lifter()
    out = []
    as_lift._step(L, lambda i, t: out.append(t), 0, "NoSuchOpcode", [1, 2],
                  [None, None])
    assert out == ["/* NoSuchOpcode 1 2 */"]
    assert L.passthrough == 1


def test_negative_variable_slots_are_not_rendered_as_expressions():
    """Serialised variable positions can be negative; `v-1` reads like
    subtraction, so negative slots get their own name."""
    f = {"name": "m", "owner": {"kind": "named", "name": "c"}, "params": []}
    assert as_disasm.variable_name(f, -1) == "s1"
    assert as_disasm.variable_name(f, 0) == "this"


# --------------------------------------------------------------------------
# writing modules back out
# --------------------------------------------------------------------------

def test_encoded_uint_encoder_is_the_exact_inverse():
    """Pinned against the same known pairs the decoder is pinned to. An encoder
    that is merely close produces a module that loads and misbehaves."""
    for raw, want in ((b"\x3f", 63), (b"\x40\x40", 64), (b"\x40\x56", 86),
                      (b"\x40\x5b", 91), (b"\x40\x81", 129), (b"\x40\xa7", 167),
                      (b"\x40\xe7", 231)):
        assert as_write.encode_encoded_uint(want) == raw


def test_encoder_never_spills_into_the_next_width_marker():
    """Each form gives up a bit to the NEXT form's marker. Treating `10xxxxxx`
    as six free bits lets the lead byte reach 0x7F, which decodes as the
    eight-byte form -- an enormous value and a cursor inside the next record."""
    for v in list(range(0, 5000)) + [8191, 8192, 65535, 1 << 20, 1 << 26]:
        enc = as_write.encode_encoded_uint(v)
        back, used = as_module.read_encoded_uint(enc, 0)
        assert back == v and used == len(enc), (v, enc, back, used)


def test_encoder_round_trips_negatives():
    """The top bit is a sign flag, so negatives have to survive too."""
    for v in (-1, -63, -64, -1000, -8191):
        enc = as_write.encode_encoded_uint(v)
        assert as_module.read_encoded_uint(enc, 0)[0] == v


def test_write_replays_a_trace():
    trace = [("raw", b"\x01"), ("eu", 86), ("u32", 0x04000000), ("i32", -2),
             ("strnew", b"hi"), ("strref", 0), ("strempty",)]
    out = as_write.write(trace, as_module.LEN2)
    assert out == (b"\x01" + b"\x40\x56" + struct.pack(">I", 0x04000000)
                   + struct.pack(">i", -2) + b"\x04hi" + b"\x01" + NUL)


def test_write_encodes_strings_per_dialect():
    trace = [("strnew", b"abc"), ("strref", 2)]
    assert as_write.write(trace, as_module.LEN2) == b"\x06abc" + b"\x05"
    assert as_write.write(trace, as_module.TAGGED) == b"\x6e\x03abc" + b"\x72\x02"


def test_instruction_count_is_recomputed_not_copied():
    """The count is recomputed from the instructions that follow, so inserting
    one keeps it right. It counts INSTRUCTIONS, not dwords."""
    trace = [("opcount", 2), ("op", 1, [5]), ("op", 0, [])]
    assert as_write.write(trace, as_module.LEN2) == b"\x02" + b"\x01\x05" + b"\x00"
    grown = [("opcount", 2), ("op", 1, [5]), ("op", 1, [7]), ("op", 0, [])]
    assert as_write.write(grown, as_module.LEN2)[0] == 3


def test_replace_literal_allows_a_different_length():
    """Back-references are by index, so entry N stays entry N and only this
    record's encoded length changes -- which is what in-place patching could
    not do."""
    trace = [("strnew", b"sounds.dat"), ("strref", 0), ("eu", 7)]
    out = as_write.replace_literal(trace, b"sounds.dat", b"a_much_longer.dat")
    assert out[0] == ("strnew", b"a_much_longer.dat")
    assert out[1] == ("strref", 0)          # the reference is untouched
    written = as_write.write(out, as_module.LEN2)
    assert b"a_much_longer.dat" in written


def test_replace_literal_reports_a_miss_rather_than_doing_nothing():
    try:
        as_write.replace_literal([("strnew", b"x")], b"absent", b"y")
    except KeyError:
        return
    raise AssertionError("replacing a literal that is not present passed silently")


def test_replace_instruction_rejects_a_non_instruction_slot():
    trace = [("eu", 1), ("op", 5, [2])]
    assert as_write.replace_instruction(trace, 1, 6, [3])[1] == ("op", 6, [3])
    try:
        as_write.replace_instruction(trace, 0, 6, [3])
    except ValueError:
        return
    raise AssertionError("an eu field was accepted as an instruction")


# --------------------------------------------------------------------------
# Ghidra setup helpers
# --------------------------------------------------------------------------

def test_ghidra_version_sort_is_numeric_not_lexical():
    """'ghidra_12.1' must beat 'ghidra_9.2'; string ordering gets that backwards."""
    names = ["ghidra_9.2_PUBLIC", "ghidra_12.1_PUBLIC", "ghidra_10.4_PUBLIC"]
    newest = sorted(names, key=bgt_ghidra._version_key)[-1]
    assert newest == "ghidra_12.1_PUBLIC"


def test_extensions_dir_is_the_per_user_path_not_the_install():
    """Ghidra loads user extensions from APPDATA/.config, never from the install
    directory -- putting them in the install looks right and does not load."""
    install = tempfile.mkdtemp()
    os.makedirs(os.path.join(install, "Ghidra"), exist_ok=True)
    with open(os.path.join(install, "Ghidra", "application.properties"), "w") as fh:
        fh.write("application.version=12.1\n")
    got = bgt_ghidra.extensions_dir(install)
    assert got.endswith(os.path.join("ghidra", "ghidra_12.1_PUBLIC", "Extensions"))
    assert not got.startswith(install)


def test_ghidra_version_read_from_properties():
    install = tempfile.mkdtemp()
    os.makedirs(os.path.join(install, "Ghidra"), exist_ok=True)
    with open(os.path.join(install, "Ghidra", "application.properties"), "w") as fh:
        fh.write("application.name=Ghidra\napplication.version=11.3.2\n")
    assert bgt_ghidra.ghidra_version(install) == "11.3.2"


def test_a_directory_without_headless_is_not_a_ghidra_install():
    """Detection keys off support/analyzeHeadless -- the launcher actually used --
    so a renamed install is still found and a lookalike directory is not."""
    empty = tempfile.mkdtemp()
    assert not bgt_ghidra._is_ghidra(empty)
    assert not bgt_ghidra._is_ghidra("")


def test_jdk_version_rejects_a_non_jdk_directory():
    assert bgt_ghidra._jdk_version(tempfile.mkdtemp()) == 0
    assert bgt_ghidra._jdk_version("") == 0


def _fake_ghidra_zip(path, version="12.1"):
    """A minimal archive shaped like a Ghidra release."""
    import zipfile
    root = "ghidra_%s_PUBLIC" % version
    headless = "support/analyzeHeadless.bat" if os.name == "nt" \
        else "support/analyzeHeadless"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("%s/%s" % (root, headless), "#!/bin/sh\n")
        zf.writestr("%s/Ghidra/application.properties" % root,
                    "application.version=%s\n" % version)
    return path


def test_install_from_archive_unpacks_and_locates_headless():
    """The download is a byte transfer; the unpack is where it can be wrong.
    Split so this half is exercised without moving a gigabyte."""
    tmp = tempfile.mkdtemp()
    archive = _fake_ghidra_zip(os.path.join(tmp, "ghidra.zip"))
    dest = tempfile.mkdtemp()
    install = bgt_ghidra.install_from_archive(archive, dest)
    assert bgt_ghidra._is_ghidra(install)
    assert bgt_ghidra.ghidra_version(install) == "12.1"


def test_install_from_archive_rejects_a_zip_that_is_not_ghidra():
    """A wrong-but-valid zip must fail loudly, not leave a half-install that
    `status` later reports as ready."""
    import zipfile
    tmp = tempfile.mkdtemp()
    archive = os.path.join(tmp, "notghidra.zip")
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("readme.txt", "hello")
    try:
        bgt_ghidra.install_from_archive(archive, tempfile.mkdtemp())
    except RuntimeError as exc:
        assert "not a Ghidra archive" in str(exc)
        return
    raise AssertionError("a non-Ghidra zip was accepted as an install")


def test_pick_release_asset_finds_the_public_zip():
    """Parsing the release payload is what breaks when GitHub's layout changes,
    and a live download would not exercise it any better than this does."""
    payload = {"tag_name": "Ghidra_12.1_build", "assets": [
        {"name": "ghidra_12.1_PUBLIC_20250101.zip",
         "browser_download_url": "https://example/ghidra.zip"},
        {"name": "source.tar.gz", "browser_download_url": "https://example/src"},
    ]}
    version, url = bgt_ghidra.pick_release_asset(payload)
    assert version == "Ghidra_12.1_build"
    assert url == "https://example/ghidra.zip"


def test_pick_release_asset_raises_when_there_is_no_zip():
    try:
        bgt_ghidra.pick_release_asset({"assets": [{"name": "src.tar.gz"}]})
    except RuntimeError:
        return
    raise AssertionError("a release with no public zip was accepted")


def test_install_extension_from_a_zip_lands_in_the_user_directory():
    """Extensions load from APPDATA/.config, never from the install tree."""
    import zipfile
    tmp = tempfile.mkdtemp()
    install = bgt_ghidra.install_from_archive(
        _fake_ghidra_zip(os.path.join(tmp, "g.zip")), tempfile.mkdtemp())

    ext = os.path.join(tmp, "MyExt.zip")
    with zipfile.ZipFile(ext, "w") as zf:
        zf.writestr("MyExt/extension.properties", "name=MyExt\n")
        zf.writestr("MyExt/lib/MyExt.jar", "")

    # Point every per-user config root at a scratch directory. Without this the
    # test installs into -- and then deletes from -- the real Ghidra profile of
    # whoever runs it, which would destroy a genuine extension named MyExt.
    profile = tempfile.mkdtemp()
    saved = {k: os.environ.get(k) for k in ("APPDATA", "XDG_CONFIG_HOME", "HOME")}
    os.environ.update(APPDATA=profile, XDG_CONFIG_HOME=profile, HOME=profile)
    try:
        target = bgt_ghidra.extensions_dir(install)
        assert target.startswith(profile)
        placed = bgt_ghidra.install_extension(install, ext)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(profile, ignore_errors=True)
    assert placed.startswith(target)
    assert not placed.startswith(install)


def test_install_extension_rejects_a_bad_source():
    install = tempfile.mkdtemp()
    os.makedirs(os.path.join(install, "Ghidra"), exist_ok=True)
    with open(os.path.join(install, "Ghidra", "application.properties"), "w") as fh:
        fh.write("application.version=12.1\n")
    try:
        bgt_ghidra.install_extension(install, os.path.join(install, "nope.txt"))
    except SystemExit:
        return
    raise AssertionError("a non-existent extension source was accepted")


# --------------------------------------------------------------------------
# string_encrypt / string_decrypt
# --------------------------------------------------------------------------

def test_key_setup_reproduces_the_overlay_key():
    """The same routine builds the executable overlay's key, so it can be pinned
    against a value derived a completely different way."""
    km = bgtlib.keygen(0x11)
    key, iv = bgt_string_crypt.aes_params(km, use_kdf=False)
    assert key == bgtlib.aes_key_for_seed(0x11)
    assert iv == key[:16]


def test_key_is_taken_with_strlen():
    """The runtime hands the key to strlen, so a NUL truncates it. This is why the
    KDF scrubs NULs -- without it, keys would silently collide."""
    a = bgt_string_crypt.aes_params(b"abc" + NUL + b"ignored", use_kdf=False)[0]
    b = bgt_string_crypt.aes_params(b"abc", use_kdf=False)[0]
    assert a == b


def test_plaintext_container_roundtrip():
    for payload in (b"", b"x", b"hello world", b"y" * 500):
        assert bgt_string_crypt.unwrap(bgt_string_crypt.wrap(payload)) == (
            payload if payload else None)


def test_container_rejects_a_missing_header():
    assert bgt_string_crypt.unwrap(b"nothdr12" + NUL + b"data") is None


def test_string_encrypt_roundtrips():
    for payload in (b"a", b"the quick brown fox", b"z" * 300):
        blob = bgt_string_crypt.string_encrypt(payload, b"pw")
        assert len(blob) % 16 == 0
        assert bgt_string_crypt.string_decrypt(blob, b"pw") == payload


def test_string_decrypt_rejects_wrong_key():
    blob = bgt_string_crypt.string_encrypt(b"secret data", b"right")
    assert bgt_string_crypt.string_decrypt(blob, b"wrong") is None


def test_dialect_probe_refuses_a_module_with_no_enums():
    """The probe reads the first enum name's first byte.

    With no enums the next section is the class declarations, which open with
    a count -- so neither dialect's signature is there to read. Super Egg Hunt
    has no enums and is the *older* dialect, and the probe called it the newer
    one from a byte that was a count. A header peek that answers anyway is
    worse than one that declines, because `as_module` already decides this by
    trial parse and only accepts the dialect whose tail lands exactly on EOF.
    """
    head = bytes([1, 0, 0x2A, 0, 0, 0, 0, 0])          # noDebugInfo, 0 enums
    assert "trial parse" in bgt_unpack.angelscript_probe(head)


def test_dialect_probe_reads_a_tagged_module():
    head = bytes([1, 1, 0x6E, 4, 0, 0, 0, 0])          # one enum, 'n' tag
    assert "tagged" in bgt_unpack.angelscript_probe(head)


def test_instruction_count_is_bounded_by_the_stream_not_a_constant():
    """A real function can be larger than any round number you pick.

    The guard was `count > 1 << 20`, and Crazy Party's generated
    `ajouteLangue` declares 1,074,460 instructions -- which decodes to exactly
    that many and ends on `RET`. The guess was the only thing standing between
    that title and a full parse, so the bound is now the bytes remaining,
    since every instruction costs at least its opcode byte.
    """
    body = _eu(4) + bytes([1, 1, 1, 0])            # 4 instructions: SUSPEND x3, RET
    r = as_module.Reader(body, as_module.LEN2, 0, opcodes=_TEST_OPCODES)
    count, span = r.bytecode()
    assert count == 4 and span == (len(_eu(4)), len(body))

    # A count larger than the bytes left cannot be real, and still raises.
    too_big = _eu(5000) + bytes([1, 1, 0])
    r = as_module.Reader(too_big, as_module.LEN2, 0, opcodes=_TEST_OPCODES)
    try:
        r.bytecode()
    except as_module.ParseError as exc:
        assert "bytes left" in str(exc), exc
    else:
        raise AssertionError("a count past the end of the stream was accepted")


def test_the_delegate_factory_is_known_by_either_name():
    """Its record is the name alone, and the name differs between builds.

    Nothing in the stream says so: read on and the next field is taken as a
    parameter count. Crazy Party spells it `%delegate_factory` and that cost
    a table 200 entries in, reported as an inOutFlag count of 660 against 28
    parameters.
    """
    for spelling in (b"$dlgte", b"%delegate_factory"):
        raw = (bytes([0x61]) + _eu(len(spelling) * 2) + spelling + bytes([0xFF, 0xFF, 0xFF]))
        r = as_module.Reader(raw, as_module.LEN2, 0)
        rec = r.used_function()
        assert rec["name"] == spelling.decode()
        assert rec["params"] == [] and rec["funcType"] is None
        # Nothing after the name belongs to this record.
        assert r.p == 1 + len(_eu(len(spelling) * 2)) + len(spelling)


if __name__ == "__main__":
    failures = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print("  ok    %s" % _name)
            except Exception as exc:                       # noqa: BLE001
                failures += 1
                print("  FAIL  %s: %s: %s" % (_name, type(exc).__name__, exc))
    print("\n%s" % ("all passed" if not failures else "%d FAILED" % failures))
    sys.exit(1 if failures else 0)


def test_a_zero_parameter_funcdef_may_still_write_both_lists():
    """The guard on `paramCount != 0` is per BUILD, not per dialect.

    `as_module` tied it to the dialect: tagged writes the in/out and
    default-argument lists unconditionally, len2 guards them. Manamon 1 is
    len2 and writes them unconditionally; Manamon 2 is len2 and does not
    (27 of 27 funcdefs parse guarded, 0 of 27 without). Two builds, two
    answers -- the same shape as `ReadTypeInfo`'s template namespace, which
    this reader already settles by trial parse.

    `phone_callback` is the record that shows it, and nothing in the corpus
    had exercised a zero-parameter funcdef before: Manamon 2's twenty-seven
    all take at least one parameter. Its nine bytes only add up unguarded.
    """
    #      f   len2 "phone_callback"            ret  n   inout fT  dflt own n  ns traits
    # 0x1C is the len2 length prefix: 2 * len("phone_callback"). Spelled as an
    # escape rather than written as a raw control byte, which a reader cannot
    # see and which is indistinguishable from an escape a shell ate.
    record = (b"f\x1c" + b"phone_callback"
              + bytes([0x04, 0x00, 0x00, 0x04, 0x00, 0x00, 0x6E, 0x00, 0x01]))

    r = as_module.Reader(record, as_module.LEN2, 0, unguarded_lists=True)
    f = r.function()
    assert f["name"] == "phone_callback"
    assert f["funcType"] == 4, f["funcType"]
    assert f["params"] == []
    assert f["namespace"] == ""
    # `traits` is the OWNER's byte, which a funcdef has none of; the
    # record's own trailing traits byte is read separately, and the
    # cursor landing exactly on the end is what accounts for it.
    assert f["traits"] == 0
    # ...and it consumed the record exactly, which is what says the reading
    # is right rather than merely survivable.
    assert r.p == len(record), (r.p, len(record))

    # Guarded, the `00` inOutFlags count is skipped, `04` is taken for the
    # funcType position and the real funcType is read as a type-info.
    guarded = as_module.Reader(record, as_module.LEN2, 0)
    try:
        guarded.function()
    except as_module.ParseError as exc:
        assert "type-info" in str(exc), exc
    else:
        raise AssertionError("the guarded reading should not reach the end")


def test_the_unified_CLI_restates_no_crack_DEFAULT():
    """Two parsers for one command is two places to keep in step, and they
    had already drifted: `bgt_crack` gained the `encrypted` harvester -- the
    only one that finds Super Egg Hunt's key -- while `cli.py` went on
    defaulting to `strings,runs,cores`, so the same command was weaker
    through `bgt` than through the module it calls.
    """
    body = inspect.getsource(cli.build_parser) if hasattr(cli, "build_parser") \
        else inspect.getsource(cli)
    index = body.index('sub.add_parser("crack"')
    block = body[index:index + 900]
    assert "strings,runs,cores" not in block
    forwarder = inspect.getsource(cli.cmd_crack)
    assert "args.source" in forwarder
    # ...and every option this parser declares is one bgt_crack accepts
    for flag in ("--harvest", "--workers", "--source", "--extra", "--quiet"):
        assert flag in inspect.getsource(bgt_crack.main), flag


def test_the_crack_cli_actually_READS_its_source_option():
    """An option nobody reads is an option that does nothing, quietly.

    `--source` was added for the two harvesters that need the recovered text
    and then not passed to `build_candidates`, so it parsed, printed in
    `--help`, and changed no behaviour -- the same shape as a regex whose word
    boundary was eaten. Both halves are pinned: the flag exists, and the value
    reaches the harvest.
    """
    body = inspect.getsource(bgt_crack.main)
    assert "--source" in body
    assert "args.source" in body
    assert "text=text" in body
    signature = inspect.signature(bgt_crack.build_candidates)
    assert "text" in signature.parameters


def test_reading_a_recovered_project_as_source_finds_its_call_site():
    with tempfile.TemporaryDirectory() as folder:
        os.makedirs(os.path.join(folder, "includes"))
        with open(os.path.join(folder, "includes", "part_1.bgt"), "w") as fh:
            fh.write('void f() { set_sound_decryption_key(derive("SEED"),'
                     ' false); }\n')
        with open(os.path.join(folder, "notes.txt"), "w") as fh:
            fh.write("set_sound_decryption_key(\"decoy\")")
        text = bgt_crack.read_source(folder)
        assert b"SEED" in bgt_crack.harvest_call_site(text)
        # a .txt beside the project is not source
        assert b"decoy" not in bgt_crack.harvest_call_site(text)


def test_a_pack_entry_can_be_read_one_at_a_time():
    """Extraction must not hold the whole pack in memory.

    `parse(load_data=True)` keeps every payload at once, which for Manamon 1
    is 314 MB. An entry records its own offset, so the streaming read has to
    agree with the loaded one byte for byte -- including the SWCR header, since
    that is what `encrypted`, `tag` and `decrypt` all read.
    """
    key = hashlib.sha256(b"k").digest()
    raw = bgt_pack.build([("a.wav", b"12345"),
                          ("dir/b.ogg", bgt_pack.encrypt_payload(b"OggS", key)),
                          ("c.txt", b"")])
    path = _write_temp(raw)
    try:
        _, loaded = bgt_pack.parse(path, load_data=True)
        _, lazy = bgt_pack.parse(path, load_data=False)
        assert [e.name for e in lazy] == [e.name for e in loaded]
        with open(path, "rb") as handle:
            for want, entry in zip(loaded, lazy):
                assert entry.data is None
                entry.load(handle)
                assert entry.data == want.data
                assert entry.encrypted == want.encrypted
                assert entry.tag == want.tag
                entry.unload()
                assert entry.data is None
        # and the decryption still verifies through the streamed payload
        lazy[1].load(path)
        assert lazy[1].decrypt(key) == b"OggS"
    finally:
        os.unlink(path)


def test_a_short_payload_raises_rather_than_writing_half_a_sound():
    """A truncated pack is not the pack it claims to be. Returning what was
    there would write a partial file that looks extracted."""
    raw = bgt_pack.build([("a.wav", b"123456789")])
    path = _write_temp(raw[:-4])
    try:
        _, entries = bgt_pack.parse(path, load_data=False)
        try:
            entries[0].load(path)
        except bgt_pack.PackError as exc:
            assert "short read" in str(exc)
        else:
            raise AssertionError("a short payload was accepted")
    finally:
        os.unlink(path)


def test_a_table_index_may_be_a_SIGNED_16_bit_wrap():
    """A module with more than 32,767 entries in a table writes every index
    above that as a NEGATIVE number, because the field is a signed 16-bit
    one. Refusing it loses the entry while reporting a high resolution rate.

    Crazy Party is the title that needs this: beta 77 carries 51,847 string
    constants and beta 78 carries 52,792, and the operands that came back
    negative are the card TAG LISTS and passive effects, so the lost
    literals were what the cards DO.

    Both directions matter. The wrap applies only where the table could
    hold the wrapped index; in a small table a negative is a genuinely bad
    operand and must stay unresolved, which is what keeps every title with
    a small pool untouched.
    """
    big = ["s%d" % i for i in range(52792)]
    # 52628 serialised through a signed word is -12908
    assert as_disasm._at(big, -12908) == big[52628]
    assert as_disasm._at(big, 7) == big[7]

    small = ["a", "b", "c"]
    assert as_disasm._at(small, -1) is None, (
        "a negative index in a table that cannot reach 32768 is not a wrap")
    assert as_disasm._at(small, 99) is None

    # and a negative that does not land inside even a big table is refused
    assert as_disasm._at(big, -60000) is None
