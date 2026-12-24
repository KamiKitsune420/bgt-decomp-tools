"""Owned bytecode checks for the AngelScript 2.38 (NVGT 0.89.5beta) profile.

NVGT 0.89.5beta serializes with AngelScript 2.38.0 WIP (codecat/angelscript-
mirror 270b98a3, equal to anjo76/angelscript 371fff1d). Its module format is the
legacy serialization -- legacy token numbering, no enum underlying-type token,
no try/catch stackSize, no global-function flags byte, and the pre-argCount
CALLSYS/ALLOC/CallPtr opcode shapes -- but with 64-bit type flags, a mix the old
single legacy/current switch could not express. These hand-authored modules pin
that the as238 profile is selected and read correctly, without needing the
engine; the engine-backed round-trips in test_roundtrip_behavior cover the rest.
"""
import unittest

from asreader import read_module, _Reader, PROFILE_CURRENT, PROFILE_LEGACY, ReaderError

# A complete owned enum module. Byte-for-byte identical to test_legacy's
# OWNED_ENUM_MODULE except the type flags are 64-bit (8 bytes) rather than
# 32-bit (4 bytes) -- the one field that tells 2.38 apart from the older build.
OWNED_ENUM_MODULE_64BIT_FLAGS = (
    b"\x01\x01\x08Mode" + (1 << 26).to_bytes(8, "big") +
    b"\x04\x00\x02\x06off\x00\x00\x00\x00\x04on\x00\x00\x00\x01" + b"\x00" * 13)

# The same module with 32-bit flags, which is the older legacy build.
OWNED_ENUM_MODULE_32BIT_FLAGS = (
    b"\x01\x01\x08Mode" + (1 << 26).to_bytes(4, "big") +
    b"\x04\x00\x02\x06off\x00\x00\x00\x00\x04on\x00\x00\x00\x01" + b"\x00" * 13)


class As238ProfileTests(unittest.TestCase):
    def test_64bit_flags_with_legacy_serialization_selects_as238(self):
        module = read_module(OWNED_ENUM_MODULE_64BIT_FLAGS)
        self.assertEqual(module.bytecode_profile, "as238_64bit_flags")
        self.assertEqual(module.enums[0].enum_values, [("off", 0), ("on", 1)])

    def test_flag_width_is_the_only_difference_from_legacy(self):
        # The identical module with 32-bit flags is the older legacy build, so
        # the flag width alone decides between the two profiles.
        module = read_module(OWNED_ENUM_MODULE_32BIT_FLAGS)
        self.assertEqual(module.bytecode_profile, "legacy_32bit_flags")
        self.assertEqual(module.enums[0].enum_values, [("off", 0), ("on", 1)])

    def test_as238_bytes_are_rejected_by_the_other_profiles(self):
        # The trial order is safe only because a 2.38 module desyncs before the
        # end of stream under current (which reads an enum underlying-type token
        # that is not there) and under legacy (which reads 32-bit flags and is
        # left with four trailing bytes). If either accepted it at exact-EOF,
        # trial order rather than correctness would be deciding the result.
        for profile in (PROFILE_CURRENT, PROFILE_LEGACY):
            reader = _Reader(OWNED_ENUM_MODULE_64BIT_FLAGS, profile=profile)
            with self.assertRaises((ReaderError, IndexError)):
                reader.read()
                if reader.s.pos != len(OWNED_ENUM_MODULE_64BIT_FLAGS):
                    raise ReaderError("did not land exact-EOF")


if __name__ == "__main__":
    unittest.main()
