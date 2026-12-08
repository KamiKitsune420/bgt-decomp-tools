"""Known-answer tests for two value-tracking defects (#32, #33).

Both were reported with synthetic bytecode and a precise mechanism, and both
are a value that has an IDENTITY being read as something it is not.

#32 -- a handle filled through a `@&out` argument and then copied into a
local came out `null`. The named out-argument branch of `_call` records no
atom for the slot, so a later unbound read fell to `_deref`'s null fallback
-- `@local_5 = null;` -- while `_slot_atom` answered the variable for the same
slot. Manamon 2's ECDH key exchange took the key object out of
`begin_initiate_request(ecdh@ &out)` and passed `null` on, so the connection
failed on the first request.

#33 -- an object made by a REGISTERED factory (`$beh3`, the `_beh_3_` the
module spells it), given one no-argument method call and then returned, was
folded into both reads: the method ran on one object and a fresh one was
returned. `ecdh@ k = ecdh(curves(2)); k.generate_keys(); return k;` generated
the keys on a discarded object. This is #20's `object_binds` cap, which the
`STOREOBJ` handler never applied because the factory's call text was not in
`call_sites` -- only the script-class path recorded it.

Synthetic inputs only; no compiler.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "tools", "nvgt"))

from asreader import DataType, Function, Instr, Module, TypeInfo, TT_VOID   # noqa: E402
from decompile import Atom, FuncDecompiler, decompile_module               # noqa: E402


def ins(name, pos, w=0, fr=None):
    return Instr(pos=pos, op=0, name=name, bc_type="asBCTYPE_W_ARG", size=1,
                 w_arg=w, func_ref=fr)


def handle_of(ti):
    return DataType(obj_type=ti, is_object_handle=True)


class OutFilledHandleTests(unittest.TestCase):
    """`_deref` of a slot a `@&out` argument filled is the variable, not null.

    The regression direction matters: before the fix, an unbound handle slot
    read `null` whether or not an out-argument had written it, so the carve-out
    is what tells the two apart.
    """

    def _deref_fd(self, out_filled):
        thing = TypeInfo(kind="app", name="thing")
        fd = object.__new__(FuncDecompiler)
        fd.temps = {}
        fd.list_values = {}
        fd.list_sizes = {}
        fd.list_types = {}
        fd.declared = set()
        fd.parameter_slots = set()
        fd.var_types = {3: handle_of(thing)}
        fd.var_names = {3: "local_3"}
        fd.back_edges = []
        fd.slot_writes = {}
        fd._handle_writes = None
        fd.out_filled = set(out_filled)
        fd.instrs = [ins("PshVPtr", 100, w=3)]
        fd.k = 0
        return fd

    def _ptr(self):
        thing = TypeInfo(kind="app", name="thing")
        return Atom("ptr", "local_3", 2, is_ptr=True, offset=3,
                    data_type=handle_of(thing))

    def test_an_unfilled_handle_slot_is_still_null(self):
        """The rule the fallback exists for survives: a handle slot the frame
        merely zeroed and nothing wrote really does hold null."""
        self.assertEqual(self._deref_fd(set())._deref(self._ptr()).text, "null")

    def test_an_out_filled_handle_slot_is_the_variable(self):
        """What the callee wrote is in the slot, so reading it is the
        variable -- `@local_5 = local_3;`, not `@local_5 = null;` (#32)."""
        self.assertEqual(self._deref_fd({3})._deref(self._ptr()).text, "local_3")

    def test_the_carve_out_tolerates_a_bare_decompiler(self):
        """A focused test may build a FuncDecompiler without `__init__`, so
        the lookup is guarded exactly as `object_binds` is in `_fold_limit`."""
        fd = self._deref_fd(set())
        del fd.out_filled
        self.assertEqual(fd._deref(self._ptr()).text, "null")


class RegisteredFactoryTests(unittest.TestCase):
    """A registered factory's object keeps its identity across reads (#33)."""

    def _module(self):
        timer = TypeInfo(kind="app", name="timer")
        timer_h = handle_of(timer)
        beh3 = Function(name="$beh3", return_type=timer_h, param_types=[],
                        object_type=None)
        pause = Function(name="pause", return_type=DataType(token_type=TT_VOID),
                         param_types=[], object_type=timer)
        body = [ins("CALLSYS", 0, fr=beh3),
                ins("FREE", 1, w=1),
                ins("STOREOBJ", 2, w=1),
                ins("PshVPtr", 3, w=1),
                ins("CALLSYS", 4, fr=pause),
                ins("LOADOBJ", 5, w=1),
                ins("RET", 6)]
        f = Function(name="p_registered_timer", func_type=1,
                     return_type=timer_h, param_types=[], bytecode=body)
        return Module(global_functions=[f], classes=[timer])

    def test_the_factory_object_is_made_once_and_reused(self):
        src = decompile_module(self._module())
        body = src.split("p_registered_timer()", 1)[1]
        # The factory runs exactly once, not once per read.
        self.assertEqual(body.count("timer()"), 1)
        # The method runs on the variable and the variable is returned, so
        # the paused object is the one handed back.
        self.assertRegex(body, r"@?(local_\d+) = timer\(\);")
        var = __import__("re").search(r"@?(local_\d+) = timer\(\);", body).group(1)
        self.assertIn(f"{var}.pause();", body)
        self.assertIn(f"return {var};", body)

    def test_the_cap_is_recorded_as_an_object_bind(self):
        """The mechanism, not just the text: STOREOBJ sees the factory's call
        site and caps the fold at one, exactly as a script-class factory is."""
        f = self._module().global_functions[0]
        fd = FuncDecompiler(Module(global_functions=[f],
                                   classes=[f.return_type.obj_type]), f)
        fd.run()
        self.assertIn("timer()", fd.call_sites)
        self.assertTrue(any(off == 1 for off, _ in fd.object_binds))


if __name__ == "__main__":
    unittest.main()
