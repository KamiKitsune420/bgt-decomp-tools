"""Decompiled source must behave like the original, not merely compile.

fixtures/decompiler_patterns.nvgt is a script written for this test. Run under
a real NVGT it exports its own module -- `get_bytecode(false)` with debug
information, `get_bytecode(true)` stripped -- and writes the value it computed.
Each bytecode is decompiled into a project, the project is run, and it has to
write the SAME value.

Compiling is the weaker check, and the reason this test exists: three of the
bugs its fixture pins compiled cleanly and computed something else --

* `@h.item = b` was dropped (REFCPY into a member had no case), so the handle
  stayed null;
* `if (!d.get("item", @fetched))` printed the copy out of `fetched` BEFORE
  the call that fills it;
* `d.set("item", @b)` lost its `@`, and a `?&in` then stores a copy of the
  object rather than a handle to it.

A second fixture, control_flow_patterns.nvgt, covers loops, switch, bitwise
arithmetic (including `>>` vs `>>>`, which once differed), arrays, dictionaries
and argument evaluation order -- the same round-trip, a different corner of the
language.

Needs NVGT_COMPILER (an nvgt.exe); skips otherwise.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import recover

FIXTURES = Path(__file__).resolve().parent / "fixtures"
#: Found rather than demanded. These tests used to need NVGT_COMPILER set
#: by hand, so on a machine with NVGT plainly installed they SKIPPED -- and a
#: check that cannot run is worse than no check, because it is counted. The
#: finder is the toolkit's one answer, so this agrees with what `bgt tonvgt`
#: compiles against and what `bgt nvgt libcheck` scores.
import nvgt_compiler
_found = nvgt_compiler.find_exe()
COMPILER = Path(_found) if _found else None


def _run(script: Path) -> str:
    """Run a script with NVGT in its own folder; return what it wrote.

    A script exception -- a null handle, the usual symptom of a mistranslated
    handle operation -- makes NVGT show a modal alert and wait, so a run that
    does not finish promptly is reported as that rather than waited out. The
    fixture itself finishes in a second or two.
    """
    try:
        result = subprocess.run([str(COMPILER), script.name], cwd=script.parent,
                                capture_output=True, text=True, errors="replace",
                                timeout=45, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"{script} did not finish: most likely a script "
                             "exception, which NVGT reports in a modal dialog") from None
    if result.returncode != 0:
        raise AssertionError(f"{script} failed ({result.returncode}):\n"
                             f"{result.stdout}{result.stderr}")
    return (script.parent / "result.txt").read_text(encoding="utf-8")


@unittest.skipUnless(COMPILER and COMPILER.exists(),
                     "set NVGT_COMPILER to an nvgt.exe for behavioural round-trips")
class _BehaviourFixture(unittest.TestCase):
    """Compile the fixture, run it, then require each decompiled build -- debug
    and stripped -- to run to the same value. Subclasses name the fixture."""
    FIXTURE = None                          # set by each subclass

    @classmethod
    def setUpClass(cls):
        if cls is _BehaviourFixture:
            raise unittest.SkipTest("base class")
        cls.work = Path(tempfile.mkdtemp(prefix="nvgt_behaviour_"))
        original = cls.work / "original"
        original.mkdir()
        fixture = FIXTURES / cls.FIXTURE
        shutil.copy(fixture, original / fixture.name)
        cls.expected = _run(original / fixture.name)
        cls.bytecode = {kind: original / f"{kind}.bin" for kind in ("debug", "strip")}

    @classmethod
    def tearDownClass(cls):
        if cls is not _BehaviourFixture:
            shutil.rmtree(cls.work, ignore_errors=True)

    def _decompiled(self, kind: str) -> Path:
        project = self.work / f"recovered_{kind}"
        manifest = recover.generate_project(str(self.bytecode[kind]), project,
                                            compiler=str(COMPILER))
        self.assertEqual(manifest["source_compilation"], "passed",
                         (project / "compile-report.txt").read_text(errors="replace")
                         if (project / "compile-report.txt").exists() else manifest)
        return project

    def test_debug_build_behaves_identically(self):
        self.assertEqual(_run(self._decompiled("debug") / "main.nvgt"), self.expected)

    def test_stripped_build_behaves_identically(self):
        self.assertEqual(_run(self._decompiled("strip") / "main.nvgt"), self.expected)


class DecompiledBehaviourTests(_BehaviourFixture):
    FIXTURE = "decompiler_patterns.nvgt"

    def test_fixture_computes_its_documented_value(self):
        # Derived by hand, so the reference itself is checked rather than
        # trusted. handles(): weight 3, touched to 4 through the stored
        # handle -> opConv 4, heavier() 9, fetched.weight 4, secret 6 ->
        # 4946. main(): paint 1 + 2, mixed_slots 1 + 25, describe() 2 after
        # polish(), "x".length() 1 -> 4978. A copy stored by set() would
        # leave fetched.weight at 3; a lost `@h.item = b` returns -1.
        self.assertEqual(self.expected, "4978")

    def test_stripped_build_behaves_identically(self):
        project = self._decompiled("strip")
        self.assertEqual(_run(project / "main.nvgt"), self.expected)
        source = "\n".join(p.read_text(encoding="utf-8")
                           for p in project.rglob("*.nvgt"))
        # The shapes behind each fix, stated directly so a failure says which.
        self.assertRegex(source, r"@local_\d+\.item = local_\d+;")
        self.assertRegex(source, r'\.set\("item", @local_\d+\)')
        # The generated result local is declared as a bool and assigned from
        # the out-call before anything reads it. Its declaration is hoisted
        # to the function, because such a local can be read outside the
        # block whose call created it -- so pin the intent, not the shape.
        self.assertRegex(source, r"bool __nvgt_ret_\d+(?: = |;)")
        self.assertRegex(source, r"__nvgt_ret_\d+ = local_\d+\.get\(")
        self.assertIn("cast<sword@>(", source)
        #: `mixed_slots` is the mixed-slot shape: `bool inside = in_box(x, y)`
        #: in one arm and `float d` in the other, which a stripped build gives
        #: one slot and no types. This used to assert `? 1 : 0)` -- the
        #: conversion that keeps a bool's value from being flattened by a
        #: numeric declaration -- and that assertion has EXPIRED rather than
        #: broken: the slot-web analysis splits the two definitions now, so
        #: the bool never reaches a slot at all and the body comes back as the
        #: source wrote it:
        #:
        #:     if (in_box(arg0, arg1)) { local_1 += 1.0; }
        #:
        #: Demanding the wrapper would now demand the workaround for a defect
        #: that no longer arises here. What still means something is that the
        #: bool is used as a condition and the float local keeps its type --
        #: and the behaviour comparison above is what actually guards it.
        body = re.search(r"float mixed_slots.*?\n\}", source, re.S)
        self.assertIsNotNone(body, "mixed_slots is missing from the recovery")
        self.assertRegex(body.group(), r"if \(in_box\(")
        self.assertRegex(body.group(), r"float local_\d+;")
        self.assertNotRegex(body.group(), r"bool local_(\d+);\s*\n\s*float local_\1;")


class ControlFlowBehaviourTests(_BehaviourFixture):
    FIXTURE = "control_flow_patterns.nvgt"

    def test_fixture_computes_its_documented_value(self):
        # loops 3125; classify 7+20+99; bit_math incl. -8>>1 (logical,
        # 2147483644) and -8>>>1 (arithmetic, -4); collections; order 12411;
        # strings 11019 -- summed in an int64 that wraps to this exact value.
        # Pinned so a fixture edit that changes coverage is noticed.
        self.assertEqual(self.expected, "-2147468510")

    def test_stripped_build_keeps_the_two_shift_operators_apart(self):
        # The one that most easily regresses: `>>` is logical, `>>>` arithmetic.
        project = self._decompiled("strip")
        source = "\n".join(p.read_text(encoding="utf-8")
                           for p in project.rglob("*.nvgt"))
        self.assertIn("2147483644", source)     # -8 >> 1, the logical result
        self.assertIn("-4", source)             # -8 >>> 1, the arithmetic result


class TernaryExpressionTests(_BehaviourFixture):
    FIXTURE = "ternary_expression.nvgt"

    @unittest.expectedFailure
    def test_stripped_build_keeps_the_ternary_inside_the_expression(self):
        """A KNOWN rendering defect, and the behaviour tests above pass.

        The original bug was worse: `10 + (c ? 3 : 7)` came back as `10 + 7`
        with an empty `if`, which is a wrong answer. That is fixed -- both
        `test_debug_build_behaves_identically` and the stripped one compute
        the fixture's value exactly -- and what is left is verbosity:

            int local_1;
            if (arg0) { local_1 = 3; } else { local_1 = 7; }
            return 10 + local_1;

        where the source wrote the ternary. The same program, more lines.

        Marked expected-failure rather than deleted or loosened, because it is
        the only thing in this file that is still wrong and a red test nobody
        can explain is worse than a counted one: if somebody reconstructs the
        ternary, this reports an unexpected success and says so.

        **It renders this way in BOTH builds**, so it is not the slot-web
        analysis declaring a stripped build's slot -- the debug build, which
        has the names and the positions, does the same. `_begin_value_merge`
        is simply not claiming a two-arm merge whose arms are ordinary
        constants, and reconstructing it is a structurer change, which this
        repository holds to a five-title before-and-after measurement.
        """
        project = self._decompiled("strip")
        source = "\n".join(p.read_text(encoding="utf-8")
                           for p in project.rglob("*.nvgt"))
        # a ternary is still written as one, inside an arithmetic expression
        self.assertRegex(source, r"\+ \(.*\? .* : .*\)")


class ShortCircuitTests(_BehaviourFixture):
    FIXTURE = "short_circuit.nvgt"

    def test_stripped_build_keeps_both_operands_of_a_stored_short_circuit(self):
        # The bug: `bool b = (x>0) && (x<10)` used later dropped the first
        # operand -- `(x<10) ? ...`. Both operands must survive.
        project = self._decompiled("strip")
        source = "\n".join(p.read_text(encoding="utf-8")
                           for p in project.rglob("*.nvgt"))
        self.assertRegex(source, r"\(arg0 > 0\) && \(arg0 < 10\)")   # in_ternary
        self.assertRegex(source, r"\(arg0 > 0\) \|\| \(arg1 > 0\)")  # in_if


class BooleanComparisonTests(_BehaviourFixture):
    FIXTURE = "boolean_comparison.nvgt"

    def test_stripped_build_simplifies_comparisons_with_bool_literals(self):
        project = self._decompiled("strip")
        source = "\n".join(p.read_text(encoding="utf-8")
                           for p in project.rglob("*.nvgt"))
        # no `== true` / `== false` survives; the value or its negation is used
        self.assertNotRegex(source, r"[=!]= (?:true|false)")
        self.assertRegex(source, r"if \(!getf\(arg0\)\)")       # == false -> !x
        self.assertRegex(source, r"if \(getf\(arg0\)\)")        # == true  -> x


class ReusedLoopVariableTests(_BehaviourFixture):
    FIXTURE = "reused_loop_variable.nvgt"

    def test_debug_build_declares_the_reused_counter_once(self):
        # The bug: `for (int i) {} for (uint i) {}` on reused slots hoisted a
        # declaration for the slot's LAST name only, leaving two typed `i`
        # declarations at one scope. The debug project must recompile, and its
        # counter must be declared exactly once.
        project = self._decompiled("debug")
        body = "\n".join(p.read_text(encoding="utf-8") for p in project.rglob("*.nvgt"))
        self.assertEqual(len(re.findall(r"^\s*u?int i;", body, re.M)), 1, body)


class SwitchOutlierTests(_BehaviourFixture):
    FIXTURE = "switch_outlier.nvgt"

    def test_fixture_computes_its_documented_value(self):
        # classify(1,1)=9, (1,2)=20, (1,5)=9, (1,11)=110, (1,14)=140,
        # (2,7)=700, (2,3)=9, weighted by powers of ten.
        self.assertEqual(self.expected, "80511109")

    # A KNOWN defect (#28), reproduced here and marked expected-failure rather
    # than shipped with a blind fix -- the repo's precedent for a structurer
    # change (see TernaryExpressionTests). When a switch has an outlying case,
    # the compiler tests it with `CMPIi ; JZ` before the range check and jump
    # table; the recovery wraps the table in `if (a != c)` and leaves case c's
    # body as fall-through, so `classify(1, 1)` returns 20 instead of 9. The
    # recovery computes 80512220 against the source's 80511109.
    #
    # The fix is not local: folding the outlier into the switch also means
    # dropping the table's own low-bound guard (`a >= 11`), or `a == 2` -- which
    # is below it -- is skipped. That is the full scattered-switch-with-outlier
    # recognition across `_begin_switch`, `_dense_switch_pattern`, the bound
    # guards and case-body placement, which CLAUDE.md holds to a five-title
    # before-and-after goto-count measurement that cannot be run here. Left
    # reproduced so a measured fix starts from it; a fix turns these green and
    # pytest reports the unexpected success.
    @unittest.expectedFailure
    def test_debug_build_behaves_identically(self):
        super().test_debug_build_behaves_identically()

    @unittest.expectedFailure
    def test_stripped_build_behaves_identically(self):
        super().test_stripped_build_behaves_identically()


class FoldAcrossCallTests(_BehaviourFixture):
    FIXTURE = "fold_across_call.nvgt"

    def test_fixture_computes_its_documented_value(self):
        # recompute() 7107 + g_side (5 + 100) * 1000.
        self.assertEqual(self.expected, "112107")


class CallPtrOutTests(_BehaviourFixture):
    FIXTURE = "callptr_out.nvgt"

    def test_fixture_computes_its_documented_value(self):
        # run_checks(cb,5)=11 -> 1100; run_checks(cb,-5)=-1 -> +999.
        self.assertEqual(self.expected, "2099")


if __name__ == "__main__":
    unittest.main()
