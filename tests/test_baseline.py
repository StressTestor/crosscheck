"""baseline: failure parsing and the stash-restore contract.

The restore-failure path gets a test before the happy path, because that is the
one where a bug costs the user their working tree.
"""

import os
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from cc import run as run_module
from cc.checks import baseline
from cc.result import EXIT_CLEAN, EXIT_FINDING, EXIT_INVALID, EXIT_JUDGMENT
from cc.run import run


class TestParseFailures(unittest.TestCase):
    def test_pytest(self):
        out = "FAILED tests/test_a.py::test_one - AssertionError\nFAILED tests/test_b.py::test_two\n1 passed"
        self.assertEqual(
            baseline.parse_failures(out), {"tests/test_a.py::test_one", "tests/test_b.py::test_two"}
        )

    def test_unittest(self):
        out = "FAIL: test_thing (tests.test_mod.Klass)\nERROR: test_other (tests.test_mod.Klass)"
        got = baseline.parse_failures(out)
        self.assertTrue(any("test_thing" in g for g in got), got)

    def test_go(self):
        self.assertEqual(baseline.parse_failures("--- FAIL: TestThing (0.00s)"), {"TestThing"})

    def test_cargo(self):
        self.assertEqual(baseline.parse_failures("test mod::thing ... FAILED"), {"mod::thing"})

    def test_clean_output_yields_nothing(self):
        self.assertEqual(baseline.parse_failures("5 passed in 0.2s"), set())

    def test_unparseable_is_empty_not_a_guess(self):
        # An empty set here is what drives the "harness error" INVALID path.
        self.assertEqual(baseline.parse_failures("Segmentation fault"), set())

    def test_unittest_summary_line_is_not_a_test_name(self):
        # Regression: unittest ends with `FAILED (failures=2)`. Capturing that
        # made the set difference compare failure COUNTS, so a 2-vs-1 run
        # fabricated an "introduced" failure out of nothing.
        out = (
            "FAIL: test_thing (tests.test_mod.Klass.test_thing)\n"
            "----\n"
            "Ran 73 tests in 7.0s\n"
            "FAILED (failures=1)\n"
        )
        got = baseline.parse_failures(out)
        self.assertNotIn("(failures=1)", got)
        self.assertTrue(any("test_thing" in g for g in got), got)

    def test_differing_failure_counts_do_not_fabricate_attribution(self):
        dirty = "FAIL: test_a (m.K.test_a)\nFAIL: test_b (m.K.test_b)\nFAILED (failures=2)\n"
        clean = "FAIL: test_a (m.K.test_a)\nFAILED (failures=1)\n"
        introduced = baseline.parse_failures(dirty) - baseline.parse_failures(clean)
        self.assertEqual(len(introduced), 1)
        self.assertTrue(any("test_b" in i for i in introduced), introduced)

    def _parses(self, cases):
        for out, want in cases:
            with self.subTest(out=out):
                self.assertEqual(baseline.parse_failures(out), want)

    def test_unittest_parens(self):
        # The search stops at the last ")". Names that end there, span a line,
        # or are followed by an unclosed "(" must all come out unchanged.
        self._parses([
            ("FAIL: test_a (m.K)", {"test_a (m.K)"}),
            ("FAIL: test_a (m.K)\nERROR: test_b (m.K", {"test_a (m.K)"}),
            ("FAIL: test_a (m\n.K)\n", {"test_a (m\n.K)"}),
            ("FAIL: test_a ((m.K)", {"test_a ((m.K)"}),
            ("FAIL: test_a ()\nFAIL: test_b (m.K) (x", {"test_b (m.K)"}),
            ("FAIL: test_a (m.K", set()),
            ("FAIL: test_a", set()),
        ])

    def test_go_indentation(self):
        self._parses([
            ("\n\n \n\t--- FAIL: TestA/sub (0.00s)\n", {"TestA/sub"}),
            ("--- FAIL: TestA (0.00s)\n\n    --- FAIL: TestA/b (0.00s)", {"TestA", "TestA/b"}),
            ("---\n\nFAIL: TestA", {"TestA"}),
            ("x --- FAIL: TestA (0.00s)", set()),
        ])

    def test_jest_names_and_durations(self):
        self._parses([
            ("\n\n  ✕ adds (5 ms)\n", {"adds"}),
            ("× adds   (12ms)", {"adds"}),
            ("✕ adds", {"adds"}),
            ("✕ a   b  (5 ms)", {"a   b"}),
            ("✕ waits (5 ms) twice (7 ms)", {"waits (5 ms) twice"}),
            ("✕ (5 ms)", {"(5 ms)"}),
            ("✕ adds\n   (5 ms)\n✕ subs", {"adds", "subs"}),
            ("✕ adds (5 ms) \n", {"adds (5 ms)"}),
            ("x ✕ adds", set()),
            ("✕  \n \n", set()),
        ])

    def test_hostile_output_parses_in_linear_time(self):
        # The suite timeout does not cover parsing. Each of these took 15 seconds
        # or more when the patterns were quadratic and takes milliseconds now,
        # so the bound can be loose. CPU time, so a loaded runner cannot fail it.
        n = 64_000
        for name, out, want in (
            ("blank lines", "\n" * (4 * n), set()),
            ("whitespace lines", " \n" * n, set()),
            ("unclosed parens", "FAIL: " + "(" * (4 * n), set()),
            ("unclosed parens on many lines", "FAIL: a (\n" * n, set()),
            ("spaces inside a jest name", "✕ a" + " " * n + "b", {"a" + " " * n + "b"}),
        ):
            with self.subTest(name):
                start = time.process_time()
                got = baseline.parse_failures(out)
                spent = time.process_time() - start
                self.assertTrue(got == want, f"wrong names for {name}")
                self.assertLess(spent, 3.0)


def _git(d, *a):
    subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)


class TestBaselineIntegration(unittest.TestCase):
    """Real git repo, real subprocess. These are the semantics that matter."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        _git(self.d, "init", "-q")
        _git(self.d, "config", "user.email", "t@t.t")
        _git(self.d, "config", "user.name", "t")
        # A fake suite whose output we control via a file in the tree.
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write('#!/bin/sh\ncat "$(dirname "$0")/out.txt" 2>/dev/null; exit "$(cat "$(dirname "$0")/code.txt" 2>/dev/null || echo 0)"\n')
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)
        self._write("out.txt", "1 passed\n")
        self._write("code.txt", "0\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "init")

    def _write(self, name, text):
        with open(os.path.join(self.d, name), "w") as fh:
            fh.write(text)

    def _suite(self):
        return [os.path.join(self.d, "suite.sh")]

    def test_clean_tree_is_invalid_not_clean(self):
        # Nothing to compare -> saying CLEAN would be a lie.
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_INVALID)

    def test_introduced_failure_is_attributed(self):
        # Dirty tree fails; stashed clean tree passes -> introduced.
        self._write("out.txt", "FAILED tests/test_x.py::test_new\n")
        self._write("code.txt", "1\n")
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_FINDING)
        self.assertIn("tests/test_x.py::test_new", r.data["introduced"])
        self.assertEqual(r.data["pre_existing"], [])

    def test_pre_existing_failure_is_not_attributed(self):
        # Commit the failure first, then dirty the tree with something else.
        self._write("out.txt", "FAILED tests/test_x.py::test_old\n")
        self._write("code.txt", "1\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "failing")
        self._write("unrelated.txt", "dirty\n")
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_CLEAN, r.findings and r.findings[0].what)
        self.assertIn("tests/test_x.py::test_old", r.data["pre_existing"])
        self.assertEqual(r.data["introduced"], [])

    def test_harness_error_is_invalid_not_a_test_failure(self):
        # Non-zero exit with nothing parseable must never become "you broke it".
        self._write("out.txt", "ImportError: cannot import name 'x'\n")
        self._write("code.txt", "2\n")
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_INVALID)

    def test_working_tree_is_restored_afterwards(self):
        self._write("out.txt", "FAILED a::b\n")
        self._write("code.txt", "1\n")
        r = baseline.check(self.d, self._suite())
        # The result is asserted too: an implementation that returned before
        # stashing would leave the file "restored" and the stash empty while
        # reporting the failure as pre-existing. Both halves have to hold.
        self.assertEqual(r.code, EXIT_FINDING, [f.what for f in r.findings])
        self.assertIn("a::b", r.data["introduced"])
        with open(os.path.join(self.d, "out.txt")) as fh:
            self.assertEqual(fh.read(), "FAILED a::b\n", "the dirty tree must come back")
        st = subprocess.run(["git", "-C", self.d, "stash", "list"], capture_output=True, text=True)
        self.assertEqual(st.stdout.strip(), "", "no stash may be left behind")

    def test_untracked_files_are_stashed_too(self):
        # The suite fails IFF the untracked file is present, so this can only
        # pass if the stash actually removed it for the clean run. The old
        # fixture created an untracked file the suite never read - remove
        # --include-untracked from the stash and that test still passed.
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write(
                '#!/bin/sh\nd="$(dirname "$0")"\n'
                'if [ -f "$d/brand_new_untracked.txt" ]; then echo "FAILED only::when::dirty"; exit 1; fi\n'
                'echo "1 passed"\nexit 0\n'
            )
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "suite keyed on the untracked file")
        self._write("brand_new_untracked.txt", "x\n")
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_FINDING, [f.what for f in r.findings])
        self.assertIn("only::when::dirty", r.data["introduced"])
        self.assertTrue(os.path.exists(os.path.join(self.d, "brand_new_untracked.txt")))

    def test_dirty_submodule_aborts_before_running_the_suite(self):
        # Data loss, reproduced: `git stash -u` does not recurse into
        # submodules, so a suite writing there destroyed uncommitted work with
        # no stash to recover from - and the tool only noticed AFTER running.
        inner = tempfile.mkdtemp()
        _git(inner, "init", "-q")
        _git(inner, "config", "user.email", "t@t.t")
        _git(inner, "config", "user.name", "t")
        with open(os.path.join(inner, "inner.txt"), "w") as fh:
            fh.write("original\n")
        _git(inner, "add", "-A")
        _git(inner, "commit", "-qm", "init")

        subprocess.run(
            ["git", "-C", self.d, "-c", "protocol.file.allow=always",
             "submodule", "add", "-q", inner, "sub"],
            check=True, capture_output=True,
        )
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "add sub")

        precious = os.path.join(self.d, "sub", "inner.txt")
        with open(precious, "w") as fh:
            fh.write("MY IMPORTANT UNCOMMITTED WORK\n")

        # A suite that would clobber it.
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write('#!/bin/sh\necho clobbered > "$(dirname "$0")/sub/inner.txt"\necho "1 passed"\n')
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)

        r = baseline.check(self.d, [os.path.join(self.d, "suite.sh")])
        self.assertEqual(r.code, EXIT_INVALID)
        self.assertIn("sub", r.data.get("dirty_submodules", []))
        with open(precious) as fh:
            self.assertIn("MY IMPORTANT UNCOMMITTED WORK", fh.read(),
                          "baseline ran the suite over unprotected submodule work")

    def test_suite_creating_a_gitignored_file_aborts_attribution(self):
        # The stash does not touch ignored files, so an artifact the dirty run
        # generates survives into the "clean" run. A warning was the old
        # answer; an attribution computed over poisoned state is not one.
        self._write(".gitignore", "gen.out\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "ignore gen.out")
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write('#!/bin/sh\necho data > "$(dirname "$0")/gen.out"\necho "1 passed"\nexit 0\n')
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_INVALID, [f.what for f in r.findings])
        self.assertIn("gen.out", r.data.get("ignored_created", []))
        # Aborted BEFORE the stash: the tree is untouched and nothing is stranded.
        st = subprocess.run(["git", "-C", self.d, "stash", "list"], capture_output=True, text=True)
        self.assertEqual(st.stdout.strip(), "", "aborting must not leave a stash behind")

    def test_suite_modifying_existing_ignored_state_is_judgment(self):
        # The file existed before the run, so the set did not change - but its
        # content did, and whether it feeds the suite is a human question.
        self._write(".gitignore", "state.db\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "ignore state.db")
        self._write("state.db", "seed\n")
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write('#!/bin/sh\necho row >> "$(dirname "$0")/state.db"\necho "1 passed"\nexit 0\n')
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_JUDGMENT, [f.what for f in r.findings])
        self.assertIn("state.db", r.data.get("ignored_modified", []))

    def test_pycache_churn_is_not_poisoning(self):
        # CPython owns pyc invalidation; flagging __pycache__ writes would
        # make every Python baseline INVALID forever and get routed around.
        self._write(".gitignore", "__pycache__/\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "ignore pycache")
        with open(os.path.join(self.d, "suite.sh"), "w") as fh:
            fh.write(
                '#!/bin/sh\nd="$(dirname "$0")"\nmkdir -p "$d/__pycache__"\n'
                'echo bytecode > "$d/__pycache__/m.cpython-313.pyc"\necho "1 passed"\nexit 0\n'
            )
        os.chmod(os.path.join(self.d, "suite.sh"), 0o755)
        r = baseline.check(self.d, self._suite())
        self.assertEqual(r.code, EXIT_CLEAN, [f.what for f in r.findings])

    def test_not_a_repo_is_invalid(self):
        d = tempfile.mkdtemp()
        self.assertEqual(baseline.check(d, ["true"]).code, EXIT_INVALID)

    def test_no_suite_command_is_invalid(self):
        self.assertEqual(baseline.check(self.d, []).code, EXIT_INVALID)


def _kill_recorded(path):
    """Stop the background processes a fake suite recorded, by exact pid."""
    try:
        with open(path) as fh:
            pids = [int(x) for x in fh.read().split()]
    except FileNotFoundError:
        return
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


@unittest.skipUnless(os.name == "posix", "leftover_grace is POSIX-only")
class TestLeftoverProcess(unittest.TestCase):
    """A suite that exits but leaves something holding its output pipe."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        # Outside the repo, or the pid file itself would be stashed.
        self.pids = os.path.join(tempfile.mkdtemp(), "pids")
        self.addCleanup(_kill_recorded, self.pids)
        _git(self.d, "init", "-q")
        _git(self.d, "config", "user.email", "t@t.t")
        _git(self.d, "config", "user.name", "t")
        self._write("tracked.txt", "original\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-qm", "init")
        self._write("tracked.txt", "MY WORK\n")
        self._write("dirty.txt", "x\n")

    def _write(self, name, text):
        with open(os.path.join(self.d, name), "w") as fh:
            fh.write(text)

    def _check(self, script, grace=0.3, timeout=30):
        t0 = time.monotonic()
        r = baseline.check(self.d, ["sh", "-c", script], timeout=timeout, leftover_grace=grace)
        return r, time.monotonic() - t0

    def _bg(self, seconds):
        return f"sleep {seconds} & echo $! >> '{self.pids}'"

    def _pids(self):
        with open(self.pids) as fh:
            return [int(x) for x in fh.read().split()]

    def _assert_work_restored(self):
        with open(os.path.join(self.d, "tracked.txt")) as fh:
            self.assertEqual(fh.read(), "MY WORK\n")
        self.assertTrue(os.path.exists(os.path.join(self.d, "dirty.txt")))
        st = subprocess.run(["git", "-C", self.d, "stash", "list"], capture_output=True, text=True)
        self.assertEqual(st.stdout.strip(), "", "no stash may be left behind")

    def test_leftover_on_the_dirty_run_is_invalid_and_fast(self):
        # Exit 0 and "1 passed" on purpose: a green-looking run is the one
        # that would be laundered into CLEAN.
        r, took = self._check(f"{self._bg(60)}; echo '1 passed'")
        self.assertEqual(r.code, EXIT_INVALID)
        self.assertIn("dirty tree but left a process holding its output", r.findings[0].what)
        self.assertIn("teardown", r.findings[0].fix)
        self.assertNotIn("introduced", r.data)
        self.assertLess(took, 15, "must not sit out the 30s timeout")
        self.assertEqual(len(self._pids()), 1, "the clean run must not happen")
        os.kill(self._pids()[0], 0)  # still alive: baseline does not own it
        self._assert_work_restored()

    def test_leftover_only_on_the_clean_run_restores_the_stash(self):
        r, took = self._check(
            f"if [ -f dirty.txt ]; then echo 'FAILED a::b'; exit 1; fi; {self._bg(60)}; echo '1 passed'"
        )
        self.assertEqual(r.code, EXIT_INVALID, [f.what for f in r.findings])
        self.assertIn("clean tree but left a process holding its output", r.findings[0].what)
        self.assertNotIn("introduced", r.data, "no attribution from an incomplete run")
        self.assertLess(took, 15)
        self._assert_work_restored()

    def test_pipe_closed_within_grace_is_an_ordinary_run(self):
        # The straggler prints the failure AFTER the suite exits, so this also
        # proves the output written during the grace is kept.
        r, _ = self._check(
            "if [ -f dirty.txt ]; then (sleep 0.5; echo 'FAILED a::b') & exit 1; fi; echo '1 passed'",
            grace=20,
        )
        self.assertEqual(r.code, EXIT_FINDING, [f.what for f in r.findings])
        self.assertEqual(r.data["introduced"], ["a::b"])
        self._assert_work_restored()

    def test_plain_timeout_still_says_timed_out(self):
        for name, script in (
            ("dirty", "exec sleep 60"),
            ("clean", "[ -f dirty.txt ] || exec sleep 60; echo '1 passed'"),
        ):
            with self.subTest(name):
                r, took = self._check(script, timeout=1)
                self.assertEqual(r.code, EXIT_INVALID)
                self.assertIn(f"timed out on the {name} tree after 1s", r.findings[0].what)
                self.assertLess(took, 15)
                self._assert_work_restored()

    def test_timeout_wins_when_it_comes_before_the_grace(self):
        r, took = self._check(f"{self._bg(60)}; echo '1 passed'", grace=60, timeout=1)
        self.assertEqual(r.code, EXIT_INVALID)
        self.assertIn("timed out on the dirty tree after 1s: the suite itself exited", r.findings[0].what)
        self.assertLess(took, 15)

    def test_straggler_that_keeps_printing_past_the_grace_gets_a_verdict(self):
        # 2s of work after the suite exits, never quiet for the 1s grace. The
        # failure is the last line, so giving up early would lose it.
        r, _ = self._check(
            "if [ -f dirty.txt ]; then "
            "(for i in 1 2 3 4 5 6 7 8; do sleep 0.25; echo $i; done; echo 'FAILED a::b') & exit 1; fi; "
            "echo '1 passed'",
            grace=1,
        )
        self.assertEqual(r.code, EXIT_FINDING, [f.what for f in r.findings])
        self.assertEqual(r.data["introduced"], ["a::b"])
        self._assert_work_restored()

    def test_leftover_that_logs_forever_is_named_when_the_timeout_ends_it(self):
        chatty = f"(while :; do echo tick; sleep 0.1; done) & echo $! >> '{self.pids}'; echo '1 passed'"
        for name, script in (("dirty", chatty), ("clean", f"[ -f dirty.txt ] && exit 0; {chatty}")):
            with self.subTest(name):
                r, took = self._check(script, grace=1, timeout=2)
                self.assertEqual(r.code, EXIT_INVALID)
                self.assertIn(f"timed out on the {name} tree after 2s: the suite itself exited", r.findings[0].what)
                self.assertTrue(r.data["leftover_process"])
                self.assertLess(took, 15)
                self._assert_work_restored()

    def test_cli_option_reaches_the_check(self):
        cli = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "crosscheck.py")
        env = dict(os.environ, CROSSCHECK_USAGE_LOG=os.path.join(tempfile.mkdtemp(), "usage"))
        script = "if [ -f dirty.txt ]; then (sleep 2; echo 'FAILED a::b') & exit 1; fi; echo '1 passed'"
        for grace, code in (("0", EXIT_INVALID), ("30", EXIT_FINDING)):
            with self.subTest(grace=grace):
                p = subprocess.run(
                    [sys.executable, cli, "baseline", "--leftover-grace", grace, self.d, "--", "sh", "-c", script],
                    capture_output=True, text=True, env=env,
                )
                self.assertEqual(p.returncode, code, p.stdout + p.stderr)
                self._assert_work_restored()

    def test_an_error_while_draining_the_clean_run_restores_the_stash(self):
        real, script = os.read, "[ -f dirty.txt ] && exit 0; echo boom; exec sleep 60"

        def read(fd, n):
            data = real(fd, n)
            if data == b"boom\n":
                raise MemoryError("simulated")
            return data

        with patch.object(run_module.os, "read", read), self.assertRaises(MemoryError):
            self._check(script)
        self._assert_work_restored()

    def test_ctrl_c_during_the_grace_of_the_clean_run_restores_the_stash(self):
        # The suite is already gone here; only the leftover is being waited on.
        script = (
            f"[ -f dirty.txt ] && exit 0; "
            f"(sleep 0.5; kill -INT {os.getpid()}; exec sleep 60) & echo $! >> '{self.pids}'"
        )
        with self.assertRaises(KeyboardInterrupt):
            self._check(script, grace=20)
        self._assert_work_restored()

    def test_ctrl_c_during_the_clean_run_restores_the_stash(self):
        # A real SIGINT to this process while it is draining the clean run.
        script = (
            f"[ -f dirty.txt ] && exit 0; echo $$ >> '{self.pids}'; "
            f"sleep 0.3; kill -INT {os.getpid()}; exec sleep 60"
        )
        with self.assertRaises(KeyboardInterrupt):
            self._check(script)
        self._assert_work_restored()
        with self.assertRaises(ProcessLookupError):
            os.kill(self._pids()[0], 0)  # the suite itself is ours, and is gone


@unittest.skipUnless(os.name == "posix", "leftover_grace is POSIX-only")
class TestRunLeftoverGrace(unittest.TestCase):
    """run(leftover_grace=...) must differ from run() in exactly one case."""

    def test_matches_a_plain_run(self):
        cases = {
            "both streams": "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)",
            "newlines and utf-8": "import sys; sys.stdout.buffer.write('a\\r\\nb\\rc\\n\\u2715 x'.encode())",
            "silent": "pass",
            "killed by a signal": "import os; os.kill(os.getpid(), 9)",
            "closes its pipes, then exits": "import os, time; os.close(1); os.close(2); time.sleep(0.3); os._exit(4)",
        }
        for name, code in cases.items():
            with self.subTest(name):
                argv = [sys.executable, "-c", code]
                self.assertEqual(run(argv, leftover_grace=5), run(argv))

    def test_errors_match_a_plain_run(self):
        noexec = os.path.join(tempfile.mkdtemp(), "noexec")
        with open(noexec, "w") as fh:
            fh.write("x")
        for argv, code in ((["no-such-tool-xyz"], 127), ([noexec], 126), (["sleep", "60"], 124)):
            with self.subTest(argv=argv):
                got = run(argv, timeout=1, leftover_grace=5)
                self.assertEqual(got.code, code)
                self.assertEqual(got, run(argv, timeout=1))

    def test_undecodable_output_raises_like_a_plain_run(self):
        argv = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\xfe')"]
        outcomes = []
        for kw in ({}, {"leftover_grace": 5}):
            try:
                outcomes.append(run(argv, **kw))
            except UnicodeDecodeError as e:
                outcomes.append(str(e))
        self.assertEqual(outcomes[0], outcomes[1])

    def test_large_output_on_both_streams_does_not_deadlock(self):
        code = (
            "import sys\n"
            "for _ in range(320):\n"
            "    sys.stdout.write('o' * 65536); sys.stderr.write('e' * 65536)\n"
        )
        p = run([sys.executable, "-c", code], timeout=60, leftover_grace=5)
        self.assertTrue(p.ok, p.code)
        self.assertEqual((len(p.out), len(p.err)), (320 * 65536, 320 * 65536))

    def test_leftover_is_never_ok_and_leaks_nothing(self):
        fd_dir = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
        pids = os.path.join(tempfile.mkdtemp(), "pids")
        self.addCleanup(_kill_recorded, pids)
        before = (len(os.listdir(fd_dir)), threading.active_count())
        for _ in range(3):
            # The trailing byte is half a character: a cut-off read must not
            # turn into a UnicodeDecodeError.
            p = run(["sh", "-c", f"sleep 60 & echo $! >> '{pids}'; printf 'hi\\303'"], leftover_grace=0.1)
            self.assertEqual((p.code, p.leftover, p.timed_out, p.ok), (0, True, False, False))
            self.assertTrue(p.out.startswith("hi"))
        self.assertEqual((len(os.listdir(fd_dir)), threading.active_count()), before)

    def test_zero_grace_never_misreads_an_ordinary_run(self):
        # The output is still in the pipe when the child is seen to be gone.
        for _ in range(20):
            p = run(["sh", "-c", "sleep 0.1; echo hi"], leftover_grace=0)
            self.assertEqual((p.ok, p.out), (True, "hi\n"))

    def test_every_selector_behaves_the_same(self):
        # macOS picks from poll, select and kqueue; Linux from poll, select
        # and epoll. No path may depend on which one it got.
        pids = os.path.join(tempfile.mkdtemp(), "pids")
        self.addCleanup(_kill_recorded, pids)
        bg = f"& echo $! >> '{pids}'"
        big = "yes 0123456 | head -c 4000000; yes 0123456 | head -c 4000000 >&2; exit 3"
        for cls in {selectors.SelectSelector, selectors.DefaultSelector, run_module._PipeSelector}:
            with self.subTest(cls.__name__), patch.object(run_module, "_PipeSelector", cls):
                p = run(["sh", "-c", big], leftover_grace=5)
                self.assertEqual((p.code, len(p.out), len(p.err), p.leftover), (3, 4000000, 4000000, False))
                p = run(["sh", "-c", "(sleep 0.5; echo late) & exit 1"], leftover_grace=20)
                self.assertEqual((p.code, p.out, p.leftover), (1, "late\n", False))
                p = run(["sh", "-c", f"echo x; sleep 60 {bg}"], leftover_grace=0.2)
                self.assertEqual((p.code, p.out, p.leftover, p.timed_out), (0, "x\n", True, False))
                p = run(["sh", "-c", f"(while :; do echo t; sleep 0.1; done) {bg}"], timeout=1, leftover_grace=0.8)
                self.assertEqual((p.code, p.out, p.leftover, p.timed_out), (124, "", True, True))
                p = run(["sleep", "60"], timeout=1, leftover_grace=0.2)
                self.assertEqual((p.code, p.leftover, p.timed_out), (124, False, True))

    def test_stdin_is_refused(self):
        with self.assertRaises(ValueError):
            run(["cat"], stdin="x", leftover_grace=1)


if __name__ == "__main__":
    unittest.main()
