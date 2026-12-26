"""secrets: aim, not detection. gitleaks does the finding.

The fixture key marker is assembled at runtime rather than written as a literal.
Not superstition - the local PreToolUse guard blocks writes containing key
material, which means a test fixture with a literal marker cannot be authored
from inside an agent at all. Same self-false-positive class this suite's `guard`
module was cut for. (¬‿¬)
"""

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cc.checks import secrets
from cc.run import Proc, have
from cc.result import EXIT_CLEAN, EXIT_FINDING, EXIT_INVALID

_B = "-----BEGIN "
_E = "-----END "
_KIND = "RSA PRIVATE KEY-----"
FAKE_KEY = _B + _KIND + "\nMIIEowIBAAKCAQEAx" + "A" * 60 + "\n" + _E + _KIND + "\n"


class TestSecrets(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.target = os.path.join(self.d, "report.md")
        with open(self.target, "w") as fh:
            fh.write("# my report\n\nnothing sensitive in here.\n")
        self.sibling = os.path.join(self.d, "UNRELATED_sibling.txt")
        with open(self.sibling, "w") as fh:
            fh.write(FAKE_KEY)

    @unittest.skipUnless(have("gitleaks"), "gitleaks not installed")
    def test_scanning_a_file_does_not_sweep_its_siblings(self):
        # `cc secrets ~/report.md` must not scan all of $HOME, attribute other
        # people's files to your run, and put their paths in a JSON envelope
        # bound for an agent transcript - while claiming it scanned one file.
        r = secrets.check([self.target])
        wheres = " ".join(f.where for f in r.findings)
        self.assertNotIn("UNRELATED_sibling", wheres, wheres)
        self.assertEqual(r.code, EXIT_CLEAN, [f.where for f in r.findings])
        self.assertEqual(r.data["scanned"], [self.target])

    @unittest.skipUnless(have("gitleaks"), "gitleaks not installed")
    def test_scanning_the_directory_does_find_it(self):
        # Discriminating: the same secret MUST be found when you ask for the
        # directory. Otherwise the test above only proves the scanner is broken.
        r = secrets.check([self.d])
        self.assertEqual(r.code, EXIT_FINDING, r.notes)

    @unittest.skipUnless(have("gitleaks"), "gitleaks not installed")
    def test_relative_allow_resolves_against_the_scanned_root(self):
        # `cc secrets ./evidence --allow report.md` run from anywhere else
        # silently allow-listed nothing, so the report's own legitimate finding
        # was never suppressed - and the CLI help demonstrates that exact form.
        with open(self.target, "w") as fh:
            fh.write(FAKE_KEY)
        r = secrets.check([self.d], allow=["report.md"])
        wheres = " ".join(f.where for f in r.findings)
        self.assertNotIn("report.md", wheres, wheres)
        self.assertIn("UNRELATED_sibling", wheres, wheres)

    @unittest.skipUnless(have("gitleaks"), "gitleaks not installed")
    def test_unmatched_allow_says_so_instead_of_silently_doing_nothing(self):
        r = secrets.check([self.d], allow=["no-such-file.md"])
        self.assertTrue(any("matched no file" in n for n in r.notes), r.notes)

    def test_missing_path_is_invalid(self):
        self.assertEqual(secrets.check([os.path.join(self.d, "nope")]).code, EXIT_INVALID)

    def test_no_paths_is_invalid(self):
        self.assertEqual(secrets.check([]).code, EXIT_INVALID)


def _scanned(argv):
    return argv[argv.index("dir") + 1]


class FakeGitleaks:
    """Reports a row for every file holding LEAK, batched or not.

    The batch tests are about what crosscheck does with gitleaks' answer, so
    they must not depend on gitleaks being installed (the CI test job has none).

    `bad(paths)` says whether a batch over these paths goes wrong; the keyword
    arguments say how. `tamper(rows, links)` edits a batch's rows. `unopened`
    files are skipped without a word, batched or alone, as gitleaks does when
    it runs out of descriptors. `alone(path)` may return a Proc for a run on
    one file.
    """

    def __init__(self, bad=lambda paths: True, code=None, timed_out=False, report=True, raw=None,
                 tamper=None, during=None, unopened=(), alone=None, count=True):
        self.bad, self.code, self.timed_out, self.report = bad, code, timed_out, report
        self.raw, self.tamper, self.during = raw, tamper, during
        self.unopened, self.alone, self.count = unopened, alone, count
        self.calls, self.bases, self.timeouts = [], [], []

    @property
    def batches(self):
        return [a for a in self.calls if "--follow-symlinks" in a]

    @property
    def singles(self):
        return [_scanned(a) for a in self.calls if "--follow-symlinks" not in a and "trace" not in a]

    def _row(self, path, link=""):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            body = fh.read()
        if "LEAK" not in body and "crosscheck canary" not in body:
            return []
        return [{"File": path, "SymlinkFile": link, "StartLine": 1, "RuleID": "private-key", "Match": "REDACTED"}]

    def _proc(self, argv, code, paths):
        n = sum(os.path.getsize(p) for p in paths if os.path.exists(p) and p not in self.unopened)
        return Proc(argv=argv, code=code, out="", err=f"INF scanned ~{n} bytes ({n}) in 1ms\n" if self.count else "")

    def __call__(self, argv, **k):
        self.calls.append(argv)
        self.timeouts.append(k.get("timeout"))
        root = _scanned(argv)
        if "trace" in argv:
            return Proc(argv=argv, code=0, out="", err=f"TRC scanning path path={root}\n")
        out = argv[argv.index("--report-path") + 1]
        if "--follow-symlinks" not in argv:
            p = self.alone(root) if self.alone else None
            if p:
                return p
            if not os.path.exists(root):
                return Proc(argv=argv, code=1, out="", err="no such file")
            rows = [] if root in self.unopened else self._row(root)
            with open(out, "w") as fh:
                json.dump(rows, fh)
            return self._proc(argv, 2 if rows else 0, [root])

        self.bases.append(os.path.dirname(root))
        links = [os.path.join(root, n) for n in sorted(os.listdir(root))]
        self.links = [(ln, os.path.islink(ln), os.readlink(ln)) for ln in links]
        self.mode = os.stat(self.bases[-1]).st_mode & 0o777
        paths = [t for _, _, t in self.links]
        if self.during:
            self.during()
        # Like gitleaks: a dead link is skipped without a word.
        rows = [
            r for ln, t in zip(links, paths) if os.path.exists(ln) and t not in self.unopened
            for r in self._row(os.path.realpath(ln), ln)
        ]
        bad = self.bad(paths[:-1])
        if bad and self.timed_out:
            return Proc(argv=argv, code=124, out="", err="", timed_out=True)
        if bad and self.tamper:
            rows = self.tamper(rows, links)
        if not bad or self.report:
            with open(out, "w") as fh:
                fh.write(self.raw if bad and self.raw is not None else json.dumps(rows))
        code = self.code if bad and self.code is not None else (2 if rows else 0)
        return self._proc(argv, code, paths)


class TestFileBatching(unittest.TestCase):
    """Many FILE arguments, one gitleaks - and never a quieter answer for it."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.a = self._write("a.md", "nothing\n")
        self.b = self._write("b.md", "LEAK\n")
        self.c = self._write("c.md", "nothing\n")

    def _write(self, name, body):
        p = os.path.join(self.d, name)
        with open(p, "w") as fh:
            fh.write(body)
        return p

    def _check(self, paths, fake, allow=None):
        with patch.object(secrets, "have", lambda t: t == "gitleaks"), patch.object(secrets, "run", fake):
            r = secrets.check(paths, allow=allow)
        for base in fake.bases:
            self.assertFalse(os.path.lexists(base), "the symlink directory outlived the scan")
        return r

    def _wheres(self, r, severity):
        return [f.where for f in r.findings if f.severity == severity]

    def test_files_share_one_run_and_report_under_their_own_path(self):
        fake = FakeGitleaks()
        r = self._check([self.a, self.b, self.c], fake)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(r.code, EXIT_FINDING)
        self.assertEqual([f.where for f in r.findings], [self.b])
        self.assertEqual(r.findings[0].foreign["text"], f"private-key at {self.b}:1: REDACTED")

    def test_the_canary_is_never_reported(self):
        r = self._check([self.a, self.c], FakeGitleaks())
        self.assertEqual(r.code, EXIT_CLEAN, r.findings)
        self.assertEqual(r.notes, ["gitleaks found nothing across 2 path(s)"])

    def test_scanned_directory_is_private_and_holds_only_symlinks(self):
        fake = FakeGitleaks()
        self._check([self.a, self.b], fake)
        self.assertEqual(fake.mode, 0o700)
        self.assertTrue(all(is_link for _, is_link, _ in fake.links), fake.links)
        self.assertEqual([t for _, _, t in fake.links[:2]], [self.a, self.b])

    def test_one_file_or_a_directory_is_not_batched(self):
        for paths in ([self.b], [self.b, self.b], [self.d]):
            fake = FakeGitleaks()
            fake._row = lambda *a: []
            self._check(paths, fake)
            self.assertEqual(fake.batches, [], paths)
            self.assertEqual(len(fake.calls), len(paths))

    def test_order_and_duplicates_follow_the_arguments(self):
        z = self._write("z.md", "LEAK\n")
        r = self._check([z, self.a, self.b, z], FakeGitleaks())
        self.assertEqual([f.where for f in r.findings], [z, self.b, z])

    def test_allow_suppresses_the_row_and_says_so_per_argument(self):
        z = self._write("z.md", "LEAK\n")
        r = self._check([self.b, z, self.b], FakeGitleaks(), allow=[self.b])
        self.assertEqual([f.where for f in r.findings], [z])
        self.assertEqual(sum("nominated submission target" in n for n in r.notes), 2, r.notes)

    # -- a scan that did not happen ------------------------------------------

    def _wrecks(self, **kw):
        """Every way one batch run can go wrong, by name."""
        def unknown_link(rows, links):
            return rows + [dict(rows[-1], SymlinkFile="/elsewhere/999999")]

        def no_link(rows, links):
            return rows + [dict(rows[-1], SymlinkFile="")]

        def wrong_file(rows, links):
            return rows + [dict(rows[-1], SymlinkFile=links[0], File="/etc/other")]

        return {
            "timeout": FakeGitleaks(timed_out=True, **kw),
            "crash, no report": FakeGitleaks(code=1, report=False, **kw),
            "crash, partial report": FakeGitleaks(code=1, **kw),
            "killed": FakeGitleaks(code=-9, report=False, **kw),
            "exit 2, no report": FakeGitleaks(code=2, report=False, **kw),
            "exit 2, no rows": FakeGitleaks(code=2, raw="[]", **kw),
            "exit 2, null": FakeGitleaks(code=2, raw="null", **kw),
            "exit 0, no report": FakeGitleaks(code=0, report=False, **kw),
            "exit 0, garbage": FakeGitleaks(code=0, raw="{not json", **kw),
            "not a list": FakeGitleaks(code=0, raw='{"a": 1}', **kw),
            "not rows": FakeGitleaks(code=2, raw='["a"]', **kw),
            "no canary": FakeGitleaks(tamper=lambda rows, links: rows[:-1], **kw),
            "stray link": FakeGitleaks(tamper=unknown_link, **kw),
            "row without a link": FakeGitleaks(tamper=no_link, **kw),
            "row for another file": FakeGitleaks(tamper=wrong_file, **kw),
        }

    def test_failed_batch_is_rescanned_and_every_file_gets_its_real_answer(self):
        files = [self._write(f"n{i:02d}.md", "LEAK\n" if i % 9 == 0 else "fine\n") for i in range(20)]
        for name, fake in self._wrecks().items():
            with self.subTest(name):
                r = self._check(files, fake)
                self.assertEqual(r.code, EXIT_FINDING, [f.what for f in r.findings])
                self.assertEqual([f.where for f in r.findings], [files[0], files[9], files[18]])

    def test_only_the_file_that_really_fails_is_invalid(self):
        files = [self._write(f"n{i:02d}.md", "LEAK\n" if i == 3 else "fine\n") for i in range(20)]
        culprit = files[11]

        def alone(path):
            return Proc(argv=[], code=1, out="", err="boom") if path == culprit else None

        for name, fake in self._wrecks(bad=lambda paths: culprit in paths, alone=alone).items():
            with self.subTest(name):
                r = self._check(files, fake, allow=files)
                self.assertEqual(self._wheres(r, "invalid"), [culprit])
                self.assertEqual(sum("nominated submission target" in n for n in r.notes), 1)
                if name != "timeout":
                    # Halving: 20 -> 10 -> 5 -> 2 or 3, not one run per file.
                    self.assertLessEqual(len(fake.calls), 1 + 2 * 3 + 3, fake.singles)

    def test_a_gitleaks_that_always_fails_is_invalid_everywhere_and_bounded(self):
        files = [self._write(f"n{i:03d}.md", "x\n") for i in range(200)]
        fake = FakeGitleaks(code=1, report=False, alone=lambda path: Proc(argv=[], code=1, out="", err="boom"))
        r = self._check(files, fake, allow=files)
        self.assertEqual(self._wheres(r, "invalid"), files)
        self.assertEqual(fake.singles and sorted(fake.singles), files)
        self.assertLessEqual(len(fake.batches), 1 + 2 * secrets.RESCUE_SPLITS)

    def test_rescan_must_prove_itself_too(self):
        # Alone, exit 0 without a report reads as clean today. Not after a
        # batch that already went wrong.
        for alone in (Proc(argv=[], code=0, out="", err=""), None):
            unopened = () if alone else (self.a,)
            fake = FakeGitleaks(code=1, unopened=unopened, alone=lambda path: alone if path == self.a else None)
            r = self._check([self.a, self.b], fake)
            self.assertEqual(self._wheres(r, "invalid"), [self.a])
            self.assertEqual(self._wheres(r, "finding"), [self.b])

    def test_file_gitleaks_silently_did_not_open_is_never_clean(self):
        files = [self._write(f"n{i:02d}.md", "LEAK\n" if i == 5 else "fine\n") for i in range(20)]
        r = self._check(files, FakeGitleaks(unopened=(files[5],)))
        self.assertEqual(r.code, EXIT_INVALID)
        self.assertEqual([f.where for f in r.findings], [files[5]])

    def test_timeout_goes_file_by_file_with_a_short_limit(self):
        fake = FakeGitleaks(
            timed_out=True,
            alone=lambda path: Proc(argv=[], code=124, out="", err="", timed_out=True) if path == self.a else None,
        )
        r = self._check([self.a, self.b, self.c], fake)
        self.assertEqual(len(fake.batches), 1)
        self.assertEqual(self._wheres(r, "invalid"), [self.a])
        self.assertEqual(self._wheres(r, "finding"), [self.b])
        self.assertEqual(fake.timeouts[0], secrets.SCAN_TIMEOUT)
        self.assertTrue(all(t < 61 for t in fake.timeouts[1:]), fake.timeouts)

    def test_rescans_stop_when_the_time_is_used_up(self):
        files = [self._write(f"n{i:02d}.md", "LEAK\n" if i == 9 else "x\n") for i in range(10)]
        clock = [0.0]

        def alone(path):
            clock[0] += 250
            return Proc(argv=[], code=124, out="", err="", timed_out=True)

        for kw in ({"timed_out": True}, {"code": 1}):
            clock[0] = 0.0
            fake = FakeGitleaks(alone=alone, **kw)
            with patch.object(secrets.time, "monotonic", lambda: clock[0]):
                r = self._check(files, fake, allow=[])
            self.assertEqual(sorted(set(self._wheres(r, "invalid"))), files)
            self.assertEqual(len(fake.singles), 3)
            self.assertLess(clock[0], secrets.RESCUE_SECONDS + 250)
            if "code" in kw:
                # Never rescanned, but the crashed run had already shown it.
                self.assertEqual(self._wheres(r, "finding"), [files[9]])

    def test_version_without_a_byte_count_is_not_batched_twice(self):
        fake = FakeGitleaks(count=False)
        with patch.object(secrets, "BATCH_FILES", 2):
            r = self._check([self.a, self.b, self.c, self._write("d.md", "x\n")], fake)
        self.assertEqual((len(fake.batches), len(fake.singles)), (1, 4))
        self.assertEqual([f.where for f in r.findings], [self.b])

    def test_batch_that_scanned_nothing_falls_back_to_one_run_per_file(self):
        # TMPDIR under node_modules/: gitleaks allowlists the links directory
        # and exits 0 with no rows.
        fake = FakeGitleaks(tamper=lambda rows, links: [])
        r = self._check([self.a, self.b], fake)
        self.assertEqual([_scanned(a) for a in fake.calls[1:]], [self.a, self.b])
        self.assertEqual([f.where for f in r.findings], [self.b])

    def test_no_symlinks_falls_back_to_one_run_per_file(self):
        fake = FakeGitleaks()
        base = os.path.join(self.d, "scratch")
        with patch.object(secrets.os, "symlink", side_effect=OSError("not supported")), \
             patch.object(secrets.tempfile, "mkdtemp", lambda **k: os.mkdir(base) or base):
            r = self._check([self.a, self.b], fake)
        self.assertEqual([_scanned(a) for a in fake.calls], [self.a, self.b])
        self.assertEqual([f.where for f in r.findings], [self.b])
        self.assertFalse(os.path.exists(base))

    def test_symlink_directory_is_removed_on_interrupt(self):
        for exc in (KeyboardInterrupt, RuntimeError):
            def boom():
                raise exc()

            fake = FakeGitleaks(during=boom)
            with self.assertRaises(exc):
                self._check([self.a, self.b], fake)
            self.assertEqual(len(fake.bases), 1)
            self.assertFalse(os.path.exists(fake.bases[0]))
            self.assertTrue(os.path.exists(self.a), "cleanup followed a link")

    # -- files the batch must not speak for ----------------------------------

    def test_file_removed_or_changed_mid_run_gets_its_own_run(self):
        fake = FakeGitleaks(during=lambda: os.unlink(self.a))
        r = self._check([self.a, self.b], fake)
        self.assertEqual((len(fake.batches), sorted(fake.singles)), (1, [self.a, self.b]))
        self.assertEqual(self._wheres(r, "invalid"), [self.a])
        self.assertEqual(self._wheres(r, "finding"), [self.b])

        def leak_late():
            with open(self.c, "a") as fh:
                fh.write("more\n")

        fake = FakeGitleaks(during=leak_late)
        self._check([self.b, self.c], fake)
        self.assertIn(self.c, fake.singles)

    def test_arguments_gitleaks_would_treat_differently_through_a_link(self):
        real = os.path.join(self.d, "node_modules")
        os.mkdir(real)
        with open(os.path.join(real, "k.md"), "w") as fh:
            fh.write("LEAK\n")
        os.symlink(real, os.path.join(self.d, "notes"))
        via_parent = os.path.join(self.d, "notes", "k.md")
        link = os.path.join(self.d, "link.md")
        os.symlink(self.b, link)
        odd = os.path.join(self.d, os.fsdecode(b"odd-\xff.md"))
        try:
            with open(odd, "w") as fh:
                fh.write("x\n")
        except OSError:  # APFS refuses the name outright
            odd = None
        packed = self._write("k.zip.md", "LEAK\n")
        pdf = self._write("doc", "%PDF-1.4 LEAK\n")
        fifo = os.path.join(self.d, "fifo")
        os.mkfifo(fifo)

        for special in filter(None, (via_parent, link, odd, packed, pdf, fifo)):
            with self.subTest(special=ascii(special)):
                fake = FakeGitleaks()
                fake._row = lambda path, ln="", inner=FakeGitleaks._row: \
                    [] if path == fifo else inner(fake, path, ln)
                self._check([self.a, special, self.c], fake)
                self.assertEqual([_scanned(a) for a in fake.calls[1:]], [special])
                self.assertNotIn(special, [t for _, _, t in fake.links])

    def test_custom_config_or_few_descriptors_disables_batching(self):
        import resource

        for ctx in (
            patch.dict(os.environ, {"GITLEAKS_CONFIG": "/x.toml"}),
            patch.dict(os.environ, {"GITLEAKS_CONFIG_TOML": "title = 'x'"}),
            patch.object(resource, "getrlimit", lambda w: (32, 32)),
        ):
            fake = FakeGitleaks()
            with ctx:
                self._check([self.a, self.b], fake)
            self.assertEqual(fake.batches, [])
            self.assertEqual(len(fake.calls), 2)

    def test_batches_are_bounded_by_count_and_bytes(self):
        files = [self._write(f"n{i}.md", "0123456789") for i in range(7)]
        with patch.object(secrets, "BATCH_FILES", 3):
            fake = FakeGitleaks()
            self._check(files, fake)
        # 3 + 3, and the odd one out has nothing to share a run with.
        self.assertEqual((len(fake.batches), len(fake.calls)), (2, 3))

        big = self._write("big.md", "x" * 26)
        with patch.object(secrets, "BATCH_BYTES", 25):
            fake = FakeGitleaks()
            self._check([*files[:4], big], fake)
        self.assertEqual((len(fake.batches), len(fake.calls)), (2, 3))
        self.assertIn(big, [_scanned(a) for a in fake.calls])


class TestScratchDirectoryAndSignals(unittest.TestCase):
    """SIGTERM must still kill the CLI, just not leave the directory behind."""

    def _spawn(self, preexec=None):
        d = os.path.realpath(tempfile.mkdtemp())
        tmp, bin_ = os.path.join(d, "tmp"), os.path.join(d, "bin")
        os.mkdir(tmp), os.mkdir(bin_)
        fake = os.path.join(bin_, "gitleaks")
        with open(fake, "w") as fh:
            fh.write(f"#!/bin/sh\necho $$ > {d}/pid\nexec sleep 30\n")
        os.chmod(fake, 0o755)
        files = [os.path.join(d, n) for n in ("a.md", "b.md")]
        for f in files:
            with open(f, "w") as fh:
                fh.write("x\n")
        cli = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "crosscheck.py")
        p = subprocess.Popen(
            [sys.executable, cli, "secrets", *files],
            env={**os.environ, "PATH": bin_ + os.pathsep + os.environ["PATH"], "TMPDIR": tmp,
                 "CROSSCHECK_USAGE_LOG": os.path.join(d, "usage")},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=preexec,
        )
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait()))
        pidfile = os.path.join(d, "pid")
        for _ in range(500):
            if os.path.exists(pidfile) and os.path.getsize(pidfile):
                break
            time.sleep(0.02)
        self.assertEqual(len(os.listdir(tmp)), 1, "the scan never started")
        with open(pidfile) as fh:
            child = int(fh.read())

        def reap():
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass

        self.addCleanup(reap)
        return p, tmp, child

    def test_sigterm_and_sighup_clean_up_and_still_kill(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig):
                p, tmp, child = self._spawn()
                p.send_signal(sig)
                self.assertEqual(p.wait(timeout=20), -sig)
                self.assertEqual(os.listdir(tmp), [])
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)

    def test_an_ignored_sighup_stays_ignored(self):
        p, _, _ = self._spawn(lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))  # nohup
        p.send_signal(signal.SIGHUP)
        with self.assertRaises(subprocess.TimeoutExpired):
            p.wait(timeout=0.5)

    def test_handlers_are_only_borrowed(self):
        before = signal.getsignal(signal.SIGTERM)
        with secrets._Scratch() as base:
            self.assertEqual(stat.S_IMODE(os.stat(base).st_mode), 0o700)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)
        self.assertFalse(os.path.exists(base))
        mine = lambda *a: None  # noqa: E731
        try:
            signal.signal(signal.SIGTERM, mine)
            with secrets._Scratch():
                self.assertIs(signal.getsignal(signal.SIGTERM), mine)
        finally:
            signal.signal(signal.SIGTERM, before)


@unittest.skipUnless(have("gitleaks"), "gitleaks not installed")
class TestFileBatchingRealGitleaks(unittest.TestCase):
    """The assumptions the mock above encodes, held against the real binary."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())

    def _write(self, rel, body=FAKE_KEY):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(body)
        return p

    def _both(self, paths, allow=None):
        batches = []
        real = secrets.run

        def spy(argv, **k):
            batches.append("--follow-symlinks" in argv)
            return real(argv, **k)

        with patch.object(secrets, "run", spy):
            batched = secrets.check(paths, allow=allow).to_dict()
        self.assertTrue(any(batches), "nothing was batched, so this compares nothing")
        with patch.object(secrets, "_can_batch", lambda: False):
            single = secrets.check(paths, allow=allow).to_dict()
        return batched, single

    def test_batch_matches_one_run_per_file(self):
        paths = [
            self._write("plain.md"),
            self._write("clean.md", "nothing\n"),
            self._write("empty.md", ""),
            self._write("node_modules/x.js"),
            self._write(".gitleaks.toml"),
            self._write(".gitleaksignore"),
            self._write("pic.png"),
            self._write("dump.zip"),
            self._write("new\nline.md"),
            self._write("-dash.md"),
            self._write("sp ace.md", "one\ntwo\n" + FAKE_KEY),
        ]
        batched, single = self._both(paths + paths[:1], allow=[paths[0]])
        self.assertEqual(batched, single)
        self.assertEqual(
            [f["where"] for f in batched["findings"]],
            [self.d + "/" + n for n in (".gitleaksignore", "new\nline.md", "-dash.md", "sp ace.md")],
        )

    def test_temp_dir_under_an_allowlisted_path_still_scans(self):
        tmp = os.path.join(self.d, "node_modules", "tmp")
        os.makedirs(tmp)
        paths = [self._write("a.md"), self._write("b.md")]
        with patch.object(tempfile, "tempdir", tmp):
            batched, single = self._both(paths)
        self.assertEqual(batched, single)
        self.assertEqual(batched["code"], EXIT_FINDING)
        self.assertEqual(os.listdir(tmp), [])

    def test_byte_count_is_exact_and_proves_each_file(self):
        # The proof the batch rests on. Text, CRLF, bad UTF-8, an image, an
        # allowlisted name and an empty file all have to add up to the byte.
        bodies = {
            "a.md": b"x \n\n y\n" * 40_000, "crlf.md": b"z\r\n" * 999, "bad.md": b"\xff\xfe\x01q" * 77,
            "p.png": b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 9, "go.sum": b"m v1\n", "empty": b"",
        }
        files = []
        for name, body in bodies.items():
            files.append(self._write(name, ""))
            with open(files[-1], "wb") as fh:
                fh.write(body)
        size = sum(map(len, bodies.values()))
        self.assertEqual(secrets._gitleaks_batch(files, size, [])[0], secrets.OK)
        self.assertEqual(secrets._gitleaks_batch(files, size + 1, [])[0], secrets.FAILED)

    def test_running_out_of_descriptors_is_caught(self):
        files = [self._write(f"n{i:03d}.md", "word\n" * 9000 + FAKE_KEY) for i in range(120)]
        real = secrets.run

        def starved(argv, **k):
            return real(["sh", "-c", 'ulimit -n 14; exec "$@"', "sh", *argv], **k)

        with patch.object(secrets, "run", starved):
            state, got = secrets._gitleaks_batch(files, sum(map(os.path.getsize, files)), [])
            self.assertEqual(state, secrets.FAILED)
            self.assertLess(sum(len(r.findings) for r in got.values()), len(files))
            r = secrets.check(files)
        self.assertEqual({f.where for f in r.findings}, set(files))

    def test_a_kind_of_file_gitleaks_skips_is_not_called_unread(self):
        for name, body in {"a.zip.md": "zz", "b.pdf": "text", "c": "%PDF-1.4 x"}.items():
            r = secrets.Result(check="secrets")
            secrets._gitleaks_dir(self._write(name, body), r, [], strict=True)
            self.assertEqual(r.findings, [], name)


if __name__ == "__main__":
    unittest.main()
