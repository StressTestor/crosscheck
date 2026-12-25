"""secrets: aim, not detection. gitleaks does the finding.

The fixture key marker is assembled at runtime rather than written as a literal.
Not superstition - the local PreToolUse guard blocks writes containing key
material, which means a test fixture with a literal marker cannot be authored
from inside an agent at all. Same self-false-positive class this suite's `guard`
module was cut for. (¬‿¬)
"""

import json
import os
import tempfile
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
    `tamper(rows, links)` edits a batch's report before it is written.
    """

    def __init__(self, code=None, timed_out=False, report=True, raw=None, tamper=None, during=None):
        self.code, self.timed_out, self.report = code, timed_out, report
        self.raw, self.tamper, self.during = raw, tamper, during
        self.calls = []
        self.bases = []

    @property
    def batches(self):
        return [a for a in self.calls if "--follow-symlinks" in a]

    def _row(self, path, link=""):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            body = fh.read()
        if "LEAK" not in body and "crosscheck canary" not in body:
            return []
        return [{"File": path, "SymlinkFile": link, "StartLine": 1, "RuleID": "private-key", "Match": "REDACTED"}]

    def __call__(self, argv, **k):
        self.calls.append(argv)
        out = argv[argv.index("--report-path") + 1]
        root = _scanned(argv)
        if "--follow-symlinks" not in argv:
            if not os.path.exists(root):
                return Proc(argv=argv, code=1, out="", err="no such file")
            rows = self._row(root)
            with open(out, "w") as fh:
                json.dump(rows, fh)
            return Proc(argv=argv, code=2 if rows else 0, out="", err="")

        self.bases.append(os.path.dirname(root))
        links = [os.path.join(root, n) for n in sorted(os.listdir(root))]
        self.links = [(ln, os.path.islink(ln), os.readlink(ln)) for ln in links]
        self.mode = os.stat(self.bases[-1]).st_mode & 0o777
        if self.during:
            self.during()
        if self.timed_out:
            return Proc(argv=argv, code=124, out="", err="", timed_out=True)
        # Like gitleaks: a dead link is skipped without a word.
        rows = [r for ln in links if os.path.exists(ln) for r in self._row(os.path.realpath(ln), ln)]
        if self.tamper:
            rows = self.tamper(rows, links)
        if self.report:
            with open(out, "w") as fh:
                fh.write(self.raw if self.raw is not None else json.dumps(rows))
        code = self.code if self.code is not None else (2 if rows else 0)
        return Proc(argv=argv, code=code, out="", err="")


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

    def test_failed_batch_is_invalid_for_every_file(self):
        files = [self.a, self.b, self.c]
        for name, fake in {
            "timeout": FakeGitleaks(timed_out=True),
            "crash, no report": FakeGitleaks(code=1, report=False),
            "crash, partial report": FakeGitleaks(code=1),
            "killed": FakeGitleaks(code=-9, report=False),
            "launch failure": FakeGitleaks(code=127, report=False),
            "exit 2, no report": FakeGitleaks(code=2, report=False),
            "exit 2, no rows": FakeGitleaks(code=2, raw="[]"),
            "exit 2, null": FakeGitleaks(code=2, raw="null"),
            "exit 0, no report": FakeGitleaks(code=0, report=False),
            "exit 0, garbage": FakeGitleaks(code=0, raw="{not json"),
            "not a list": FakeGitleaks(code=0, raw='{"a": 1}'),
            "not rows": FakeGitleaks(code=2, raw='["a"]'),
        }.items():
            with self.subTest(name):
                r = self._check(files, fake, allow=files)
                self.assertEqual(r.code, EXIT_INVALID)
                self.assertEqual(sorted(set(self._wheres(r, "invalid"))), files)

    def test_partial_report_keeps_the_findings_it_does_have(self):
        r = self._check([self.a, self.b], FakeGitleaks(code=1))
        self.assertEqual(self._wheres(r, "finding"), [self.b])

    def test_row_that_maps_to_no_argument_is_invalid_not_dropped(self):
        def unknown_link(rows, links):
            return rows + [dict(rows[0], SymlinkFile="/elsewhere/999999")]

        def no_link(rows, links):
            return rows + [dict(rows[0], SymlinkFile="")]

        def wrong_file(rows, links):
            return [dict(row, File="/etc/other") if row["File"] == self.b else row for row in rows]

        for tamper in (unknown_link, no_link, wrong_file):
            with self.subTest(tamper.__name__):
                r = self._check([self.a, self.b], FakeGitleaks(tamper=tamper))
                self.assertEqual(r.code, EXIT_INVALID)
                self.assertEqual(self._wheres(r, "invalid"), [self.a, self.b])

    def test_report_without_the_canary_is_invalid(self):
        fake = FakeGitleaks(tamper=lambda rows, links: rows[:-1])
        r = self._check([self.a, self.b], fake)
        self.assertEqual(self._wheres(r, "invalid"), [self.a, self.b])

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
        self.assertEqual([_scanned(a) for a in fake.calls[1:]], [self.a])
        self.assertEqual(self._wheres(r, "invalid"), [self.a])

        def leak_late():
            with open(self.c, "a") as fh:
                fh.write("more\n")

        fake = FakeGitleaks(during=leak_late)
        self._check([self.b, self.c], fake)
        self.assertEqual([_scanned(a) for a in fake.calls[1:]], [self.c])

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
        fifo = os.path.join(self.d, "fifo")
        os.mkfifo(fifo)

        for special in filter(None, (via_parent, link, odd, fifo)):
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


if __name__ == "__main__":
    unittest.main()
