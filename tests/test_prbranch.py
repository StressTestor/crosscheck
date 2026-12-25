"""pr-branch: replayed commits, against a real two-repo git setup.

The base-branch resolution tests matter most: guessing `main` on a `master`
repo turns this check into a several-hundred-commit false positive, which is
how a tool teaches you to ignore it.
"""

import os
import socket
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from cc.checks import prbranch
from cc import gitutil as G
from cc.result import EXIT_CLEAN, EXIT_FINDING, EXIT_INVALID


def git(d, *a, check=True):
    return subprocess.run(["git", "-C", d, *a], check=check, capture_output=True, text=True)


class TestPrBranch(unittest.TestCase):
    def setUp(self):
        # upstream repo whose default branch is `master`, not `main`.
        self.up = tempfile.mkdtemp()
        git(self.up, "init", "-q", "--initial-branch=master")
        git(self.up, "config", "user.email", "maintainer@upstream.tld")
        git(self.up, "config", "user.name", "Maintainer")
        with open(os.path.join(self.up, "a.txt"), "w") as fh:
            fh.write("1\n")
        git(self.up, "add", "-A")
        git(self.up, "commit", "-qm", "upstream base")

        self.repo = tempfile.mkdtemp()
        subprocess.run(["git", "clone", "-q", self.up, self.repo], check=True, capture_output=True)
        git(self.repo, "remote", "rename", "origin", "upstream")
        git(self.repo, "config", "user.email", "me@mine.tld")
        git(self.repo, "config", "user.name", "Me")
        git(self.repo, "checkout", "-qb", "fix/thing")

    def _commit(self, name, email, fname):
        with open(os.path.join(self.repo, fname), "w") as fh:
            fh.write("x\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", f"user.name={name}", "-c", f"user.email={email}",
            "commit", "-qm", f"work on {fname}")

    def test_resolves_master_not_main(self):
        self.assertEqual(G.default_branch(self.repo, "upstream"), "master")

    def test_own_commits_are_clean(self):
        self._commit("Me", "me@mine.tld", "mine.txt")
        r = prbranch.check(self.repo)
        self.assertEqual(r.code, EXIT_CLEAN, [f.what for f in r.findings])
        self.assertEqual(r.data["ahead"], 1)

    def test_foreign_commit_is_flagged_as_replayed(self):
        self._commit("Me", "me@mine.tld", "mine.txt")
        self._commit("Someone Else", "other@elsewhere.tld", "theirs.txt")
        r = prbranch.check(self.repo)
        self.assertEqual(r.code, EXIT_FINDING)
        self.assertEqual(len(r.data["foreign_commits"]), 1)
        self.assertIn("not authored by a known identity", r.findings[0].what)

    def test_commit_ceiling_fires(self):
        for i in range(4):
            self._commit("Me", "me@mine.tld", f"f{i}.txt")
        r = prbranch.check(self.repo, max_commits=2)
        self.assertEqual(r.code, EXIT_FINDING)
        self.assertTrue(any("past a normal contribution branch" in f.what for f in r.findings))

    def test_identity_from_env_is_honoured(self):
        self._commit("Alt", "alt@mine.tld", "alt.txt")
        os.environ["CROSSCHECK_IDENTITIES"] = "alt@mine.tld"
        try:
            r = prbranch.check(self.repo)
            self.assertEqual(r.code, EXIT_CLEAN, [f.what for f in r.findings])
        finally:
            os.environ.pop("CROSSCHECK_IDENTITIES", None)

    def test_github_noreply_identity_is_recognised_as_yours(self):
        # A commit made through GitHub's web editor is authored as
        # <id>+<user>@users.noreply.github.com. Calling that "replayed" is a
        # false accusation - this operator has been bitten by it before.
        os.environ["CROSSCHECK_IDENTITIES"] = "212606152+StressTestor@users.noreply.github.com"
        try:
            self._commit("Me", "99999+StressTestor@users.noreply.github.com", "web-edit.txt")
            r = prbranch.check(self.repo)
            self.assertEqual(r.code, EXIT_CLEAN, [f.detail for f in r.findings])
        finally:
            os.environ.pop("CROSSCHECK_IDENTITIES", None)

    def test_coauthored_by_trailer_is_evidence_not_proof(self):
        # SECURITY: a Co-authored-by trailer is commit-BODY text. Anyone can
        # write your email into their own commit. Treating it as identity proof
        # (as this check briefly did) is an attacker-controlled bypass of the
        # only authorship signal there is. It must be surfaced, never trusted.
        with open(os.path.join(self.repo, "pair.txt"), "w") as fh:
            fh.write("x\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=Mallory", "-c", "user.email=mallory@evil.tld",
            "commit", "-qm", "looks helpful\n\nCo-authored-by: Me <me@mine.tld>")
        r = prbranch.check(self.repo)
        self.assertEqual(r.code, EXIT_FINDING, "a self-asserted trailer suppressed a foreign commit")
        self.assertTrue(
            any("NOT proof" in (f.detail or "") for f in r.findings),
            [f.detail for f in r.findings],
        )
        # And the attacker-controlled text must be quarantined, not inlined.
        self.assertTrue(any((f.foreign or {}).get("source") == "commit" for f in r.findings))
        for f in r.findings:
            self.assertNotIn("mallory@evil.tld", f.what + (f.fix or ""))

    def test_uncredited_foreign_commit_still_flagged(self):
        # Discriminating: the co-author path must not blanket-allow everything.
        with open(os.path.join(self.repo, "theirs.txt"), "w") as fh:
            fh.write("x\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=Other", "-c", "user.email=other@elsewhere.tld",
            "commit", "-qm", "their work\n\nCo-authored-by: Someone <someone@else.tld>")
        r = prbranch.check(self.repo)
        self.assertEqual(r.code, EXIT_FINDING)

    def test_unresolvable_branch_is_invalid_not_clean(self):
        # git could not answer != "zero commits, nothing to push".
        r = prbranch.check(self.repo, branch="no-such-branch")
        self.assertEqual(r.code, EXIT_INVALID)

    def test_no_commits_ahead_is_clean(self):
        r = prbranch.check(self.repo)
        self.assertEqual(r.code, EXIT_CLEAN)

    def test_base_is_the_branch_actual_base_not_the_declared_default(self):
        # odysseus publishes `dev` as its default while contribution branches
        # are cut from `main`. Diffing against the declared default produced
        # 1925 "ahead" and ~40 other-authored commits reported as replayed
        # strays - all of it ordinary main history dev lacks.
        # Build that shape: a divergent `dev`, a branch cut from `master`.
        git(self.up, "checkout", "-qb", "dev")
        for i in range(3):
            with open(os.path.join(self.up, f"dev{i}.txt"), "w") as fh:
                fh.write("x\n")
            git(self.up, "add", "-A")
            git(self.up, "commit", "-qm", f"dev only {i}")
        git(self.up, "checkout", "-q", "master")
        git(self.repo, "fetch", "-q", "upstream")
        # Make the remote *declare* dev as its default.
        git(self.repo, "symbolic-ref", "refs/remotes/upstream/HEAD", "refs/remotes/upstream/dev")

        self._commit("Me", "me@mine.tld", "mine.txt")
        declared = G.default_branch(self.repo, "upstream")
        self.assertEqual(declared, "dev", "fixture did not set the declared default")

        base, cands = G.plausible_base(self.repo, "upstream", "fix/thing", declared)
        self.assertEqual(base, "master", f"picked the declared default over the real base: {cands}")

        r = prbranch.check(self.repo)
        self.assertEqual(r.data["base"], "upstream/master")
        self.assertEqual(r.code, EXIT_CLEAN, [f.detail for f in r.findings])
        self.assertTrue(
            any("not the declared default" in n for n in r.notes),
            f"picked a different base silently: {r.notes}",
        )

    def test_a_branch_cut_from_the_maintainer_branch_resolves_to_it(self):
        # odysseus runs two long-lived branches: `dev` is the maintainer /
        # integration branch and is the declared default, while contribution
        # branches are cut from `main`. BOTH modes have to resolve correctly -
        # a heuristic that always prefers the contribution base would be just as
        # wrong for maintainer work as trusting the default was for contributions.
        git(self.up, "checkout", "-qb", "dev")
        for i in range(3):
            with open(os.path.join(self.up, f"dev{i}.txt"), "w") as fh:
                fh.write("x\n")
            git(self.up, "add", "-A")
            git(self.up, "commit", "-qm", f"maintainer work {i}")
        git(self.up, "checkout", "-q", "master")
        git(self.repo, "fetch", "-q", "upstream")
        git(self.repo, "symbolic-ref", "refs/remotes/upstream/HEAD", "refs/remotes/upstream/dev")

        # Cut a branch from dev, the way direct repo work would.
        git(self.repo, "checkout", "-qB", "maint/thing", "upstream/dev")
        with open(os.path.join(self.repo, "m.txt"), "w") as fh:
            fh.write("x\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "maintainer change")

        base, cands = G.plausible_base(self.repo, "upstream", "maint/thing", "dev")
        self.assertEqual(base, "dev", f"maintainer branch did not resolve to dev: {cands}")

        r = prbranch.check(self.repo, branch="maint/thing")
        self.assertEqual(r.data["base"], "upstream/dev")
        self.assertEqual(r.code, EXIT_CLEAN, [f.detail for f in r.findings])
        self.assertFalse(
            any("not the declared default" in n for n in r.notes),
            "warned about a base change that did not happen",
        )

    def test_declared_default_wins_when_it_is_the_nearest(self):
        # Discriminating: do not wander off the declared default for no reason.
        self._commit("Me", "me@mine.tld", "mine.txt")
        base, _ = G.plausible_base(self.repo, "upstream", "fix/thing", "master")
        self.assertEqual(base, "master")

    def test_repo_branch_policy_is_surfaced_when_transcribed(self):
        # The git graph says which branch you ARE on. It cannot say which branch
        # this KIND of work belongs on - that is prose a project states
        # elsewhere. odysseus's owner: dev for normal work, main for security
        # fixes. A divergence heuristic would bless a security fix cut from dev.
        import json as _json
        rd = tempfile.mkdtemp()
        os.environ["CROSSCHECK_REPOS"] = rd
        try:
            url = git(self.repo, "remote", "get-url", "upstream").stdout.strip()
            with open(os.path.join(rd, "fixture.json"), "w") as fh:
                _json.dump({
                    "repo": "fixture",
                    "match": os.path.basename(url),
                    "branch_policy": {
                        "quote": "dev for normal work, main for security fixes",
                        "rules": [{"base": "master", "for": "security", "note": "security fixes belong here"}],
                    },
                    "push_policy": {"push_to_origin": False, "note": "we push nothing here"},
                }, fh)
            self._commit("Me", "me@mine.tld", "mine.txt")
            r = prbranch.check(self.repo)
            joined = " ".join(r.notes)
            self.assertIn("dev for normal work, main for security fixes", joined)
            self.assertIn("security fixes belong here", joined)
            self.assertIn("we push nothing here", joined)
        finally:
            os.environ.pop("CROSSCHECK_REPOS", None)

    def test_no_policy_file_means_no_policy_noise(self):
        # Discriminating: a repo with no transcribed policy must stay quiet.
        rd = tempfile.mkdtemp()
        os.environ["CROSSCHECK_REPOS"] = rd
        try:
            self._commit("Me", "me@mine.tld", "mine.txt")
            r = prbranch.check(self.repo)
            self.assertFalse(any("policy:" in n for n in r.notes), r.notes)
        finally:
            os.environ.pop("CROSSCHECK_REPOS", None)

    def test_not_a_repo_is_invalid(self):
        self.assertEqual(prbranch.check(tempfile.mkdtemp()).code, EXIT_INVALID)

    def test_unknown_base_is_invalid_not_guessed(self):
        # Explicitly asking for a branch that does not exist must not silently
        # fall back to some other base.
        r = prbranch.check(self.repo, base="does-not-exist")
        self.assertEqual(r.code, EXIT_INVALID)

    def test_no_remote_is_invalid(self):
        solo = tempfile.mkdtemp()
        git(solo, "init", "-q")
        git(solo, "config", "user.email", "a@b.c")
        git(solo, "config", "user.name", "a")
        with open(os.path.join(solo, "x"), "w") as fh:
            fh.write("1")
        git(solo, "add", "-A")
        git(solo, "commit", "-qm", "x")
        self.assertEqual(prbranch.check(solo).code, EXIT_INVALID)


class TestRemoteIsAskedOnlyWhenItMatters(unittest.TestCase):
    """<remote>/HEAD is unset, so the declared default is unknown locally.

    A remote that accepts and never replies costs the whole ls-remote timeout.
    Skipping the question is only allowed when no answer could change the base,
    so most of these tests are about still asking.
    """

    def setUp(self):
        self.up = tempfile.mkdtemp()
        git(self.up, "init", "-q", "--initial-branch=main")
        git(self.up, "config", "user.email", "maintainer@upstream.tld")
        git(self.up, "config", "user.name", "Maintainer")
        self._up_commit("base")

    def _up_commit(self, msg):
        git(self.up, "commit", "-q", "--allow-empty", "-m", msg)

    def _up_branch(self, name, commits=1):
        """A branch on the remote, `commits` past main."""
        git(self.up, "checkout", "-qb", name, "main")
        for i in range(commits):
            self._up_commit(f"{name} {i}")
        git(self.up, "checkout", "-q", "main")

    def _clone(self, *refspecs, remote="origin", start="main"):
        """Fetch into a fresh repo. `git fetch` alone may set <remote>/HEAD."""
        repo = tempfile.mkdtemp()
        git(repo, "init", "-q", "--initial-branch=scratch")
        git(repo, "config", "user.email", "me@mine.tld")
        git(repo, "config", "user.name", "Me")
        git(repo, "remote", "add", remote, self.up)
        for spec in refspecs or ("*",):
            git(repo, "fetch", "-q", remote, f"+refs/heads/{spec}:refs/remotes/{remote}/{spec}")
        git(repo, "symbolic-ref", "--delete", f"refs/remotes/{remote}/HEAD", check=False)
        if start:
            git(repo, "checkout", "-q", "--no-track", "-b", "fix/thing", f"refs/remotes/{remote}/{start}")
            git(repo, "commit", "-q", "--allow-empty", "-m", "mine")
        return repo

    def _check(self, repo, **kw):
        """(result, times the remote was asked), checked against always asking."""
        asked = []
        real, start = G.run, G._start_ls_remote

        def spy(argv, **k):
            if "ls-remote" in argv:
                asked.append(argv)
            return real(argv, **k)

        def spy_start(*a):
            asked.append(a)
            return start(*a)

        def always_ask(path, remote, branch):
            declared = G.default_branch(path, remote)
            return *G.plausible_base(path, remote, branch, declared), declared, None

        with mock.patch.object(G, "run", spy), mock.patch.object(G, "_start_ls_remote", spy_start):
            r = prbranch.check(repo, **kw)
        with mock.patch.object(G, "resolve_base", always_ask):
            always = prbranch.check(repo, **kw)
        self.assertEqual(r.code, always.code)
        self.assertEqual(r.data.get("base"), always.data.get("base"))
        self.assertEqual(
            [(f.what, f.where) for f in r.findings],
            [(f.what, f.where) for f in always.findings],
        )
        return r, len(asked)

    def _hung(self, repo):
        """Point origin at a listener that accepts and never replies."""
        srv = socket.socket()
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        srv.setblocking(False)
        git(repo, "remote", "set-url", "origin", f"git://127.0.0.1:{srv.getsockname()[1]}/x")
        return srv

    def assertUnverified(self, r):
        self.assertTrue(any("not verified" in n for n in r.notes), r.notes)
        self.assertFalse(any("not the declared default" in n for n in r.notes), r.notes)
        self.assertEqual({c["declared"] for c in r.data["base_candidates"]}, {None})

    # -- proven: the remote is left alone ---------------------------------

    def test_hung_remote_is_never_contacted_when_the_base_is_settled(self):
        repo = self._clone()
        srv = self._hung(repo)
        # Not 45s: if this regresses, fail on the accept() below instead.
        with mock.patch.object(G, "_ASK_TIMEOUT", 5):
            r = prbranch.check(repo)
        with self.assertRaises(BlockingIOError, msg="the remote was contacted"):
            srv.accept()
        self.assertEqual(r.code, EXIT_CLEAN, [f.what for f in r.findings])
        self.assertEqual(r.data["base"], "origin/main")
        self.assertUnverified(r)

    def test_strictly_nearest_candidate_needs_no_answer(self):
        self._up_branch("dev", 3)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/dev")
        r, asked = self._check(self._clone())
        self.assertEqual((r.data["base"], asked), ("origin/main", 0))
        self.assertUnverified(r)

    def test_unfetched_default_cannot_be_picked_so_is_not_asked_for(self):
        # Single-branch clone / narrow refspec: the default exists only over
        # there. It does not resolve here, so asking never could select it.
        self._up_branch("trunk-next")
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/trunk-next")
        r, asked = self._check(self._clone("main"))
        self.assertEqual((r.data["base"], asked), ("origin/main", 0))
        self.assertUnverified(r)

    def test_remote_name_with_a_slash(self):
        r, asked = self._check(self._clone(remote="team/fork"))
        self.assertEqual((r.data["base"], asked), ("team/fork/main", 0))

    def test_slashed_branches_are_never_looked_up_so_do_not_ask(self):
        # Even one that is nearer than main: today's code cuts any answer to
        # its last segment. If that is ever fixed, this must start asking.
        self._up_branch("release/1.x", 2)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/release/1.x")
        r, asked = self._check(self._clone(start="release/1.x"))
        self.assertEqual((r.data["base"], asked), ("origin/main", 0))

    def test_foreign_commit_is_still_found_without_asking(self):
        repo = self._clone()
        git(repo, "-c", "user.email=other@elsewhere.tld", "commit", "-q", "--allow-empty", "-m", "theirs")
        r, asked = self._check(repo)
        self.assertEqual((r.code, asked), (EXIT_FINDING, 0))

    # -- unproven: ask exactly as before ----------------------------------

    def test_unlisted_branch_still_asks_and_can_win(self):
        self._up_branch("next", 2)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/next")
        r, asked = self._check(self._clone(start="next"))
        self.assertEqual((r.data["base"], asked), ("origin/next", 1))

    def test_tie_still_asks_and_the_declared_default_wins(self):
        git(self.up, "branch", "dev")
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/dev")
        r, asked = self._check(self._clone())
        self.assertEqual((r.data["base"], asked), ("origin/dev", 1))
        self.assertEqual(
            [(c["branch"], c["declared"]) for c in r.data["base_candidates"]],
            [("dev", True), ("main", False)],
        )

    def test_asking_after_a_tie_does_not_count_the_candidates_again(self):
        # On a base 150k commits back each count takes about a second.
        git(self.up, "branch", "dev")
        repo = self._clone()
        with mock.patch.object(G, "_divergence", wraps=G._divergence) as counted:
            prbranch.check(repo)
        self.assertEqual(counted.call_count, len(G._FALLBACK_BRANCHES))

    def test_slashed_default_that_truncates_onto_a_local_branch_still_asks(self):
        # The answer `release/next` is cut to `next`, a different local branch.
        self._up_branch("release/next", 5)
        self._up_branch("next", 2)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/release/next")
        r, asked = self._check(self._clone(start="next"))
        self.assertEqual((r.data["base"], asked), ("origin/next", 1))

    def test_other_remote_nested_under_this_name_still_asks(self):
        # refs/remotes/team/fork/HEAD answers to `team/fork`.
        self._up_branch("fork")
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/fork")
        repo = self._clone("main", remote="team")
        git(repo, "update-ref", "refs/remotes/team/fork/HEAD", "HEAD")
        r, asked = self._check(repo)
        self.assertEqual((r.data["base"], asked), ("team/fork", 1))

    def test_short_name_outside_refs_remotes_still_asks(self):
        # `origin/next` is a short name. A tag or local branch answers to it as
        # readily as a remote-tracking ref, and today's code would pick it.
        self._up_branch("next")
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/next")
        for ref in ("refs/tags/origin/next", "refs/heads/origin/next", "refs/origin/next"):
            with self.subTest(ref=ref):
                repo = self._clone("main")
                git(repo, "update-ref", ref, "HEAD")
                r, asked = self._check(repo)
                self.assertEqual((r.data["base"], asked), ("origin/next", 1))

    # -- other names exist: ask, and score them only while it is overdue ---

    def test_prompt_answer_is_used_and_nothing_else_is_scored(self):
        self._up_branch("next", 3)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/next")
        with mock.patch.object(G, "_divergence", wraps=G._divergence) as counted:
            r, asked = self._check(self._clone())
        self.assertEqual((r.data["base"], asked), ("origin/main", 1))
        self.assertTrue(any("declared default next is" in n for n in r.notes), r.notes)
        self.assertFalse(any("not verified" in n for n in r.notes), r.notes)
        # `next` once per check, as the declared default. Not a second time.
        self.assertEqual([c.args[1] for c in counted.call_args_list].count("origin/next"), 2)

    def _overdue(self, repo, timeout=45):
        """check() against a hung remote. Returns (result, the ls-remote used)."""
        srv, started, start = self._hung(repo), [], G._start_ls_remote
        with mock.patch.object(G, "_PATIENCE", 0.3), mock.patch.object(G, "_ASK_TIMEOUT", timeout), \
                mock.patch.object(G, "_start_ls_remote", lambda *a: started.append(start(*a)) or started[-1]):
            r = prbranch.check(repo)
        srv.accept()[0].close()  # it really was asked
        self.assertEqual(len(started), 1)
        self.assertIsNotNone(started[0].returncode, "left ls-remote running")
        return r

    def test_hung_remote_is_abandoned_once_every_other_name_is_further(self):
        self._up_branch("next", 3)
        self._up_branch("v2")
        r = self._overdue(self._clone())
        self.assertEqual((r.code, r.data["base"]), (EXIT_CLEAN, "origin/main"))
        self.assertUnverified(r)
        self.assertTrue(any("had not answered" in n for n in r.notes), r.notes)

    def test_hung_remote_gets_its_full_time_when_another_name_is_nearer_or_tied(self):
        # Tied counts: as the declared default it would win the tie.
        self._up_branch("nearer")
        git(self.up, "branch", "tied", "main")
        for spec, start in (("nearer", "nearer"), ("tied", "main")):
            with self.subTest(spec):
                repo = self._clone("main", spec, start=start)
                t = time.monotonic()
                r = self._overdue(repo, timeout=1.5)
                self.assertGreaterEqual(time.monotonic() - t, 1.5)
                self.assertEqual(r.data["base"], "origin/main")
                self.assertFalse(any("not verified" in n for n in r.notes), r.notes)

    def test_late_answer_still_wins_over_an_unfinished_proof(self):
        self._up_branch("next", 2)
        git(self.up, "symbolic-ref", "HEAD", "refs/heads/next")
        repo = self._clone(start="next")

        def late(path, remote, out):
            return subprocess.Popen(
                ["sh", "-c", 'sleep 1; exec git -C "$0" ls-remote --symref "$1" HEAD', path, remote],
                stdout=out, stderr=subprocess.DEVNULL)

        with mock.patch.object(G, "_PATIENCE", 0.1), mock.patch.object(G, "_start_ls_remote", late):
            r = prbranch.check(repo)
        self.assertEqual(r.data["base"], "origin/next")

    # -- nothing settled: ask exactly as before ----------------------------

    def test_no_candidates_still_asks(self):
        repo = self._clone()
        git(repo, "update-ref", "-d", "refs/remotes/origin/main")
        r, asked = self._check(repo)
        self.assertEqual((r.code, asked), (EXIT_INVALID, 1))

    def test_unknown_branch_still_asks_and_is_invalid(self):
        r, asked = self._check(self._clone(), branch="no-such-branch")
        self.assertEqual((r.code, asked), (EXIT_INVALID, 1))

    def test_unreachable_remote_in_an_unproven_repo_falls_back_as_before(self):
        self._up_branch("next", 2)
        repo = self._clone()
        git(repo, "remote", "set-url", "origin", os.path.join(self.up, "gone"))
        r, asked = self._check(repo)
        self.assertEqual((r.data["base"], asked), ("origin/main", 1))


if __name__ == "__main__":
    unittest.main()
