#!/usr/bin/env python3
"""crosscheck - the mechanical half of the security work you keep re-remembering.

Runs standalone, in CI, or from an agent. Deterministic checks only: anything
that needs a model lives in the crosscheck skill and the crosscheck-adjudicate
workflow, and this CLI routes to it rather than guessing.

Exit codes (1 is reserved for an uncaught crash, so it can never read as a verdict):
    0 CLEAN     nothing to act on
    2 FINDING   something is wrong, named, with a fix
    3 INVALID   could not evaluate - never confuse this with clean
    4 JUDGMENT  a model or a human has to look; route it

Worst-of aggregation across checks: 3 > 2 > 4 > 0.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cc.result import Result, emit, worst, EXIT_INVALID  # noqa: E402
from cc import usage  # noqa: E402
from cc.checks import baseline, prbranch, ci, scope, secrets, vrp, enforce  # noqa: E402

ALL_CHECKS = ["baseline", "pr-branch", "ci", "scope", "secrets", "vrp", "enforce"]

# Profiles are sequencing, not new checks. Each is "what do I run before X".
PROFILES = {
    "oss-pr": ["pr-branch", "ci"],
    "odysseus-pr": ["pr-branch", "ci"],
    "bounty-presubmit": ["secrets", "vrp"],
    "repo-audit": ["ci", "secrets"],
}


def _p(path: str) -> str:
    return os.path.abspath(os.path.expanduser(path))


class _Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error - the same number as EXIT_FINDING.

    That made "you typed the command wrong" indistinguishable from "a real
    security finding was evaluated and found", one layer above dispatch. A
    usage error means NO check ran, which is INVALID. >:[
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"cc: {message}", file=sys.stderr)
        raise SystemExit(EXIT_INVALID)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="cc", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true", help="machine-readable envelope (same shape for every check)")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    def _sub(name, **kw):
        """Every subcommand also takes --json, not just the top level.

        `cc pr-branch <repo> --json` used to be a usage error because --json
        was global-only. That tripped the person who wrote it, which is enough
        evidence it would trip everyone else. argparse's `default=SUPPRESS`
        keeps the top-level value when the trailing form is absent.
        """
        p = sub.add_parser(name, **kw)
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                       help="machine-readable envelope")
        return p

    b = _sub("baseline", help="dirty-vs-clean failing-set diff: settle 'that failure is pre-existing'")
    b.add_argument("repo")
    b.add_argument("--timeout", type=int, default=900)
    b.add_argument("--leftover-grace", type=int, default=baseline.LEFTOVER_GRACE, metavar="SECONDS",
                   help="once the suite exits, how long a process it left holding its output may stay "
                        "silent before baseline gives up (default %(default)s)")
    b.add_argument("suite", nargs=argparse.REMAINDER, help="-- <suite command>")

    pb = _sub("pr-branch", help="catch replayed/stray commits before you push")
    pb.add_argument("repo")
    pb.add_argument("--branch")
    pb.add_argument("--remote")
    pb.add_argument("--base", help="override the resolved default branch")
    pb.add_argument("--max-commits", type=int, default=prbranch.SANE_COMMIT_CEILING)

    c = _sub("ci", help="Actions supply-chain pass (delegates to zizmor/actionlint), routes deep review")
    c.add_argument("repo")
    c.add_argument("--changed", default="", help="comma-separated changed files, to trigger routing")
    c.add_argument("--require-sast", action="store_true", help="INVALID if no Actions SAST is installed")
    c.add_argument("--no-audit", action="store_true")
    c.add_argument("--strict-suppressions", action="store_true", help="treat findings the repo suppressed as FINDINGs (use when auditing someone else's repo)")

    s = _sub("scope", help="is this host inside the program's declared scope (suffix-anchored)")
    s.add_argument("program")
    s.add_argument("hosts", nargs="+")

    sec = _sub("secrets", help="aim gitleaks at report drafts / evidence dirs / vault-bound notes")
    sec.add_argument("paths", nargs="+")
    sec.add_argument("--allow", action="append", default=[], help="file allowed to contain the finding (the report itself)")
    sec.add_argument("--history", action="store_true", help="also scan git history")

    v = _sub("vrp", help="is this vuln class fileable here - ask BEFORE building the PoC")
    v.add_argument("program")
    v.add_argument("vuln_class")
    v.add_argument("--max-age-days", type=int, default=vrp.DEFAULT_MAX_AGE_DAYS)
    v.add_argument("--tier", help="the target project's program tier (e.g. OT2), for the payout floor")

    rp = _sub("run", help="a named profile (sequencing only, no new checks)")
    rp.add_argument("profile", choices=sorted(PROFILES))
    rp.add_argument("repo", nargs="?", default=".")
    rp.add_argument("--body")
    rp.add_argument("--title")
    rp.add_argument("--program")
    rp.add_argument("--vuln-class")
    rp.add_argument("--changed", default="")
    rp.add_argument("--paths", nargs="*", default=[])

    e = _sub("enforce", help="RUNS a local target: does a declared control actually engage, and does the target admit it when it does not")
    e.add_argument("spec", help="spec name in specs/ (paths are refused - a spec is arbitrary argv)")
    e.add_argument("--only", action="append", default=[], help="run only these control names")
    e.add_argument("--dry-run", action="store_true", help="print the probes without executing them")
    e.add_argument("--timeout", type=int, default=120)
    e.add_argument("--record-red", action="store_true", help="record controls that FAIL here as proven-discriminating (run against a deliberately broken target)")
    e.add_argument("--override-sentinel", action="store_true", help="fire probes the local guard would DENY (fails closed by default; the override is recorded in the audit log)")

    d = _sub("decay", help="which checks have not fired - delete them")
    d.add_argument("--days", type=int, default=60)

    sub.add_parser("checks", help="list check names")
    return ap


def dispatch(a) -> list[Result]:
    if a.cmd == "baseline":
        argv = [x for x in (a.suite or []) if x != "--"]
        return [baseline.check(_p(a.repo), argv, timeout=a.timeout, leftover_grace=a.leftover_grace)]
    if a.cmd == "pr-branch":
        return [prbranch.check(_p(a.repo), a.branch, a.remote, a.base, a.max_commits)]
    if a.cmd == "ci":
        changed = [x.strip() for x in a.changed.split(",") if x.strip()]
        return [ci.check(_p(a.repo), changed, a.require_sast, not a.no_audit, a.strict_suppressions)]
    if a.cmd == "scope":
        return [scope.check(a.program, a.hosts)]
    if a.cmd == "secrets":
        return [secrets.check([_p(x) for x in a.paths], a.allow, a.history)]
    if a.cmd == "vrp":
        return [vrp.check(a.program, a.vuln_class, a.max_age_days, tier=a.tier)]
    if a.cmd == "enforce":
        return [enforce.check(a.spec, a.only, a.dry_run, a.timeout, a.record_red,
                              override_sentinel=a.override_sentinel)]
    if a.cmd == "run":
        return run_profile(a)
    raise ValueError(a.cmd)


def run_profile(a) -> list[Result]:
    out: list[Result] = []
    repo = _p(a.repo)
    changed = [x.strip() for x in a.changed.split(",") if x.strip()]
    for name in PROFILES[a.profile]:
        if name == "pr-branch":
            out.append(prbranch.check(repo))
        elif name == "ci":
            out.append(ci.check(repo, changed))
        elif name == "secrets":
            paths = [_p(x) for x in a.paths] or [repo]
            out.append(secrets.check(paths, [_p(a.body)] if a.body else []))
        elif name == "vrp":
            if not (a.program and a.vuln_class):
                out.append(Result.invalid("vrp", "profile needs --program and --vuln-class"))
            else:
                out.append(vrp.check(a.program, a.vuln_class))
    return out


def main(argv=None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)

    if a.cmd == "checks":
        if a.json:
            import json as _j
            print(_j.dumps({"checks": ALL_CHECKS, "profiles": PROFILES}, indent=2))
        else:
            for c in ALL_CHECKS:
                print(c)
        return 0

    if a.cmd == "decay":
        rep = usage.decay_report(ALL_CHECKS, days=a.days)
        if a.json:
            import json as _j
            print(_j.dumps(rep, indent=2))
            return 0
        print(f"usage log: {rep['log']}  ({rep['total_runs']} runs)")
        for row in rep["dead"]:
            print(f"  DEAD  {row['check']:<12} {row['verdict']}")
        for row in rep["cold"]:
            print(f"  COLD  {row['check']:<12} {row['verdict']}")
        for row in rep["live"]:
            print(f"  live  {row['check']:<12} runs={row['runs']} findings={row.get('findings', 0)} last={row['last']}")
        return 0

    try:
        results = dispatch(a)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_INVALID

    for r in results:
        usage.record(r.check, r.code)
    return emit(results, a.json)


if __name__ == "__main__":
    sys.exit(main())
