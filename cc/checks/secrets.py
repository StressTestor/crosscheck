"""secrets - point the scanners you already have at the stuff nobody scans.

gitleaks and trufflehog are installed and Joe runs them by hand on targets. The
gap is not detection, it is aim: report drafts, evidence directories and
vault-bound notes never get scanned, and the vault auto-commit hook pushes to
GitHub on every write. A live key pasted into an evidence note leaves the
machine before anyone re-reads it. XX

So this module reimplements nothing. It shells out to the installed scanners
and aims them at the surfaces that actually leak.

Judgment calls:
1. No scanner installed is INVALID, never CLEAN. An unrun scanner prints the
   same nothing as a clean scan.
2. Directories are scanned with `--no-git` so an evidence dir that is not a
   repo still gets read.
3. Findings are reported with the secret REDACTED. This tool must never be the
   thing that copies a live key into a log or a JSON envelope.
4. One file may be nominated as the submission target (--allow), because the
   report itself legitimately quotes the finding. Everything else is hostile
   territory.
5. Two or more FILE arguments share one gitleaks run, over a private directory
   of symlinks. gitleaks costs ~50ms to start and ~0 to scan a small note, so
   one process per file was nearly all startup. Anything the symlink view could
   make gitleaks treat differently from the bare file keeps its own process,
   and a planted canary has to come back before a quiet run counts as a scan.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile

from ..result import Result, Finding
from ..run import Proc, run, have

CHECK = "secrets"

# One gitleaks run gets this long, whether it was handed one file or a batch.
SCAN_TIMEOUT = 600

# What one batch may hold. The byte cap is what keeps the shared timeout honest:
# a batch is never more work than a single 16 MB file argument, which has always
# had the same 600s. Measured worst case (dense matches, one core) is ~4 CPU
# seconds per MB, so a full batch needs about a minute. A bigger file never
# joins a batch. The count cap bounds how many files one bad run can take down.
BATCH_BYTES = 16_000_000
BATCH_FILES = 250

# gitleaks reads up to 40 files at once and SILENTLY skips one it cannot open.
# Out of descriptors, a batch would drop files that a one-file run reads fine.
BATCH_MIN_FDS = 256


def _canary() -> str:
    """Filler in the shape of gitleaks' private-key rule. Not a key.

    Assembled at run time: `"a" + "b"` is folded into one constant in the .pyc,
    and a scan of this repo then flags our own bytecode. XX
    """
    edge = "-----{} PRIVATE KEY-----\n"
    return edge.format("BEGIN") + "crosscheck canary, not a key\n" * 4 + edge.format("END")


def _add_row(row: dict, path: str, r: Result, allow: list[str] | None) -> int:
    """Report one gitleaks row against the argument it belongs to."""
    # Suppress at the ROW, where we know it is a secret finding in
    # a file the report is allowed to quote. The old design deleted
    # findings AFTER the scan and rebuilt the code from scratch,
    # which also erased timeouts and launch failures - a gitleaks
    # timeout on an allowed file returned CLEAN. 💀
    rf = row.get("File") or ""
    if allow and os.path.realpath(os.path.join(path, rf) if not os.path.isabs(rf) else rf) in allow:
        # The path came out of the scanner's report, so it is
        # foreign text even when it names the file we allowed.
        r.note("one finding suppressed - it is in the nominated submission target:")
        r.note_foreign("gitleaks", rf)
        return 0
    # `where` used to carry File:StartLine straight from the
    # report - scanner-reported paths are foreign text, and a
    # crafted filename sat in a trusted field. `where` is now the
    # root WE were asked to scan; the location travels in foreign
    # with the rest of the report row. XX
    r.add(
        Finding(
            what="possible secret",
            where=path,
            fix="remove it, rotate it, and keep it out of anything the vault hook pushes",
        ).with_foreign(
            "gitleaks",
            f"{row.get('RuleID', 'unknown rule')} at "
            f"{row.get('File', '?')}:{row.get('StartLine', '?')}: {(row.get('Match') or '')}",
        )
    )
    return 1


def _add_exit(p: Proc, path: str, rows: list | None, r: Result) -> None:
    """Exit-code semantics, decided AFTER we know whether a report was readable.

    0 = clean, 2 = gitleaks found something. `rows is None` means we never
    parsed a report at all, so a bare exit 2 with no readable rows is gitleaks
    telling us it found secrets while we have nothing to show - reporting that
    as a clean scan is the exact false-CLEAN this suite exists to prevent. XX
    (An empty `rows` list, or rows fully suppressed by --allow, is a genuine
    clean answer and must NOT trip this.)
    """
    if p.code == 2 and rows is None:
        r.add(
            Finding(
                what="gitleaks reported findings but emitted no usable redacted report",
                where=path,
                fix="re-run gitleaks by hand; do not treat this as a clean scan",
                severity="invalid",
            ).with_foreign("gitleaks", p.text().strip()[-300:])
        )
    elif p.code not in (0, 2):
        r.add(
            Finding(
                what=f"gitleaks exited {p.code} without completing a scan",
                where=path,
                fix="fix the invocation; an unrun scanner is not a clean scanner",
                severity="invalid",
            ).with_foreign("gitleaks", p.text().strip()[-300:])
        )


def _gitleaks_dir(path: str, r: Result, allow: list[str] | None = None) -> int:
    """Scan a directory tree. Returns number of findings added."""
    # mkstemp, not a guessable name in a shared TMPDIR. A predictable path is a
    # symlink target, and this tool writes a report about secrets into it -
    # exactly the primitive you would not want to hand someone. (Also `hash()`
    # is per-process randomized, so the old name was not even stable.) XX
    fd, out_json = tempfile.mkstemp(prefix="cc-gitleaks-", suffix=".json")
    os.close(fd)
    p = run(
        [
            "gitleaks", "dir", path,
            "--no-banner", "--redact", "--exit-code", "2",
            "--report-format", "json", "--report-path", out_json,
        ],
        timeout=SCAN_TIMEOUT,
    )
    if p.timed_out:
        r.add(Finding(what="gitleaks timed out", where=path, severity="invalid"))
        return 0
    n = 0
    rows = None  # None = we never got a parseable report at all
    if os.path.isfile(out_json) and os.path.getsize(out_json) > 0:
        try:
            with open(out_json, "r", encoding="utf-8") as fh:
                rows = json.load(fh) or []
            for row in rows:
                n += _add_row(row, path, r, allow)
        except (OSError, ValueError) as e:
            r.add(Finding(what=f"could not read gitleaks report: {e}", severity="invalid"))
        finally:
            try:
                os.unlink(out_json)
            except OSError:
                pass
    else:
        try:
            os.unlink(out_json)
        except OSError:
            pass

    _add_exit(p, path, rows, r)
    return n


def _snapshot(path: str) -> tuple | None:
    """Identity of a file that may join a batch, or None if it must not.

    Today's `gitleaks dir <file>` and a symlink to that file differ in exactly
    these cases, so each of them keeps its own process:
    - the argument is a symlink: gitleaks skips it, but would follow ours;
    - a PARENT is a symlink: through ours, gitleaks judges its path allowlist
      on the resolved path. /notes/k.txt really living under node_modules/ is
      scanned today and would be silently skipped in a batch;
    - not a regular file: a FIFO or device has no size to budget for;
    - a name that is not UTF-8: the JSON report mangles it, so a row could not
      be checked against the argument it claims to be about.
    """
    try:
        path.encode("utf-8")
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or os.path.realpath(path) != path:
            return None
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _can_batch() -> bool:
    # A custom config can allowlist any path at all, including our temp one.
    if os.environ.get("GITLEAKS_CONFIG") or os.environ.get("GITLEAKS_CONFIG_TOML"):
        return False
    try:
        import resource
    except ImportError:
        return False  # not POSIX
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    return hard == resource.RLIM_INFINITY or hard >= BATCH_MIN_FDS


def _chunks(files: dict[str, tuple]) -> list[list[str]]:
    out: list[list[str]] = [[]]
    size = 0
    for path, snap in files.items():
        nbytes = snap[3]
        if nbytes > BATCH_BYTES:
            continue
        if out[-1] and (size + nbytes > BATCH_BYTES or len(out[-1]) >= BATCH_FILES):
            out.append([])
            size = 0
        out[-1].append(path)
        size += nbytes
    return [c for c in out if len(c) > 1]  # a batch of one saves nothing


def _gitleaks_batch(files: list[str], r_for: dict[str, Result], allow: list[str]) -> bool:
    """Scan files in one gitleaks run, reporting each into its own Result.

    Returns False, having reported nothing, if the symlink directory could not
    be built or gitleaks did not look inside it. The caller then scans the files
    one by one. Every other failure is INVALID for every file in the batch.
    """
    # mkdtemp is 0700. The links are numbered, so no argument's name can become
    # a .gitleaks.toml, a .gitleaksignore or an allowlisted path in here, and
    # the files themselves are never copied. The canary and the redacted report
    # sit next to the scanned directory, not in it.
    base = tempfile.mkdtemp(prefix="cc-gitleaks-")
    try:
        links = os.path.join(base, "links")
        canary = os.path.join(base, "canary")
        out_json = os.path.join(base, "report.json")
        by_link = {f"{i:06d}": f for i, f in enumerate(files)}
        # Highest number: gitleaks walks in order, so it gets there last.
        canary_link = f"{len(files):06d}"
        try:
            os.mkdir(links)
            with open(canary, "w", encoding="utf-8") as fh:
                fh.write(_canary())
            for name, target in [*by_link.items(), (canary_link, canary)]:
                os.symlink(target, os.path.join(links, name))
        except OSError:
            return False

        p = run(
            [
                "gitleaks", "dir", links, "--follow-symlinks",
                "--no-banner", "--redact", "--exit-code", "2",
                "--report-format", "json", "--report-path", out_json,
            ],
            timeout=SCAN_TIMEOUT,
        )
        if p.timed_out:
            for f in files:
                r_for[f].add(Finding(what="gitleaks timed out", where=f, severity="invalid"))
            return True

        rows = None
        why = ""
        try:
            with open(out_json, "r", encoding="utf-8") as fh:
                rows = json.load(fh) or []
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                rows, why = None, "not a list of findings"
        except (OSError, ValueError) as e:
            why = type(e).__name__
        if rows is None:
            for f in files:
                # Exit 0 is only an answer when there is a report to go with it.
                if p.code == 0:
                    r_for[f].add(Finding(what=f"could not read gitleaks report: {why}", where=f, severity="invalid"))
                _add_exit(p, f, rows, r_for[f])
            return True

        if p.code == 0 and not rows:
            # Not even the canary: the walk never got to our links. That is a
            # TMPDIR under an allowlisted path such as node_modules/, and it
            # exits 0 looking exactly like a clean scan. XX
            return False

        seen_canary = False
        stray = 0
        for row in rows:
            name = os.path.basename(str(row.get("SymlinkFile") or ""))
            if name == canary_link:
                seen_canary = True
            elif name in by_link and row.get("File") == by_link[name]:
                _add_row(row, by_link[name], r_for[by_link[name]], allow)
            else:
                stray += 1
        for f in files:
            if stray:
                r_for[f].add(
                    Finding(
                        what=f"gitleaks reported {stray} finding(s) that match no scanned file",
                        where=f,
                        fix="re-run on this file alone; do not treat this as a clean scan",
                        severity="invalid",
                    )
                )
            if p.code in (0, 2) and not seen_canary:
                r_for[f].add(
                    Finding(
                        what="gitleaks did not report the planted canary, so the batch scan proves nothing",
                        where=f,
                        fix="re-run on this file alone; do not treat this as a clean scan",
                        severity="invalid",
                    )
                )
            _add_exit(p, f, rows, r_for[f])
        return True
    finally:
        # Also on KeyboardInterrupt. rmtree unlinks symlinks, never follows them.
        shutil.rmtree(base, ignore_errors=True)


def _scan_files(paths: list[str], allow: list[str]) -> dict[str, Result]:
    """Batch what can be batched. A path missing from the answer was NOT scanned."""
    done: dict[str, Result] = {}
    if len(set(paths)) < 2 or not _can_batch():
        return done
    snaps = {p: s for p in dict.fromkeys(paths) if (s := _snapshot(p))}
    for chunk in _chunks(snaps):
        got = {f: Result(check=CHECK) for f in chunk}
        if not _gitleaks_batch(chunk, got, allow):
            break
        # gitleaks skips a link that went dead without a word, where today a
        # vanished file is a loud exit 1. So a file that moved or changed under
        # the scan gets its own run instead of the batch's answer.
        done.update({f: res for f, res in got.items() if _snapshot(f) == snaps[f]})
    return done


def _resolve_allow(allow: list[str], paths: list[str], r: Result) -> list[str]:
    """Resolve --allow against the SCANNED roots, not the process cwd.

    `cc secrets ./evidence --allow report.md` from anywhere but the scan
    directory silently allow-listed a path that did not exist, so the report's
    own legitimate finding was never suppressed - and the CLI help demonstrates
    exactly that bare-relative form. An --allow that matches nothing is a loud
    note, never a silent no-op.
    """
    out = []
    for a in allow:
        if os.path.isabs(a):
            out.append(os.path.realpath(a))
            continue
        cands = [os.path.realpath(a)]
        for p in paths:
            base = p if os.path.isdir(p) else os.path.dirname(p)
            cands.append(os.path.realpath(os.path.join(base, a)))
        hit = next((c for c in cands if os.path.exists(c)), None)
        if hit:
            out.append(hit)
        else:
            r.note(f"--allow {a!r} matched no file under the scanned paths - it is NOT suppressing anything")
    return out


def check(paths: list[str], allow: list[str] | None = None, history: bool = False) -> Result:
    r = Result(check=CHECK)
    allow = _resolve_allow(list(allow or []), [os.path.abspath(p) for p in paths], r)

    if not paths:
        return Result.invalid(CHECK, "no paths given", "cc secrets <dir-or-file> [...] [--allow report.md]")

    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        return Result.invalid(CHECK, f"path does not exist: {', '.join(missing)}")

    if not have("gitleaks"):
        return Result.invalid(
            CHECK,
            "gitleaks is not installed - refusing to report a clean scan that never ran",
            "brew install gitleaks",
        )

    r.data["scanned"] = [os.path.abspath(p) for p in paths]
    r.data["allowed"] = allow

    batched = _scan_files([ap for ap in map(os.path.abspath, paths) if not os.path.isdir(ap)], allow)

    total = 0
    for p in paths:
        ap = os.path.abspath(p)
        if os.path.isdir(ap):
            total += _gitleaks_dir(ap, r, allow)
            if history and os.path.isdir(os.path.join(ap, ".git")):
                g = run(["gitleaks", "git", ap, "--no-banner", "--redact", "--exit-code", "2"], timeout=900)
                if g.timed_out or g.code not in (0, 2):
                    # Only 0 and 2 are answers. Anything else means history was
                    # NOT scanned, and silence there reads exactly like clean.
                    r.add(
                        Finding(
                            what=f"gitleaks history scan did not complete (exit {g.code})",
                            where=ap,
                            fix="re-run: gitleaks git <path> --no-banner --redact",
                            severity="invalid",
                        ).with_foreign("gitleaks", g.text().strip()[-300:])
                    )
                elif g.code == 2:
                    r.add(
                        Finding(
                            what="secret found in git HISTORY (deleting the file does not remove it)",
                            where=ap,
                            fix="rotate the credential; rewriting history is not enough once it is pushed",
                        ).with_foreign("gitleaks", g.text().strip()[-300:])
                    )
        elif ap in batched:
            # Replayed here, not where it was scanned, so the report keeps
            # argument order and a path given twice is reported twice.
            for f in batched[ap].findings:
                r.add(f)
            r.notes.extend(batched[ap].notes)
        else:
            # Scan the FILE, not its parent. `gitleaks dir` takes a single file
            # fine. Scanning the parent meant `cc secrets ~/report.md` swept all
            # of $HOME, attributed strangers' files to your run, and put their
            # paths into a JSON envelope headed for an agent transcript - while
            # `data.scanned` claimed only the one file. >:[
            total += _gitleaks_dir(ap, r, allow)


    if not r.findings:
        r.note(f"gitleaks found nothing across {len(paths)} path(s)")

    if have("trufflehog"):
        r.note("trufflehog is installed; run it for verified-live keys: trufflehog filesystem <dir> --only-verified")
    return r
