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
   make gitleaks treat differently from the bare file keeps its own process.
   A batch only counts as a scan if a planted canary came back AND gitleaks'
   own byte count equals the size of every file we handed it. Anything less is
   rescanned in smaller pieces, so one bad file cannot condemn the rest.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import tempfile
import threading
import time
from contextlib import contextmanager

from ..result import Result, Finding
from ..run import Proc, run, have

CHECK = "secrets"

# One gitleaks run gets this long, whether it was handed one file or a batch.
SCAN_TIMEOUT = 600

# What one batch may hold. The byte cap is what keeps the shared timeout honest:
# a batch is never more work than a single 16 MB file argument, which has always
# had the same 600s. Measured worst case (dense matches, one core) is ~4 CPU
# seconds per MB, so a full batch needs about a minute. A bigger file never
# joins a batch. The count cap bounds how much one bad run costs to redo.
BATCH_BYTES = 16_000_000
BATCH_FILES = 250

# gitleaks reads up to 40 files at once and SILENTLY skips one it cannot open.
# The byte count catches that; this only avoids batches that are sure to fail.
BATCH_MIN_FDS = 256

# What redoing failed batches may cost, for the whole command. Past the split
# limit a failed group goes straight to one run per file; past the time limit
# whatever is left is INVALID. A rescan gets 60s plus 10s per MB, not 600s, so
# one file that hangs gitleaks cannot eat the time the others need.
RESCUE_SECONDS = 600
RESCUE_SPLITS = 16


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


def _gitleaks_dir(
    path: str, r: Result, allow: list[str] | None = None,
    timeout: float = SCAN_TIMEOUT, strict: bool = False,
) -> int:
    """Scan a directory tree. Returns number of findings added.

    `strict` is for a file whose batch already went wrong: silence is then not
    enough, gitleaks has to show it read the file (see _add_unproven).
    """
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
        timeout=timeout,
    )
    if p.timed_out:
        if strict:
            os.unlink(out_json)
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
    if strict:
        _add_unproven(p, path, rows, r)
    return n


def _bytes_scanned(p: Proc) -> int | None:
    """gitleaks' own count of content it read, or None if it did not say.

    Exact despite the `~`: it is the sum of every fragment handed to the rules,
    including files that a path allowlist then excuses. A file it could not
    open, or skipped as an archive or a binary, adds nothing.
    """
    said = re.findall(r"scanned ~(\d+) bytes", p.err or "")
    return int(said[-1]) if said else None


def _is_empty(path: str) -> bool:
    try:
        return os.path.getsize(path) == 0
    except OSError:
        return False  # gone since the scan; that is not a file with nothing in it


def _add_unproven(p: Proc, path: str, rows: list | None, r: Result) -> None:
    """INVALID if a run that exited like a clean scan did not read the file."""
    if (p.code == 0 and rows is None) or (p.code == 2 and rows == []):
        why = "gitleaks exited without a report that matches its exit code"
    elif p.code != 0 or rows or _bytes_scanned(p) != 0 or _is_empty(path):
        return
    else:
        # Zero bytes of a file that has some. Either gitleaks skips this kind
        # of file, which is its call to make, or it could not open it, which it
        # only ever admits by saying nothing. Ask it. The trace log can quote
        # unredacted candidates, so it is matched here and goes nowhere else.
        t = run(["gitleaks", "dir", path, "--no-banner", "--no-color", "--redact",
                 "--exit-code", "2", "--log-level", "trace"], timeout=60)
        if re.search(r"(?:DBG|TRC) skipping (?:archive|binary file|file: global allowlist)", t.err or ""):
            return
        why = "gitleaks exited clean without reading this file"
    r.add(
        Finding(
            what=why,
            where=path,
            fix="re-run on this file alone; do not treat this as a clean scan",
            severity="invalid",
        )
    )


# A guess at what gitleaks will skip, only to keep such files out of batches.
# Guessing wrong costs a rescan, never a file: the byte count will not add up.
_ARCHIVE_NAME = re.compile(r"\.(?:7z|br|bz2|gz|lz|mz|rar|sz|tar|xz|zip|zst|zz)", re.I)
_SKIPPED_HEADS = (b"%PDF", b"{\\rtf", b"%!PS", b"BZh", b"!<arch>", b"\x1f", b"MZ", b"\x7fELF")
_IMAGE_HEADS = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8")


def _snapshot(path: str) -> tuple | None:
    """Identity of a file that may join a batch, or None if it must not.

    Today's `gitleaks dir <file>` and a symlink to that file differ in exactly
    these cases, so each of them keeps its own process:
    - the argument is a symlink: gitleaks skips it, but would follow ours;
    - a PARENT is a symlink: through ours, gitleaks judges its path allowlist
      on the resolved path. /notes/k.txt really living under node_modules/ is
      scanned today and would be silently skipped in a batch;
    - not a regular file: a FIFO or device has no size to budget for;
    - we cannot read it, or gitleaks would skip it as an archive or a binary:
      it adds nothing to the byte count, so a batch could not prove it was seen;
    - a name that is not UTF-8: the JSON report mangles it, so a row could not
      be checked against the argument it claims to be about.
    """
    try:
        path.encode("utf-8")
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or os.path.realpath(path) != path:
            return None
        with open(path, "rb") as fh:
            head = fh.read(512)
    except (OSError, ValueError):
        return None
    if _ARCHIVE_NAME.search(os.path.basename(path)) or head.startswith(_SKIPPED_HEADS):
        return None
    if b"\0" in head and not head.startswith(_IMAGE_HEADS):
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


class _Terminated(BaseException):
    """SIGTERM or SIGHUP, turned into an unwind so the scratch dir is removed."""


class _Scratch:
    """A private temp directory that also goes away on SIGTERM and SIGHUP.

    Both normally kill Python on the spot, leaving the directory behind. Only
    while one exists, and only where the default action was in force, they
    unwind to here first. The default is then restored and the same signal sent
    again, so the process still dies OF THE SIGNAL, as its parent expects.
    """

    def __enter__(self) -> str:
        self.pending = 0
        self.armed = False
        self.old = []
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGHUP):
                if signal.getsignal(sig) == signal.SIG_DFL:
                    signal.signal(sig, self._on_signal)
                    self.old.append(sig)
        try:
            # mkdtemp is 0700.
            self.base = tempfile.mkdtemp(prefix="cc-gitleaks-")
        except BaseException:
            self._restore()
            raise
        self.armed = True
        if self.pending:
            self.__exit__()
        return self.base

    def _on_signal(self, sig, frame) -> None:
        self.pending = sig
        if self.armed:
            self.armed = False
            raise _Terminated()

    def _restore(self) -> None:
        for sig in self.old:
            signal.signal(sig, signal.SIG_DFL)
        if self.pending:
            os.kill(os.getpid(), self.pending)

    def __exit__(self, *exc) -> None:
        self.armed = False  # a signal from here on waits until we are done
        try:
            # rmtree unlinks symlinks, never follows them.
            shutil.rmtree(self.base, ignore_errors=True)
        finally:
            self._restore()


# How a batch went. Only OK carries an answer.
OK, FAILED, TIMED_OUT, UNUSABLE = "ok", "failed", "timed out", "unusable"


def _gitleaks_batch(
    files: list[str], nbytes: int, allow: list[str], timeout: float = SCAN_TIMEOUT
) -> tuple[str, dict[str, Result]]:
    """Scan files, `nbytes` in total, in one gitleaks run.

    UNUSABLE means batching itself does not work here: no symlinks, a TMPDIR
    gitleaks will not look into, or a version that does not count bytes.
    FAILED may still carry rows that did map to a file; they are kept in case
    that file never gets a rescan.
    """
    got = {f: Result(check=CHECK) for f in files}
    # The links are numbered, so no argument's name can become a .gitleaks.toml,
    # a .gitleaksignore or an allowlisted path in here, and the files themselves
    # are never copied. The canary and the redacted report sit next to the
    # scanned directory, not in it.
    with _Scratch() as base:
        links = os.path.join(base, "links")
        canary = os.path.join(base, "canary")
        out_json = os.path.join(base, "report.json")
        by_link = {f"{i:06d}": f for i, f in enumerate(files)}
        # Highest number: gitleaks walks in order, so it gets there last.
        canary_link = f"{len(files):06d}"
        try:
            os.mkdir(links)
            with open(canary, "w", encoding="utf-8") as fh:
                nbytes += fh.write(_canary())
            for name, target in [*by_link.items(), (canary_link, canary)]:
                os.symlink(target, os.path.join(links, name))
        except OSError:
            return UNUSABLE, got

        p = run(
            [
                "gitleaks", "dir", links, "--follow-symlinks",
                "--no-banner", "--redact", "--exit-code", "2",
                "--report-format", "json", "--report-path", out_json,
            ],
            timeout=timeout,
        )
        if p.timed_out:
            return TIMED_OUT, got
        try:
            with open(out_json, "r", encoding="utf-8") as fh:
                rows = json.load(fh) or []
        except (OSError, ValueError):
            return FAILED, got

    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return FAILED, got
    if p.code == 0 and not rows:
        # Not even the canary: the walk never got to our links. That is a
        # TMPDIR under an allowlisted path such as node_modules/, and it
        # exits 0 looking exactly like a clean scan. XX
        return UNUSABLE, got

    seen_canary = False
    stray = False
    for row in rows:
        name = os.path.basename(str(row.get("SymlinkFile") or ""))
        if name == canary_link:
            seen_canary = True
        elif name in by_link and row.get("File") == by_link[name]:
            _add_row(row, by_link[name], got[by_link[name]], allow)
        else:
            stray = True
    if stray or not seen_canary or p.code not in (0, 2):
        return FAILED, got
    scanned = _bytes_scanned(p)
    if scanned is None:
        return UNUSABLE, got
    # Each file adds at most its size, so an exact total is proof for every one.
    return (OK if scanned == nbytes else FAILED), got


class _FileScan:
    """Batch what can be batched. A path missing from `done` was NOT scanned."""

    def __init__(self, paths: list[str], allow: list[str]):
        self.allow = allow
        self.done: dict[str, Result] = {}
        self.seconds = float(RESCUE_SECONDS)
        self.splits = RESCUE_SPLITS
        self.snaps: dict[str, tuple] = {}
        if len(set(paths)) < 2 or not _can_batch():
            return
        self.snaps = {p: s for p in dict.fromkeys(paths) if (s := _snapshot(p))}
        usable = True
        for chunk in _chunks(self.snaps):
            if usable:
                state, got = _gitleaks_batch(chunk, self._size(chunk), allow)
                usable = state != UNUSABLE
            if usable:
                self._settle(chunk, state, got)
            else:
                for f in chunk:
                    self.done[f] = Result(check=CHECK)
                    _gitleaks_dir(f, self.done[f], allow, strict=True)

    def _size(self, files: list[str]) -> int:
        return sum(self.snaps[f][3] for f in files)

    def _settle(self, files: list[str], state: str, got: dict[str, Result]) -> None:
        """Accept a batch, or rescan it until each file has its own answer."""
        todo = [(files, state, got)]
        while todo:
            files, state, got = todo.pop(0)
            # gitleaks skips a link that went dead without a word, where today a
            # vanished file is a loud exit 1. So a file that moved or changed
            # under the scan gets its own run instead of the batch's answer.
            files = [f for f in files if _snapshot(f) == self.snaps[f]]
            if state == OK:
                self.done.update({f: got[f] for f in files})
                continue
            # Halving finds one bad file in a few quick runs. After a timeout it
            # would only hang again at every level, so go file by file.
            if state == TIMED_OUT or len(files) < 4 or self.splits <= 0:
                for f in files:
                    self.done[f] = self._rescan(f, got[f])
                continue
            self.splits -= 1
            mid = len(files) // 2
            for half in (files[:mid], files[mid:]):
                size = self._size(half)
                with self._timed(size) as limit:
                    if limit > 0:
                        again, new = _gitleaks_batch(half, size, self.allow, limit)
                    else:
                        again, new = TIMED_OUT, got
                todo.append((half, again, new))

    def _rescan(self, path: str, before: Result) -> Result:
        with self._timed(self.snaps[path][3]) as limit:
            if limit > 0:
                r = Result(check=CHECK)
                _gitleaks_dir(path, r, self.allow, timeout=limit, strict=True)
                return r
        return before.add(
            Finding(
                what="gitleaks failed on a batch holding this file, and time ran out before a rescan",
                where=path,
                fix="re-run on this file alone; do not treat this as a clean scan",
                severity="invalid",
            )
        )

    @contextmanager
    def _timed(self, nbytes: int):
        """Yield this run's time limit, then charge what it really took."""
        start = time.monotonic()
        try:
            yield min(self.seconds, 60 + nbytes / 100_000)
        finally:
            self.seconds -= time.monotonic() - start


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

    batched = _FileScan([ap for ap in map(os.path.abspath, paths) if not os.path.isdir(ap)], allow).done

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
