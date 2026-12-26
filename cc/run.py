"""Subprocess runner. argv lists only, always a timeout, never a shell.

crosscheck flags `shell=True` sinks in other people's code, so it does not get
to have one. There is no `cmd: str` overload on purpose - if you cannot express
it as a list, you are building a shell string. >:[
"""

from __future__ import annotations

import os
import selectors
import shutil
import subprocess
import time
from dataclasses import dataclass

DEFAULT_TIMEOUT = 120

# How often a `leftover_grace` run asks "has the direct child exited?" while
# its pipes are open. Only the leftover case ever waits on this: a normal run
# ends on pipe EOF, which wakes the selector immediately.
_EXIT_POLL = 0.1

# The selector subprocess itself uses on POSIX, rather than DefaultSelector:
# on macOS that would be kqueue, a second mechanism with nothing to gain here.
_PipeSelector = getattr(selectors, "PollSelector", selectors.SelectSelector)


@dataclass
class Proc:
    argv: list[str]
    code: int
    out: str
    err: str
    timed_out: bool = False
    # The child exited, but something it started still held its output pipe
    # when we stopped waiting. `out`/`err` may be incomplete. With `timed_out`
    # as well, it was the timeout that ended the wait, and `code` is 124.
    leftover: bool = False

    @property
    def ok(self) -> bool:
        return self.code == 0 and not self.timed_out and not self.leftover

    def text(self) -> str:
        return (self.out or "") + (self.err or "")


def have(tool: str) -> bool:
    """Is this tool on PATH? Used to decide delegate-vs-declare-invalid."""
    return shutil.which(tool) is not None


def _decode(chunks: list[bytes], stream, errors: str) -> str:
    """Bytes to str the way subprocess's text mode does it."""
    text = b"".join(chunks).decode(stream.encoding, errors)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _run_with_grace(argv: list[str], cwd: str | None, timeout: int, env: dict, grace: float) -> Proc:
    """`subprocess.run`, except a leftover process cannot hold us to the timeout.

    subprocess.run waits for pipe EOF, and EOF needs EVERY holder of the pipe
    to close it - including a server the suite forgot to stop. So: drain both
    pipes as usual, and once the direct child is gone, give up after `grace`
    seconds with no output and no EOF. Output restarts the clock: something
    still printing may still be reporting results. The timeout bounds it all.
    The leftover process is not killed; it is not ours.

    One thread, both pipes: nothing can deadlock on a full pipe and there is
    no reader thread left blocked on a pipe that never closes.
    """
    deadline = time.monotonic() + timeout
    give_up = None  # set once the child is seen to have exited
    leftover = False
    with subprocess.Popen(
        argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, shell=False
    ) as p:
        try:
            chunks: dict = {p.stdout: [], p.stderr: []}
            with _PipeSelector() as sel:
                for stream in chunks:
                    sel.register(stream, selectors.EVENT_READ)
                next_poll = 0.0
                while sel.get_map():
                    now = time.monotonic()
                    if now >= deadline:
                        if p.poll() is not None:
                            return Proc(argv, 124, "", f"timed out after {timeout}s", timed_out=True, leftover=True)
                        raise subprocess.TimeoutExpired(argv, timeout)
                    if give_up is None and now >= next_poll:
                        next_poll = now + _EXIT_POLL
                        if p.poll() is not None:
                            give_up = now + grace
                    wake = min(deadline, next_poll if give_up is None else give_up)
                    ready = sel.select(max(0.0, wake - now))
                    for key, _ in ready:
                        data = os.read(key.fd, 32768)
                        if data:
                            chunks[key.fileobj].append(data)
                        else:
                            sel.unregister(key.fileobj)
                    if give_up is not None:
                        # Judged only after a look that found nothing to read,
                        # so an EOF already waiting always beats the clock.
                        now = time.monotonic()
                        if ready:
                            give_up = now + grace
                        elif now >= give_up:
                            leftover = True
                            break
            # Pipes closed is not the same as exited; the timeout still rules.
            p.wait(timeout=max(0.0, deadline - time.monotonic()))
            # A cut-off read can end mid-character. That must surface as
            # `leftover`, not as a UnicodeDecodeError.
            out, err = (
                _decode(chunks.pop(s), s, "replace" if leftover else s.errors) for s in (p.stdout, p.stderr)
            )
        except BaseException:
            # Same as subprocess.run: never leave the child running. `with`
            # closes the pipes and reaps it.
            p.kill()
            raise
    return Proc(argv=argv, code=p.returncode, out=out, err=err, leftover=leftover)


def run(
    argv: list[str],
    cwd: str | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    env: dict | None = None,
    stdin: str | None = None,
    inherit_env: bool = True,
    leftover_grace: float | None = None,
) -> Proc:
    """Run argv. `inherit_env=False` gives the child ONLY what you pass.

    That flag exists for one reason: when we execute code that came out of a
    cloned repo, an in-process sandbox is not a boundary you can lean on. The
    boundary that holds is the child never receiving the secrets in the first
    place. Nothing to steal beats trying to stop the stealing. (¬‿¬)

    `leftover_grace` is opt-in: once argv itself has exited, stop waiting for
    whatever it left holding the output pipe after this many seconds of
    silence, and return with `leftover=True`. Without it, that wait lasts the
    whole timeout. A leftover that keeps printing still gets the whole timeout.
    Ignored on Windows, where a pipe cannot be select()ed.
    """
    if not isinstance(argv, (list, tuple)) or not argv:
        raise TypeError("argv must be a non-empty list - no shell strings here")
    if leftover_grace is not None and stdin is not None:
        raise ValueError("leftover_grace does not support stdin")
    argv = [str(a) for a in argv]

    if inherit_env:
        full_env = os.environ.copy()
    else:
        # PATH so the interpreter resolves; nothing else carries over.
        full_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if env:
        full_env.update(env)

    try:
        if leftover_grace is not None and os.name == "posix":
            return _run_with_grace(argv, cwd, timeout, full_env, leftover_grace)
        p = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=full_env,
            input=stdin,
            shell=False,
        )
    except subprocess.TimeoutExpired as e:
        # A timeout is never "clean". Callers turn this into INVALID. 💀
        return Proc(
            argv=argv,
            code=124,
            out=(e.stdout or "") if isinstance(e.stdout, str) else "",
            err=f"timed out after {timeout}s",
            timed_out=True,
        )
    except FileNotFoundError:
        return Proc(argv=argv, code=127, out="", err=f"not found: {argv[0]}")
    except PermissionError:
        return Proc(argv=argv, code=126, out="", err=f"not executable: {argv[0]}")

    return Proc(argv=argv, code=p.returncode, out=p.stdout or "", err=p.stderr or "")
