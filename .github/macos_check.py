"""Temporary. Compare main and the merged tree on macOS. Not for merging."""
import json, os, random, socket, string, subprocess, sys, tempfile, threading, time

NEW, BASE = os.path.realpath(os.getcwd()), os.path.realpath(sys.argv[1])
ROOT = tempfile.mkdtemp(prefix="mac-", dir=os.path.dirname(NEW))  # a real path: macOS /tmp and /var are symlinks
ENV = dict(os.environ, CROSSCHECK_USAGE_LOG=ROOT + "/usage.jsonl", PYTHONDONTWRITEBYTECODE="1", GIT_AUTHOR_NAME="t",
           GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")


def say(title, text):
    print(f"::notice title={title}::{text}", flush=True)


def go(tree, *args):
    t = time.time()
    p = subprocess.run([sys.executable, tree + "/crosscheck.py", *args], env=ENV, capture_output=True, text=True)
    return time.time() - t, p.returncode, p.stdout + p.stderr


def git(d, *a):
    subprocess.run(["git", "-C", d, *a], env=ENV, check=True, capture_output=True)


def repo(name):
    d = f"{ROOT}/{name}"
    os.mkdir(d)
    git(d, "init", "-q", "-b", "main")
    open(d + "/a.txt", "w").write("a\n")
    git(d, "add", ".")
    git(d, "commit", "-qm", "a")
    return d


srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(8)
held = []


def accept():
    while True:
        held.append(srv.accept())


threading.Thread(target=accept, daemon=True).start()
hung = repo("hung")
git(hung, "update-ref", "refs/remotes/origin/main", "HEAD")
git(hung, "checkout", "-qb", "feature")
git(hung, "commit", "-q", "--allow-empty", "-m", "b")
git(hung, "remote", "add", "origin", f"git://127.0.0.1:{srv.getsockname()[1]}/x.git")
dirty = [repo(f"dirty{i}") for i in range(4)]
for d in dirty:
    open(d + "/a.txt", "w").write("changed\n")

res = {}
quiet = ["sh", "-c", "sleep 40 & echo ok"]
chatty = ["sh", "-c", "(for i in 1 2 3 4 5 6 7; do sleep 2; echo tick; done) & echo ok"]
jobs = {
    "PR4 hung remote, main": (BASE, "pr-branch", hung),
    "PR4 hung remote, merged": (NEW, "pr-branch", hung),
    "PR6 silent leftover, main, 20s timeout": (BASE, "baseline", "--timeout", "20", dirty[0], "--", *quiet),
    "PR6 silent leftover, merged, 900s default": (NEW, "baseline", dirty[1], "--", *quiet),
    "PR6 printing leftover, merged": (NEW, "baseline", dirty[2], "--", *chatty),
}
ts = [threading.Thread(target=lambda k=k, a=a: res.__setitem__(k, go(*a))) for k, a in jobs.items()]
[t.start() for t in ts]
[t.join() for t in ts]
for name, tree in (("main", BASE), ("merged", NEW)):
    res[f"PR7 32 KB of newlines, {name}"] = go(tree, "baseline", dirty[3], "--", sys.executable, "-c", "print('\\n'*32768)")

many = f"{ROOT}/many"
os.mkdir(many)
files = [f"{many}/{i}.md" for i in range(60)]
for i, f in enumerate(files):
    open(f, "w").write(f"note {i}\n")
for name, tree in (("main", BASE), ("merged", NEW)):
    res[f"PR5 60 files, {name}"] = go(tree, "secrets", *files)
for k, (t, rc, out) in res.items():
    say(k, f"{t:.2f}s exit {rc}: {[ln.strip() for ln in out.splitlines() if ln.strip()][1][:110]}")

mix = f"{ROOT}/mix"
os.makedirs(mix + "/node_modules")
al = string.ascii_letters + string.digits
tok = lambda: 'github_token = "ghp_' + "".join(random.choices(al, k=36)) + '"\n'
names = ["plain.md", "sp ace.md", "caf\u00e9.md", "go.sum", "node_modules/k.js", "unreadable.md"]
for n in names:
    open(f"{mix}/{n}", "w").write(tok())
open(mix + "/clean.md", "w").write("nothing\n")
open(mix + "/deploy.tf", "w").write('password = "' + "".join(random.choices(al, k=18)) + '"\n')
os.chmod(mix + "/unreadable.md", 0)
os.symlink("plain.md", mix + "/link.md")
names += ["clean.md", "deploy.tf", "link.md"]


def verdicts(tree):
    _, rc, out = go(tree, "--json", "secrets", *[f"{mix}/{n}" for n in names])
    by = {}
    for f in json.loads(out[: out.rindex("}") + 1])["results"][0]["findings"]:
        by.setdefault(os.path.relpath(f["where"], mix), []).append(json.dumps(f, sort_keys=True))
    return rc, {k: sorted(v) for k, v in by.items()}


a, b = verdicts(BASE), verdicts(NEW)
say("PR5 mixed batch", f"exit main {a[0]} merged {b[0]}, identical={a == b}, found in {sorted(b[1])}")
sys.exit(a != b)
