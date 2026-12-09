"""A cache for the tmux badges, so a compiled reader can print them.

`bouncer profile --as tmux` and `bouncer activity --as tmux` run on every
tmux status refresh, in every lane. A Python start costs far more than the
answer, so each run with `--cwd` also writes what it printed to a small
cache file, together with every file it looked at (its stat at the time).
badge/bouncer-badge.c prints from that cache while none of those files has
changed, and runs the Python command otherwise, which writes a new one.

The files are not listed by hand. `Recorder` notes every path the command
stats, lstats, opens or lists while it runs, so a new config file or rule
cannot be missed. The one file left out on purpose is the project's
decision log: it changes on every call, so the reader renders the activity
strip from the log itself, with the colours and width cached here.
"""

import builtins
import io
import os
import stat as _stat
from contextlib import contextmanager
from pathlib import Path

VERSION = "BBADGE1"


def cache_dir() -> Path:
    return Path.home() / ".cache" / "bouncer" / "badge"


def fnv1a64(data: bytes) -> str:
    """The cache file's name. Simple, so the C reader computes the same."""
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def cache_path(kind: str, cwd: str, width: int | None = None) -> Path:
    key = f"{kind}\0{cwd}" + ("" if width is None else f"\0{width}")
    return cache_dir() / fnv1a64(key.encode("utf-8", "surrogateescape"))


class Recorder:
    """Every path looked at, with its stat when first looked at."""

    def __init__(self):
        self.deps: dict[tuple[str, str], tuple | None] = {}

    def note(self, path, follow: bool = True, listed: bool = False) -> None:
        """`S` stat, `L` lstat, `D` a listed folder. A folder that was only
        stat'ed matters as a folder, not for what is in it, so the reader
        checks its type and inode only; a listed one, its mtime too."""
        if isinstance(path, int) or path is None:
            return
        try:
            p = os.path.abspath(os.fsdecode(path))
        except (TypeError, ValueError):
            return
        key = (p, "D" if listed else "S" if follow else "L")
        if key in self.deps:
            return
        try:
            st = (_REAL["stat"] if follow else _REAL["lstat"])(p)
            self.deps[key] = (_stat.S_IFMT(st.st_mode), st.st_mtime_ns,
                              st.st_size, st.st_ino, st.st_ctime_ns)
        except OSError:
            self.deps[key] = None


_REAL = {"stat": os.stat, "lstat": os.lstat, "open": builtins.open,
         "os_open": os.open, "listdir": os.listdir, "scandir": os.scandir}


@contextmanager
def recording():
    rec = Recorder()

    def stat(path, *a, **k):
        rec.note(path, k.get("follow_symlinks", True))
        return _REAL["stat"](path, *a, **k)

    def lstat(path, *a, **k):
        rec.note(path, False)
        return _REAL["lstat"](path, *a, **k)

    def open_(file, *a, **k):
        rec.note(file)
        return _REAL["open"](file, *a, **k)

    def os_open(path, *a, **k):
        rec.note(path)
        return _REAL["os_open"](path, *a, **k)

    def listdir(path=".", *a, **k):
        rec.note(path, listed=True)
        return _REAL["listdir"](path, *a, **k)

    def scandir(path=".", *a, **k):
        rec.note(path, listed=True)
        return _REAL["scandir"](path, *a, **k)

    patches = [(os, "stat", stat), (os, "lstat", lstat),
               (builtins, "open", open_), (io, "open", open_),
               (os, "open", os_open), (os, "listdir", listdir),
               (os, "scandir", scandir)]
    saved = [(m, n, getattr(m, n)) for m, n, _ in patches]
    for m, n, f in patches:
        setattr(m, n, f)
    try:
        yield rec
    finally:
        for m, n, f in saved:
            setattr(m, n, f)


def _field(name: str, value: str) -> bytes:
    raw = value.encode("utf-8", "surrogateescape")
    return f"{name} {len(raw)} ".encode() + raw + b"\n"


def write(kind: str, cwd: str, rec: Recorder, out: str, *,
          key_width: int | None = None, width: int | None = None,
          mode: str = "fixed",
          log: Path | None = None, colors: dict[str, str] | None = None,
          reset: str = "", brk: str = "") -> None:
    """Write the cache for one badge. Never raises: a missing cache only
    means the next refresh runs Python again."""
    try:
        skip = {str(log)} if log else set()
        d = cache_dir()
        skip.add(str(d))
        parts = [VERSION.encode() + b"\n", _field("cwd", cwd),
                 f"kind {kind}\n".encode()]
        if kind == "activity":
            if not isinstance(width, int) or isinstance(width, bool):
                return                  # Python's own oddity: no cache
            parts.append(f"width {width}\n".encode())
        for (path, how), st in sorted(rec.deps.items()):
            if path in skip or path.startswith(str(d) + os.sep):
                continue
            if st is None:
                head = f"dep {how} 0 0 0 0 0 0 "
            else:
                head = f"dep {how} 1 " + " ".join(map(str, st)) + " "
            parts.append(head.encode() + _field("p", path))
        parts.append(_field("out", out))
        parts.append(f"mode {mode}\n".encode())
        if mode == "strip":
            parts.append(_field("log", str(log)))
            parts.append(_field("reset", reset))
            parts.append(_field("brk", brk))
            for decision, style in sorted((colors or {}).items()):
                parts.append(_field("color", decision) + _field("style", style))
        parts.append(b"end\n")
        d.mkdir(parents=True, exist_ok=True)
        target = cache_path(kind, cwd, key_width)
        tmp = target.with_name(f".{target.name}.{os.getpid()}")
        with _REAL["open"](tmp, "wb") as f:
            f.write(b"".join(parts))
        os.chmod(tmp, _stat.S_IRUSR | _stat.S_IWUSR)
        os.replace(tmp, target)
    except Exception:
        pass
