import json
from pathlib import Path

from ..activity import _render_activity
from ..config import _merged_config, project_has_bouncer, project_log_file


def _marker(c: str, decision: str, as_format: str) -> str:
    if as_format == "ansi":
        if decision == "error":
            return f"\033[31m{c}\033[0m"
        return f"\033[2m{c}\033[0m"
    if as_format == "json":
        return json.dumps([{"c": c, "d": decision}])
    if as_format == "tmux":
        if decision == "error":
            return f"#[fg=red]{c}#[default]"
        return f"#[dim]{c}#[default]"
    return c


def _project_marker(cwd_path: Path, as_format: str) -> str:
    if project_has_bouncer(cwd_path):
        if _merged_config(cwd_path).get("enabled", True):
            return _marker("○", "muted", as_format)
        return _marker("⊘", "error", as_format)
    return _marker("⊘", "muted", as_format)


def _print_project_marker(cwd_path: Path, as_format: str) -> None:
    print(_project_marker(cwd_path, as_format), end="")


def _project_entries(cwd_path: Path, width: int) -> list[dict]:
    log_file = project_log_file(cwd_path)
    if not log_file or not log_file.exists():
        return []

    entries: list[dict] = []
    try:
        lines = log_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []

    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        decision = str(row.get("decision", "")).upper()
        if not decision or decision in ("PENDING", "SKIP"):
            continue
        entries.append({"d": decision, "t": row.get("tool", "?")})
        if len(entries) >= width:
            break
    return entries


def cmd_activity(args):
    cwd_arg = getattr(args, "cwd", None)
    if cwd_arg and getattr(args, "as_format", "plain") == "tmux":
        _cached_tmux(args, cwd_arg)
        return
    _cmd_activity(args)


def _cached_tmux(args, cwd_arg: str) -> None:
    """The tmux badge, and a cache for badge/bouncer-badge.c: what to print
    when the log has nothing to show, and how to draw the log when it
    has. The log itself is the one input the reader reads live."""
    import contextlib
    import io as _io
    from .. import badge
    from ..activity import _format_colors
    buf = _io.StringIO()
    with badge.recording() as rec, contextlib.redirect_stdout(buf):
        _cmd_activity(args)
        try:
            cwd_path = Path(cwd_arg)
            cfg = _merged_config(cwd_path)
            marker = _project_marker(cwd_path, "tmux")
            if cfg.get("enabled", True):
                colors, reset = _format_colors("tmux", cfg)
                spec = dict(mode="strip", log=project_log_file(cwd_path),
                            colors=colors, reset=reset,
                            brk="#[dim]·#[default]")
            else:
                spec = dict(mode="fixed")
        except Exception:
            spec = None                 # no cache; the badge still prints
    out = buf.getvalue()
    if spec is not None:
        if spec["mode"] == "strip" and spec["log"] is None:
            spec = dict(mode="fixed")   # no project: nothing to read live
        width = getattr(args, "width", None)
        badge.write("activity", cwd_arg, rec, marker, key_width=width,
                    width=width if width is not None
                    else cfg.get("activity_width", 10), **spec)
    print(out, end="")


def _cmd_activity(args):
    # Both the Claude Code statusline and the tmux/Codex strip render from the
    # same source — the project decision log — so break markers (logged by a
    # harness's prompt hook) and decisions flow through one path.  --session
    # and --project are kept for backward compatibility but no longer change
    # behavior.
    width     = getattr(args, "width", None)
    cwd_arg   = getattr(args, "cwd", None)
    as_format = getattr(args, "as_format", "plain")

    cwd_path = Path(cwd_arg) if cwd_arg else Path.cwd()
    cfg = _merged_config(cwd_path)
    if width is None:
        width = cfg.get("activity_width", 10)

    if cwd_arg and not cfg.get("enabled", True):
        _print_project_marker(cwd_path, as_format)
        return

    entries = _project_entries(cwd_path, width)
    if entries:
        out = _render_activity(entries, as_format=as_format, cfg=cfg)
        if out:
            print(out, end="")
    elif cwd_arg:
        _print_project_marker(cwd_path, as_format)
