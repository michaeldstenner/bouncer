"""`bouncer profile` — show or set the session profile for this project.

One verb, values as arguments. `bouncer profile` shows, `bouncer profile
<name>` sets. There is deliberately no `bouncer solo` / `bouncer live`: the
accepted-word set stays closed, so an unrecognised token is never an action.
"""

import sys
from pathlib import Path

from ..colors import RESET, BOLD, GREEN, RED, YELLOW, DIM
from ..config import (_config_layers, _find_bouncer_dir, known_profile_names,
                      project_has_bouncer, resolve_profile, _merged_config,
                      bypass_source)
from .. import profile as _profile

# One style per effective state, in each output vocabulary. Green `live`,
# RED `solo` — Michael's call, 2026-08-24, overriding the original amber.
# The argument for amber was that `solo` is normal for much of the fleet and
# so is not an error. The argument that won: `solo` means no ASK will ever
# be produced, so a pane in `solo` cannot stop and check with anyone. That
# is the state you most need to notice at a glance and least want to mistake
# for ordinary, and the cost of noticing a true `solo` is nil next to the
# cost of missing one. Degraded `solo` (the profile asked for a human the
# harness cannot reach) stays inverted rather than recoloured, so it reads
# as "your request is not being honoured" while staying four characters
# wide like the others.
_STYLES = {
    "ansi": {
        "live":     ("\033[32m", "\033[0m"),
        "solo":     ("\033[31m", "\033[0m"),
        "degraded": ("\033[30;43;1m", "\033[0m"),
        # `enabled: bypass`: no gate at all. The loudest style there is.
        "bypass":   ("\033[37;41;1m", "\033[0m"),
    },
    "tmux": {
        "live":     ("#[fg=green]", "#[default]"),
        "solo":     ("#[fg=red]", "#[default]"),
        "degraded": ("#[bg=yellow,fg=black,bold]", "#[default]"),
        "bypass":   ("#[bg=red,fg=white,bold]", "#[default]"),
    },
}


def effective_state(cwd: Path) -> dict:
    """What the indicator should show: the profile actually in force, and
    whether that differs from the one asked for.

    `harness_can_ask` is None until some call has been classified in this
    project — the profile is then reported as chosen, because claiming a
    degradation that may not apply would be its own kind of lie."""
    nominal = resolve_profile(cwd)
    project_dir = _find_bouncer_dir(cwd)
    seen = _profile.last_harness(project_dir)
    can_ask = seen.get("can_ask") if isinstance(seen, dict) else None
    effective, degraded = _profile.effective_profile(nominal, can_ask)
    return {
        "profile":   effective,
        "nominal":   nominal,
        "degraded":  degraded,
        "harness":   (seen or {}).get("name") if seen else None,
        "mode":      (seen or {}).get("permission_mode") if seen else None,
        "chosen":    _profile.get_profile(project_dir) is not None,
    }


def _render(state: dict, as_format: str) -> str:
    name = state["profile"]
    if as_format == "json":
        import json as _json
        return _json.dumps(state)
    if as_format not in _STYLES:
        return name
    key = "degraded" if state["degraded"] else name
    open_, close = _STYLES[as_format].get(key, ("", ""))
    return f"{open_}{name}{close}"


def cmd_profile(args):
    cwd_arg = getattr(args, "cwd", None)
    name = getattr(args, "name", None)
    as_format = getattr(args, "as_format", "plain")
    if cwd_arg and name is None and as_format == "tmux":
        # The tmux badge: also leave a cache for badge/bouncer-badge.c.
        import contextlib
        import io as _io
        from .. import badge
        buf = _io.StringIO()
        with badge.recording() as rec, contextlib.redirect_stdout(buf):
            _cmd_profile(args)
        out = buf.getvalue()
        badge.write("profile", cwd_arg, rec, out)
        print(out, end="")
        return
    _cmd_profile(args)


def _cmd_profile(args):
    cwd_arg = getattr(args, "cwd", None)
    cwd = Path(cwd_arg) if cwd_arg else Path.cwd()
    name = getattr(args, "name", None)
    as_format = getattr(args, "as_format", "plain")

    # `enabled: bypass` outranks any profile: nothing runs, so say exactly
    # that, in every vocabulary, before anything about live or solo.
    bypassed = bypass_source(cwd)
    if bypassed is not None and name is None:
        if as_format == "json":
            import json as _json
            print(_json.dumps({"profile": "bypass", "bypass": True,
                               "bypass_source": str(bypassed)}))
        elif as_format in _STYLES:
            open_, close = _STYLES[as_format]["bypass"]
            print(f"{open_}bypass{close}", end="")
        else:
            print(f"{RED}{BOLD}BYPASSED{RESET}  bouncer does nothing here "
                  f"(enabled: bypass in {bypassed})")
        return

    project_dir = _find_bouncer_dir(cwd)
    if project_dir is None or not project_has_bouncer(cwd):
        if name is None and as_format in ("plain", "ansi", "tmux"):
            # Nothing to say, and the indicator must not invent a profile for
            # a directory bouncer does not gate.
            return
        if name is None:
            print('{"profile": null}')
            return
        print(f"{YELLOW}bouncer profile:{RESET} no .bouncer project here.",
              file=sys.stderr)
        sys.exit(1)

    if name is None and not _merged_config(cwd).get("enabled", True):
        # Same instinct as the no-project branch above: a project with
        # `enabled: false` is a directory bouncer does not gate, so the
        # indicator must not show a profile word for it — a green `live`
        # beside `activity`'s red ⊘ claims an escalation channel that
        # nothing will ever use. `plain` is a human asking, so it answers
        # in check's words; `json` keeps its keys for its readers.
        if as_format in ("ansi", "tmux"):
            return
        if as_format == "json":
            state = effective_state(cwd)
            state["enabled"] = False
            state["profile"] = None
            print(_render(state, "json"), end="")
            return
        print(f"{DIM}Bouncer disabled (enabled: false).{RESET}")
        return

    if name is None:
        state = effective_state(cwd)
        if as_format != "plain":
            print(_render(state, as_format), end="")
            return
        _print_show(cwd, state)
        return

    known = known_profile_names(_config_layers(cwd))
    if name not in known:
        print(f"{RED}bouncer profile:{RESET} unknown profile {name!r}. "
              f"Known: {', '.join(known)}", file=sys.stderr)
        sys.exit(2)

    _profile.set_profile(project_dir, name)
    state = effective_state(cwd)
    _print_show(cwd, state)


def _print_show(cwd: Path, state: dict) -> None:
    name = state["profile"]
    color = GREEN if name == "live" else RED
    line = f"{color}{BOLD}{name}{RESET}"
    if state["degraded"]:
        line += (f"  {YELLOW}⚠{RESET} {state['nominal']} was requested, but "
                 f"{state['harness'] or 'this harness'} has no way to ask "
                 f"a human")
    elif not state["chosen"]:
        line += f"  {DIM}(default_profile){RESET}"
    print(f"{BOLD}profile:{RESET} {line}")

    config = _merged_config(cwd, state["profile"])
    allows_ask = _profile.profile_allows_ask(config)
    print(f"  escalation:     {'on' if allows_ask else 'off'}")
    for key in ("on_unsure", "on_unavailable"):
        configured = config.get(key, "ask")
        # Under a no-ASK profile the configured action is resolved through the
        # harness, so show where it actually lands — but only once the harness
        # is known, since "unknown" resolves to deny and saying so before any
        # call has been seen would overstate it.
        if allows_ask or not state["harness"]:
            print(f"  {key + ':':<15} {configured}")
            continue
        resolved = _profile.resolve_unattended_action(
            configured, state["harness"], state.get("mode"))
        arrow = "" if resolved == configured else f" {DIM}→{RESET} {resolved}"
        print(f"  {key + ':':<15} {configured}{arrow}")
    if state["harness"]:
        mode = state.get("mode")
        floor = _profile.abstain_floor(state["harness"], mode)
        label = f"{state['harness']}" + (f"/{mode}" if mode else "")
        print(f"  harness:        {label} "
              f"{DIM}(abstain → {floor}){RESET}")
    else:
        print(f"  harness:        {DIM}not seen yet in this project{RESET}")
