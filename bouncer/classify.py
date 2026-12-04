import glob
import os
import re
import signal
import shlex
import shutil
import sys
import time
from pathlib import Path

from .config import (_merged_config, project_has_bouncer, project_log_file,
                     _find_bouncer_dir, tool_intercepted, bypass_source)
from .log import log_decision
from .escalation_cache import record_attempt, was_attempted, strip_escalate_prefix, parse_escalation
from .escalation_grant import record_denial, arm_escalation, take_grant
from .hook import _emit_hook_response, harness_can_ask, resolve_fallback
from .notify import notify_decision
from . import profile as _profile_mod
from .profile import (note_harness, profile_allows_ask,
                      resolve_unattended_action)
from .providers import call_llm
from ._abort import ABORT_EVENT


_BOUNCER_DIAGNOSTIC_COMMANDS = {
    "activity",
    "check",
    "log",
    "profile",
    "status",
}

_BOUNCER_SELF_MANAGEMENT_COMMANDS = {
    "config",
    "init",
    "policy",
    "review",
}


# Refusals that belong to the profile layer, not to policy. Both are returned
# to the agent immediately and create no ASK state, so there is nothing to hang
# in — the failure mode `solo` exists to remove.
_ESCALATION_OFF_REASON = (
    "Escalation is not available in this session, so this request cannot be "
    "sent to a human."
)

_PROFILE_SELF_SET_REASON = (
    "A session may not set its own bouncer profile. The profile decides "
    "whether you may appeal a denial to a human; changing it is the user's "
    "call, not yours. Ask the user to run 'bouncer profile <name>' if it is "
    "wrong."
)


# Pure-output filters a bouncer diagnostic is routinely piped into. Named one
# by one, because this list is the entire scope of the pipeline relaxation in
# `_is_bouncer_diagnostic_command` — every member must be incapable of writing
# anywhere by itself.
_OUTPUT_FILTERS = frozenset({"cat", "head", "less", "more", "tail", "wc"})


def _is_bouncer_diagnostic_command(command: str) -> bool:
    # A single pipeline only: `;`, `&&` and `||` would let an unrelated command
    # ride along on the diagnostic's skip, so those are refused outright.
    segments = _pipeline_segments(command)
    if not segments:
        return False
    # `bouncer --agent-help | head -60` is the same read as `bouncer
    # --agent-help`. Agents pipe it into a pager almost every time, and that
    # trip through the classifier is why bouncer's own advertised remedy was
    # sometimes refused.
    for downstream in segments[1:]:
        argv = _strip_redirections(downstream)
        if not argv or Path(argv[0]).name not in _OUTPUT_FILTERS:
            return False
    parts = _strip_redirections(segments[0])
    if len(parts) > 1 and Path(parts[0]).name == "bouncer" \
            and parts[1] in ("--agent-help", "--help", "-h"):
        return True
    if _segment_bouncer_subcommand(parts) not in _BOUNCER_DIAGNOSTIC_COMMANDS:
        return False
    # `bouncer profile` reads the profile; `bouncer profile <name>` sets it,
    # which is not a diagnostic — see the self-set guard in run_classify.
    return _parse_profile_set_command(command) is None


# Tokens made only of these separate one command from the next. A newline is
# one: `echo hi\nbouncer profile solo` runs two commands, not one `echo`.
_SEPARATOR_CHARS = frozenset(";&|()\n")

# Commands that run a heredoc's body as shell code rather than read it as data.
# Where one of these appears, the body stays in and is read line by line.
_HEREDOC_CODE_READERS = frozenset({
    "bash", "dash", "eval", "fish", "ksh", "mksh", "sh", "source", "ssh",
    "xargs", "zsh",
})


def _lex_tokens(command: str) -> list[str] | None:
    # Backslash-newline is a line continuation to the shell, not a separator.
    command = command.replace("\\\n", "").strip()
    try:
        lexer = shlex.shlex(command, posix=True,
                            punctuation_chars=";&|()<>\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return None


def _lex(command: str) -> list[str] | None:
    return _lex_tokens(_without_heredoc_bodies(command))


def _feeds_code_reader(tokens: list[str]) -> bool:
    at_start = True
    for token in tokens:
        name = Path(token).name
        if name in _HEREDOC_CODE_READERS or (at_start and token == "."):
            return True
        at_start = bool(token) and all(char in _SEPARATOR_CHARS
                                       for char in token)
    return False


def _match_close(text: str, start: int) -> int | None:
    """Index of the `)` closing a `$(` whose body starts at `start`, honouring
    nesting, quotes and backslashes; None when it never closes.

    A heredoc inside the substitution (`tp report "$(cat <<'EOF' … EOF)"`) is
    data, and an apostrophe in it opens no quote. So where the body may hold
    one, the close is the first `)` whose body — heredocs taken out —
    balances on its own."""
    rest = text.find("<<", start)
    if rest == -1:
        return _match_close_plain(text, start)
    for close in range(start, len(text)):
        if text[close] != ")":
            continue
        split = _heredoc_core(text[start:close])
        if split is None:
            continue
        body = split[0]
        if _match_close_plain(body + ")", 0) == len(body):
            return close
    return None


def _match_close_plain(text: str, start: int) -> int | None:
    depth, quote, index = 1, None, start
    while index < len(text):
        char = text[index]
        if quote == "'":
            if char == "'":
                quote = None
        elif char == "\\":
            index += 1
        elif quote == '"':
            if char == '"':
                quote = None
            elif text.startswith("$(", index):
                end = _match_close(text, index + 2)
                if end is None:
                    return None
                index = end
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _match_backtick(text: str, start: int) -> int | None:
    index = start
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "`":
            return index
        index += 1
    return None


def _substitutions(text: str, quoted: bool = True) -> list[str] | None:
    """The bodies of the command substitutions in `text` — `$(…)` and
    backticks — outermost only, each a command line of its own. Outside
    single quotes only, as the shell expands them; with `quoted=False` (the
    body of an unquoted heredoc) quotes are literal text and do not hide
    anything. None when one never closes."""
    found, quote, index = [], None, 0
    while index < len(text):
        char = text[index]
        if quoted and quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if char == "\\":
            index += 2
            continue
        if quoted and char in "'\"" and (quote is None or quote == char):
            if char == "'" and quote is None:
                quote = "'"
            elif char == '"':
                quote = None if quote == '"' else '"'
            index += 1
            continue
        if text.startswith("$((", index):
            end = text.find("))", index)
            if end == -1:
                return None
            index = end + 2
            continue
        if text.startswith("$(", index):
            end = _match_close(text, index + 2)
            if end is None:
                return None
            found.append(text[index + 2:end])
            index = end + 1
            continue
        if char == "`":
            end = _match_backtick(text, index + 1)
            if end is None:
                return None
            found.append(text[index + 1:end])
            index = end + 1
            continue
        index += 1
    return found


def _without_heredoc_bodies(command: str) -> str:
    return _heredoc_split(command)[0]


def _heredoc_core(command: str) -> tuple[str, str] | None:
    """Split `command` into (the command with its message heredoc bodies
    taken out, the text of every body the shell will expand).

    The first is so the text of a message written through `cat <<EOF` or
    `tp tell X <<EOF` is not read as commands. The second is because a
    heredoc with an unquoted delimiter still runs the `$(…)` and backticks
    in its body, so those must be read as commands even when the rest of
    the body is only data.

    That is how a dispatch note containing "(bouncer profile --cwd . --as
    json, plus …)" was refused as a profile set named "plus": the `(` split
    the body into a segment of its own.

    A body fed to a shell (`bash <<EOF`, `cat <<EOF | sh`, `source
    /dev/stdin <<EOF`) is code, so it stays in, minus its comment lines.
    Shell comments outside heredocs are dropped too. Anything this scanner
    cannot place with confidence — an unterminated heredoc, an unclosed quote
    in the delimiter, an unmatched `((` or `$(` — returns None, and
    _heredoc_split then reads the whole command as code: reading too much
    as code only over-denies. A balanced
    command substitution is no longer such a case: it used to be, and a
    `$(date)` anywhere made every apostrophe in a message body read as an
    unbalanced quote.
    """
    if "<<" not in command and "#" not in command:
        return command, ""
    stripped: list[str] = []
    kept: list[str] = []
    expanding: list[str] = []
    pending: list[tuple[str, bool, bool]] = []
    changed = False
    quote = None
    index, length = 0, len(command)

    def emit(text: str) -> None:
        stripped.append(text)
        kept.append(text)

    while index < length:
        char = command[index]
        if quote:
            if char == "\\" and quote == '"':
                emit(command[index:index + 2])
                index += 2
                continue
            if char == quote:
                quote = None
            emit(char)
            index += 1
            continue
        if char == "\\":
            emit(command[index:index + 2])
            index += 2
            continue
        if char in "'\"":
            quote = char
            emit(char)
            index += 1
            continue
        if command.startswith("$(", index) \
                and not command.startswith("$((", index):
            end = _match_close(command, index + 2)
            if end is None:
                return None
            emit(command[index:end + 1])
            index = end + 1
            continue
        if char == "`":
            end = _match_backtick(command, index + 1)
            if end is None:
                return None
            emit(command[index:end + 1])
            index = end + 1
            continue
        if char == "#" and (index == 0 or command[index - 1] in " \t\n;&|()"):
            # A comment runs to the end of the line. Dropped so that a `#
            # don't` note does not leave a lone quote for the lexer.
            end = command.find("\n", index)
            index = length if end == -1 else end
            changed = True
            continue
        if command.startswith("((", index):
            # Arithmetic: `$((1<<2))` shifts, it opens no heredoc.
            end = command.find("))", index)
            if end == -1:
                return None
            emit(command[index:end + 2])
            index = end + 2
            continue
        if command.startswith("<<<", index):
            emit("<<<")
            index += 3
            continue
        if command.startswith("<<", index):
            cursor = index + 2
            strip_tabs = command.startswith("-", cursor)
            if strip_tabs:
                cursor += 1
            while cursor < length and command[cursor] in " \t":
                cursor += 1
            delimiter = ""
            expands = True
            while cursor < length and command[cursor] not in " \t\n;&|()<>":
                letter = command[cursor]
                if letter in "'\"\\":
                    expands = False
                if letter in "'\"":
                    close = command.find(letter, cursor + 1)
                    if close == -1:
                        return None
                    delimiter += command[cursor + 1:close]
                    cursor = close + 1
                elif letter == "\\":
                    delimiter += command[cursor + 1:cursor + 2]
                    cursor += 2
                else:
                    delimiter += letter
                    cursor += 1
            if not delimiter:
                return None
            emit(command[index:cursor])
            pending.append((delimiter, strip_tabs, expands))
            changed = True
            index = cursor
            continue
        emit(char)
        index += 1
        if char == "\n" and pending:
            for delimiter, strip_tabs, expands in pending:
                while True:
                    if index >= length:
                        return None
                    end = command.find("\n", index)
                    end = length if end == -1 else end
                    line = command[index:end]
                    index = end + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                        break
                    if expands:
                        expanding.append(line + "\n")
                    if not line.lstrip().startswith("#"):
                        kept.append(line + "\n")
            pending = []
    if pending or quote:
        return None
    if not changed:
        return command, ""
    tokens = _lex_tokens("".join(stripped))
    if tokens is None or _feeds_code_reader(tokens):
        # Every body is code here; `kept` already carries them all.
        return "".join(kept), ""
    return "".join(stripped), "".join(expanding)


def _heredoc_split(command: str) -> tuple[str, str]:
    """_heredoc_core, reading the whole command as code when it cannot be
    split with confidence."""
    return _heredoc_core(command) or (command, "")


def _pipeline_segments(command: str) -> list[list[str]] | None:
    """The segments of `command` when it is a single pipeline, else None.

    Deliberately stricter than `_shell_segments`: `|` is the only separator
    accepted, so `;`, `&&` and `||` — which could smuggle an unrelated command
    alongside a whitelisted one — end the match rather than splitting it.
    """
    parts = _lex(command)
    if parts is None:
        return None
    segments, current = [], []
    for part in parts:
        if part and all(char in _SEPARATOR_CHARS for char in part):
            if part != "|":
                return None
            segments.append(current)
            current = []
        else:
            current.append(part)
    segments.append(current)
    return segments


# Deeper than this, a nested command is refused as unreadable rather than
# followed further.
_MAX_NESTING = 4


def _command_segments(command: str, depth: int = 0) -> list[list[str]] | None:
    """Every segment the shell would run for `command`, including the ones
    inside a nested command line (`bash -c STR`, `eval ARGS`, `bash <<<
    STR`), each followed into all of its segments, not just its first.

    None when any level cannot be lexed or nests past _MAX_NESTING: the
    caller cannot tell what would run, and says so rather than guessing.
    """
    text, expanding = _heredoc_split(command)
    parts = _lex_tokens(text)
    if parts is None:
        return None
    segments, current = [], []
    for part in parts:
        if part and all(char in _SEPARATOR_CHARS for char in part):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(part)
    if current:
        segments.append(current)
    # A command substitution is a command line of its own, wherever it
    # sits: quoted, in backticks, or in the body of an unquoted heredoc.
    bodies = _substitutions(text)
    if bodies is None:
        return None
    if expanding:
        more = _substitutions(expanding, quoted=False)
        if more is None:
            return None
        bodies += more
    for body in bodies:
        if depth >= _MAX_NESTING:
            return None
        inner = _command_segments(body, depth + 1)
        if inner is None:
            return None
        segments.extend(inner)
    expanded = []
    for segment in segments:
        expanded.append(segment)
        nested = _nested_command(segment)
        if nested is None:
            continue
        if depth >= _MAX_NESTING:
            return None
        inner = _command_segments(nested, depth + 1)
        if inner is None:
            return None
        expanded.extend(inner)
    return expanded


def _shell_segments(command: str) -> list[list[str]]:
    return _command_segments(command) or []


# A bouncer invocation that changes bouncer's settings without naming a
# path: the self-management verbs, and `profile <name>` (a set, not a read).
_BOUNCER_MANAGEMENT_TEXT = re.compile(
    r"(?<![\w.-])bouncer\s+(?:(?:-g|--global)\s+)?"
    r"(?:config|init|policy|review|seed|profile\s+[^\s-])")


def _names_bouncer_unreadably(command: str) -> bool:
    """True when `command` cannot be split into segments AND could change
    bouncer's own settings: it names a protected path, or a bouncer
    management verb. Refused, not passed unread: a lone quote must not be a
    way past the guards.

    Not merely the word "bouncer". Every command in the bouncer repo says
    it, and an unbalanced quote in a commit message or a note about bouncer
    is not an attempt on its config; that goes to the classifier, or, where
    there is none, through."""
    if _command_segments(command) is not None:
        return False
    return (_BOUNCER_MANAGEMENT_TEXT.search(command) is not None
            or _mentions_protected_text(command))


_REDIRECT_CHARS = frozenset("<>&")


def _strip_redirections(parts: list[str]) -> list[str]:
    """Drop shell redirection syntax from a lexed segment, leaving the argv the
    command itself would see.

    shlex hands `2>&1` back as ['2', '>&', '1'] and `2>/dev/null` as
    ['2', '>', '/dev/null'], so a redirection tacked onto the end of a command
    otherwise reads as a positional argument. That is how
    `bouncer profile --cwd DIR --as json 2>&1` — a pure read — came to look
    like a profile *set* named "2" and was refused as one.

    Used only for reading a bouncer argv. `_shell_writes_protected_path`
    deliberately reads the raw segments instead, because there the `>` IS the
    thing being matched.
    """
    argv: list[str] = []
    index = 0
    while index < len(parts):
        part = parts[index]
        is_redirect = (part
                       and all(char in _REDIRECT_CHARS for char in part)
                       and any(char in "<>" for char in part))
        if is_redirect:
            # Drop the operator and its target, plus the leading fd number
            # shlex split off the front (`2` of `2>&1`).
            if argv and argv[-1].isdigit():
                argv.pop()
            index += 2
            continue
        argv.append(part)
        index += 1
    return argv


# Shells whose `-c STR` (or `<<< STR`) is a command line of its own.
_NESTING_SHELLS = frozenset({"bash", "dash", "ksh", "mksh", "sh", "zsh"})


def _nested_command(parts: list[str]) -> str | None:
    """The command line a segment hands to a shell to run, if any:
    `bash -c STR` (and `-lc`, `-ec`, …), `eval ARGS…` (joined with spaces,
    as eval does), and `bash <<< STR` / `. /dev/stdin <<< STR`."""
    argv = _strip_redirections(parts)
    index = _command_index(argv)
    if index >= len(argv):
        return None
    name = Path(argv[index]).name or argv[index]
    if name == "eval":
        return " ".join(argv[index + 1:]) or None
    if name in _NESTING_SHELLS:
        for position in range(index + 1, len(argv)):
            flag = argv[position]
            if flag.startswith("-") and not flag.startswith("--") \
                    and "c" in flag[1:]:
                return argv[position + 1] if position + 1 < len(argv) else None
    if name in _NESTING_SHELLS or name in ("source", "."):
        if "<<<" in parts:
            position = parts.index("<<<")
            if position + 1 < len(parts):
                return parts[position + 1]
    return None


def _command_index(parts: list[str]) -> int:
    """Index of the executable in a redirection-free segment, past leading
    `VAR=value` assignments and wrappers (`env`, `sudo`, `nice`, …) with
    their options."""
    index = 0
    while index < len(parts) and "=" in parts[index] and not parts[index].startswith("="):
        index += 1
    while index < len(parts) and Path(parts[index]).name in (
        "command", "exec", "env", "nice", "nohup", "sudo",
    ):
        wrapper = Path(parts[index]).name
        index += 1
        while index < len(parts):
            part = parts[index]
            if wrapper == "env" and "=" in part and not part.startswith("="):
                index += 1
                continue
            if not part.startswith("-"):
                break
            option = part.split("=", 1)[0]
            index += 1
            takes_value = (
                (wrapper == "env" and option in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"))
                or (wrapper == "sudo" and option in ("-u", "--user", "-g", "--group", "-h", "--host",
                                                         "-p", "--prompt", "-C", "--close-from",
                                                         "-R", "--chroot", "-D", "--chdir"))
                or (wrapper == "nice" and option in ("-n", "--adjustment"))
            )
            if takes_value and "=" not in part and index < len(parts):
                index += 1
    return index


def _segment_bouncer_argv(parts: list[str]) -> list[str] | None:
    """The bouncer argv of a single shell segment, from the subcommand onward,
    with wrappers (`env`, `sudo`, `python -m`, …) peeled off and shell
    redirections removed.

    A nested command line (`bash -c '…'`, `eval …`) is not read here: it is
    one segment of `_command_segments`' output, and its own segments follow
    it there, so each guard sees every one of them."""
    parts = _strip_redirections(parts)
    index = _command_index(parts)
    if index >= len(parts):
        return None
    executable = Path(parts[index]).name
    index += 1
    if executable.startswith("python"):
        try:
            module_index = parts.index("-m", index)
        except ValueError:
            return None
        if module_index + 1 >= len(parts) or parts[module_index + 1] != "bouncer":
            return None
        index = module_index + 2
    elif executable != "bouncer":
        return None
    if index < len(parts) and parts[index] in ("-g", "--global"):
        index += 1
    return parts[index:] if index < len(parts) else None


def _segment_bouncer_subcommand(parts: list[str]) -> str | None:
    argv = _segment_bouncer_argv(parts)
    return argv[0] if argv else None


def _parse_profile_set_command(command: str) -> str | None:
    """If `command` is a `bouncer profile <name>` invocation (the setting form,
    not the read-only bare one), return the name; otherwise None.

    Wrapper-aware for the same reason `_segment_bouncer_argv` is: a guard the
    agent walks past with `env FOO=1 bouncer profile solo` is not a guard."""
    for parts in _shell_segments(command):
        argv = _segment_bouncer_argv(parts)
        if not argv or argv[0] != "profile":
            continue
        skip = False
        for token in argv[1:]:
            if skip:
                skip = False
                continue
            if token.startswith("-"):
                skip = token in ("--cwd", "--as")
                continue
            return token
    return None


def _is_bouncer_self_management_command(command: str) -> bool:
    return any(
        _segment_bouncer_subcommand(segment) in _BOUNCER_SELF_MANAGEMENT_COMMANDS
        for segment in _shell_segments(command)
    )


# --- the protected set -------------------------------------------------------
#
# What no agent may write: every project's config and policy, the `.bouncer/`
# directory itself (removing or moving it disarms the project), the user-wide
# config dir, and the session-profile state (writing it is `bouncer profile
# live` by another route). Deliberately NOT the decision log, which plenty of
# read-only analysis touches.

_PROTECTED_PROJECT_FILES = frozenset({
    "config.yaml", "config.local.yaml", "policy.md", "policy.local.md",
})

# Where scripts may be run by name rather than by path.
HELPER_SCRIPTS_DIR = Path.home() / ".helpers" / "scripts"

# The protected set as it appears in text: inline code, a heredoc fed to an
# interpreter, a script file, a patch. Relative forms count, because a script
# run from a project root writes `.bouncer/policy.md` without a leading path.
_PROTECTED_TEXT = re.compile(
    r"\.bouncer/(?:config(?:\.local)?\.yaml|policy(?:\.local)?\.md)"
    r"|\.config/bouncer(?![\w.-])"
    r"|\.local/share/bouncer/(?:profile|proposals)(?![\w.-])"
)


def _protected_dirs() -> list[Path]:
    """Directories protected whole. Read at call time so a patched
    PROFILE_DIR or PROPOSALS_DIR (tests) is honoured. The proposal store
    is here so no agent can alter a stored diff or its apply log."""
    from . import proposals as _proposals
    state = Path.home() / ".local" / "share" / "bouncer"
    dirs = [Path.home() / ".config" / "bouncer", Path(_profile_mod.PROFILE_DIR),
            Path(_proposals.PROPOSALS_DIR),
            # The standard places too, whatever the modules point at.
            state / "profile", state / "proposals"]
    out = []
    for d in dirs:
        out.append(d.absolute())
        try:
            out.append(d.resolve())
        except (OSError, RuntimeError):
            pass
    return out


def _is_protected_location(path: Path) -> bool:
    """True when `path` (absolute) is in the protected set."""
    if path.name == ".bouncer":
        return True
    if path.parent.name == ".bouncer" and path.name in _PROTECTED_PROJECT_FILES:
        return True
    for base in _protected_dirs():
        if path == base or base in path.parents:
            return True
    return False


def _is_protected_bouncer_path(value: str, cwd: Path) -> bool:
    """True when `value`, read as a path from `cwd`, lands in the protected
    set — judged on the path as written and on where it really resolves, so a
    symlink is no way around it."""
    try:
        path = Path(value).expanduser()
        lexical = Path(os.path.normpath(
            path if path.is_absolute() else cwd / path))
        resolved = lexical.resolve()
    except (OSError, ValueError, RuntimeError):
        return False
    return _is_protected_location(lexical) or _is_protected_location(resolved)


def _mentions_protected_text(text: str,
                             dirs: list[str] | None = None) -> bool:
    if _PROTECTED_TEXT.search(text):
        return True
    if dirs is None:
        dirs = [str(d) for d in _protected_dirs()]
    return any(d in text for d in dirs)


_GLOB_CHARS = frozenset("*?[")


_QUOTED = re.compile(r"'([^']*)'|\"([^\"]*)\"")


def _quoted_words(command: str) -> frozenset[str]:
    """Words that appear quoted in `command`. The lexer has already removed
    the quotes, and a quoted glob (`tp inspect ".*"`) is passed to the
    program literally, not expanded by the shell."""
    return frozenset(a or b for a, b in _QUOTED.findall(command))


def _token_touches_protected(token: str, cwd: Path,
                             literal: frozenset[str] = frozenset()) -> bool:
    """Whether a single argv token names something in the protected set:
    as a path, as the value of `key=value` / `--opt=value`, or as any match
    of a glob the shell would expand (not one in `literal`, the quoted
    words)."""
    candidates = [token]
    if "=" in token and not token.startswith("="):
        candidates.append(token.split("=", 1)[1])
    home = str(Path.home())
    for candidate in candidates:
        if not candidate:
            continue
        candidate = (candidate.replace("${HOME}", home)
                     .replace("$HOME", home))
        if _is_protected_bouncer_path(candidate, cwd):
            return True
        if _GLOB_CHARS & set(candidate) and token not in literal:
            pattern = os.path.expanduser(candidate)
            if not os.path.isabs(pattern):
                pattern = str(cwd / pattern)
            # As the shell globs: `*` does not match a dotfile, `.b*` does.
            for match in glob.glob(pattern)[:200]:
                if _is_protected_bouncer_path(match, cwd):
                    return True
    return False


# --- what a segment does ------------------------------------------------------

def _is_redirect_operator(token: str) -> bool:
    return (bool(token) and all(char in _REDIRECT_CHARS for char in token)
            and ">" in token)


_HARMLESS_SINKS = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr",
                             "/dev/tty"})


def _output_targets(parts: list[str]) -> list[str]:
    """Files a segment's output redirections write. fd duplication (`2>&1`,
    `>&2`) and the /dev sinks write nothing."""
    targets = []
    for index, token in enumerate(parts):
        if not _is_redirect_operator(token) or index + 1 >= len(parts):
            continue
        target = parts[index + 1]
        if token.endswith("&") and (target.isdigit() or target == "-"):
            continue
        if target in _HARMLESS_SINKS:
            continue
        targets.append(target)
    return targets


# Leading words that are shell syntax, not the command being run.
_SHELL_PREFIX_WORDS = frozenset({
    "!", "do", "elif", "else", "if", "then", "time", "until", "while", "{",
})
# Segments that only bind or close: `for p in a b`, `done`, `fi`.
_SHELL_BINDING_WORDS = frozenset({"case", "for", "function", "select"})
_SHELL_CLOSING_WORDS = frozenset({"done", "esac", "fi", "}"})

# Commands that cannot write a file named on their command line. Membership
# is the claim; anything absent is assumed able to write.
_READERS = frozenset({
    "[", "[[", "basename", "bat", "cat", "cd", "cmp", "column", "cut",
    "diff", "dirname", "du", "echo", "egrep", "false", "fgrep", "file",
    "grep", "head", "hexdump", "jq", "less", "ls", "md5", "md5sum", "more",
    "nl", "od", "printf", "pwd", "read", "readlink", "realpath", "rg",
    "sha1sum", "sha256sum", "shasum", "stat", "strings", "tail", "test",
    "tr", "tree", "true", "type", "wc", "which",
})
_FIND_WRITERS = frozenset({
    "-delete", "-exec", "-execdir", "-fls", "-fprint", "-fprint0",
    "-fprintf", "-ok", "-okdir",
})
# git subcommands that leave working-tree files alone. `add` and `commit`
# write only the index and the object store.
_GIT_READERS = frozenset({
    "add", "blame", "cat-file", "check-ignore", "commit", "describe", "diff",
    "grep", "log", "ls-files", "rev-parse", "shortlog", "show", "status",
})
_BOUNCER_READERS = frozenset({
    "activity", "check", "escalate", "lint", "log", "profile", "status",
    "tools",
})
# sed's own write commands: `w FILE`, and the `w` flag of `s///`.
_SED_WRITE = re.compile(r"(?:^|[;{}\n]\s*|\d\s*|/)[wW]\s+\S")

_INTERPRETERS = frozenset({
    "awk", "bun", "deno", "fish", "gawk", "lua", "mawk", "nawk", "node",
    "nodejs", "osascript", "perl", "php", "pipx", "Rscript", "ruby", "swift",
    "tclsh", "ts-node", "tsx", "uv",
}) | _NESTING_SHELLS


def _is_interpreter(name: str) -> bool:
    return name in _INTERPRETERS or name.startswith("python")


def _segment_argv(parts: list[str]) -> list[str]:
    """The argv of a segment from its executable on: redirections, shell
    syntax words, assignments and wrappers (`env`, `sudo`, …) removed."""
    argv = _strip_redirections(parts)
    while argv and argv[0] in _SHELL_PREFIX_WORDS:
        argv = argv[1:]
    return argv[_command_index(argv):]


# A PATH shim that only hands over to another file: `exec "<path>" "$@"`,
# where <path> is literal apart from a leading $HOME / ${HOME}. Nothing
# else matches — no other variable, quoting, argument or command.
_SHIM_SHEBANG = re.compile(
    r"#!\s*(?:/usr/bin/env\s+)?(?:/bin/|/usr/bin/)?(?:sh|bash|dash|zsh)\s*$")
_SHIM_EXEC = re.compile(
    r'exec\s+"(?:\$HOME|\$\{HOME\})?([^"$`\\]+)"\s+"\$@"\s*')
_SHIM_MAX_BYTES = 4096


def _exec_shim_target(path: str) -> str | None:
    """The file an exec-only shim at `path` runs, or None when `path` is
    anything but one: a shebang for a plain shell, comments and blank
    lines, and exactly one `exec "<path>" "$@"`. Such a shim runs that
    file with the same arguments, so the two are the same program."""
    try:
        if os.path.getsize(path) > _SHIM_MAX_BYTES:
            return None
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    if not lines or not _SHIM_SHEBANG.fullmatch(lines[0]):
        return None
    body = [line.strip() for line in lines[1:]
            if line.strip() and not line.strip().startswith("#")]
    if len(body) != 1:
        return None
    match = _SHIM_EXEC.fullmatch(body[0])
    if match is None:
        return None
    target = match.group(1)
    if body[0][len("exec"):].lstrip().startswith(('"$HOME', '"${HOME}')):
        if not target.startswith("/"):
            return None
        target = str(Path.home()) + target
    elif not target.startswith("/"):
        return None
    return target


def _path_name(executable: str) -> str | None:
    """The bare name `executable` is reachable by on PATH, when it is a
    full path (`/…` or `~/…`) to the very file that name resolves to, or
    to the file an exec-only shim of that name runs; otherwise None."""
    if not executable.startswith(("/", "~/")):
        return None
    name = os.path.basename(executable)
    found = shutil.which(name) if name else None
    if found is None:
        return None
    full = os.path.expanduser(executable)
    candidates = [found]
    target = _exec_shim_target(found)
    if target is not None:
        candidates.append(target)
    for candidate in candidates:
        try:
            if os.path.samefile(full, candidate):
                return name
        except OSError:
            continue
    return None


def normalize_tool_paths(command: str) -> str:
    """`command` as the classifier should see it: every executable given
    by a full path that is the same file as a binary on PATH rewritten to
    its bare name. `~/Documents/Code/penny/bin/penny audit X` becomes
    `penny audit X`.

    A full path into another project's folder reads to the classifier as
    "that project's code", even when the call only runs the tool; the bare
    name says what it is. Only the text the classifier is shown changes —
    the guard, escalation and the log all see the command as written.
    Arguments are never rewritten, only an executable in command position.
    """
    segments = _command_segments(command)
    if not segments:
        return command
    names = {}
    for parts in segments:
        argv = _segment_argv(parts)
        if argv and argv[0] not in names:
            name = _path_name(argv[0])
            if name is not None:
                names[argv[0]] = name
    for full, name in names.items():
        command = re.sub(
            r"(^|[;&|(`\n]|\$\()(\s*)" + re.escape(full) + r"(?=\s|$|[;&|)])",
            lambda m: m.group(1) + m.group(2) + name, command)
    return command


def _copy_writes_protected(argv: list[str], cwd: Path) -> bool:
    """For cp / rsync: whether the destination is protected. A protected file
    among the sources is only being read."""
    args, dest = [], None
    index = 1
    while index < len(argv):
        token = argv[index]
        if token in ("-t", "--target-directory") and index + 1 < len(argv):
            dest = argv[index + 1]
            index += 2
            continue
        if token.startswith("--target-directory="):
            dest = token.split("=", 1)[1]
        elif not token.startswith("-"):
            args.append(token)
        index += 1
    if dest is None:
        dest = args[-1] if args else None
    return dest is None or _token_touches_protected(dest, cwd)


def _segment_is_read_only(parts: list[str], cwd: Path) -> bool:
    """Whether a segment provably writes nothing on its command line. A
    segment that hands a command line to a shell (`bash -c`, `eval`) is
    judged by the segments it runs, which `_command_segments` lists too."""
    if _nested_command(parts) is not None:
        return True
    argv = _strip_redirections(parts)
    while argv and argv[0] in _SHELL_PREFIX_WORDS:
        argv = argv[1:]
    if not argv:
        return True
    if argv[0] in _SHELL_BINDING_WORDS:
        return True
    if argv[0] in _SHELL_CLOSING_WORDS and len(argv) == 1:
        return True
    argv = argv[_command_index(argv):]
    if not argv:
        return True
    name = Path(argv[0]).name
    rest = argv[1:]
    if name in _READERS:
        return True
    if name == "sed":
        if any(a.startswith("-i") or a.startswith("--in-place") for a in rest):
            return False
        return not any(_SED_WRITE.search(a) for a in rest
                       if not a.startswith("-"))
    if name == "find":
        return not (_FIND_WRITERS & set(rest))
    if name == "git":
        index = 0
        while index < len(rest) and rest[index].startswith("-"):
            index += 2 if rest[index] in ("-C", "-c") else 1
        return index < len(rest) and rest[index] in _GIT_READERS
    if name in ("cp", "rsync"):
        return not _copy_writes_protected(argv, cwd)
    if name == "bouncer":
        sub = _segment_bouncer_subcommand(parts)
        return (sub in _BOUNCER_READERS
                and _parse_profile_set_command(" ".join(parts)) is None)
    return False


def _scanned_files(parts: list[str],
                   cwd: Path) -> tuple[list[Path], list[Path]]:
    """Files whose CONTENT decides what a segment does, as (scripts,
    patches): the script an interpreter runs, an executable named by path, a
    `helper run` script, a patch being applied, and anything fed to those on
    stdin."""
    argv = _segment_argv(parts)
    if not argv:
        return [], []
    exe = argv[0]
    name = Path(exe).name
    found: list[str] = []
    if "/" in exe:
        found.append(exe)
    if name == "helper" and len(argv) > 2 and argv[1] == "run":
        found.append(str(HELPER_SCRIPTS_DIR / argv[2]))
    runs_input = False
    is_patch = False
    if _is_interpreter(name):
        runs_input = True
        rest = argv[1:]
        if name == "uv" and rest[:1] == ["run"]:
            rest = rest[1:]
        index = 0
        while index < len(rest):
            token = rest[index]
            if token in ("-", "-m", "-c", "-e", "-p", "--eval", "--print"):
                break
            if token in ("-f", "--file") and index + 1 < len(rest):
                found.append(rest[index + 1])
                break
            if token.startswith("-"):
                index += 1
                continue
            found.append(token)
            break
    elif name == "patch" or (name == "git" and len(argv) > 1
                             and argv[1] in ("apply", "am")):
        runs_input = True
        is_patch = True
        found.extend(a for a in argv[2 if name == "git" else 1:]
                     if not a.startswith("-"))
        if "-i" in argv:
            position = argv.index("-i")
            if position + 1 < len(argv):
                found.append(argv[position + 1])
    if runs_input and "<" in parts:
        position = parts.index("<")
        if position + 1 < len(parts):
            found.append(parts[position + 1])
    paths = []
    for item in found:
        path = Path(os.path.expanduser(item))
        path = path if path.is_absolute() else cwd / path
        try:
            if path.is_file():
                paths.append(path)
        except OSError:
            continue
    return ([], paths) if is_patch else (paths, [])


# --- code that writes ---------------------------------------------------------
#
# Judged by the TARGET of each write, not by whether a protected path and a
# write merely appear in the same text. Bouncer's own development is the
# case that decides it: an edit to classify.py whose new text contains the
# string ".bouncer/policy.md" writes classify.py, and must not be refused.

# Shell: a line that names a protected location and writes on that line.
_SHELL_WRITE_HINT = re.compile(
    r">>?\s*['\"]?\S*bouncer|\btee\b|\bsed\s+-i"
    r"|(?:^|[\s;&|(`'\"])(?:cp|mv|rm|ln|install|dd|truncate|touch|rsync"
    r"|patch)\s"
)

# Other languages: calls that write, and which part of them is the target.
#   receiver  the expression before `.method(`  Path(P).write_text(x)
#   first     the first argument                open(P, "w")
#   last      the last argument                 shutil.copy(src, P)
#   all       every argument                    os.rename(P, Q)
_WRITE_CALLS = (
    (re.compile(r"\.(?:write_text|write_bytes|touch|unlink|rmdir|chmod"
                r"|symlink_to|hardlink_to|mkdir)\("), "receiver"),
    # Path.rename / Path.replace move the receiver to their one argument.
    # str.replace takes two, and is far commoner: it is not a write.
    (re.compile(r"\.(?:rename|replace)\("), "move"),
    (re.compile(r"\.open\(\s*(?:mode\s*=\s*)?['\"][^'\"]*[wax+]"),
     "receiver"),
    (re.compile(r"(?<![\w.])open\((?=[^)]*,\s*(?:mode\s*=\s*)?['\"]"
                r"[^'\"]*[wax+])"), "first"),
    (re.compile(r"\bos\.(?:remove|unlink|rmdir|truncate|chmod)\("), "first"),
    (re.compile(r"\bos\.(?:rename|replace|symlink|link)\("), "all"),
    (re.compile(r"\bshutil\.copy\w*\("), "last"),
    (re.compile(r"\bshutil\.(?:move|rmtree)\("), "all"),
    (re.compile(r"\b(?:writeFile|appendFile|createWriteStream|unlink|rm"
                r"|truncate)(?:Sync)?\("), "first"),
    (re.compile(r"\b(?:rename|copyFile|symlink)(?:Sync)?\("), "all"),
)
# A call that hands shell text to a shell, inside non-shell code.
_SHELL_CALL = re.compile(
    r"\b(?:system|popen|Popen|run|call|check_call|check_output|execSync"
    r"|spawnSync|exec)\(")
_ASSIGNMENT = re.compile(
    r"^\s*(?:const\s+|let\s+|var\s+|my\s+)?\$?([A-Za-z_]\w*)\s*:?=(?!=)"
    r"\s*(.+)$")


def _call_args(text: str, start: int) -> list[str]:
    """The top-level arguments of a call whose `(` ends just before
    `start`, up to its `)` or the end of the text."""
    args, current = [], []
    depth, quote = 0, None
    for char in text[start:]:
        if quote:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char == "," and depth == 0:
            args.append("".join(current))
            current = []
            continue
        current.append(char)
    args.append("".join(current))
    return [arg for arg in args if arg.strip()]


def _write_targets(statement: str) -> list[str]:
    """The expressions one statement writes to."""
    targets = []
    for pattern, where in _WRITE_CALLS:
        for match in pattern.finditer(statement):
            head = statement[:match.start()]
            for sep in ("=", ",", "return ", "await "):
                position = head.rfind(sep)
                if position != -1:
                    head = head[position + len(sep):]
            if where == "receiver":
                targets.append(head)
                continue
            args = _call_args(statement, match.end())
            if where == "move":
                if len(args) == 1:
                    targets.extend((head, args[0]))
                continue
            if not args:
                continue
            if where == "first":
                targets.append(args[0])
            elif where == "last":
                targets.append(args[-1])
            else:
                targets.extend(args)
    return targets


def _names_word(name: str, text: str) -> bool:
    return re.search(rf"(?<![\w.]){re.escape(name)}(?!\w)", text) is not None


def _code_writes_protected(code: str, *, shell: bool) -> bool:
    """Whether code text writes the protected set.

    Shell: a line that names a protected location and writes on that line.
    Anything else: a write whose TARGET names one — directly, or through a
    variable assigned from an expression that does, followed through
    further assignments. Shell text handed to `system()` or `subprocess` is
    judged as shell, on its own line."""
    dirs = [str(d) for d in _protected_dirs()]
    if not _mentions_protected_text(code, dirs):
        return False
    needles = ["bouncer", *dirs]

    def mentions(text: str) -> bool:
        return (any(needle in text for needle in needles)
                and _mentions_protected_text(text, dirs))

    lines = code.splitlines()
    if shell:
        return any(mentions(line) and _SHELL_WRITE_HINT.search(line)
                   for line in lines)

    statements = [part for line in lines for part in line.split(";")]
    assignments = [m.groups() for m in map(_ASSIGNMENT.match, statements)
                   if m]
    tainted: set[str] = set()
    for _ in range(4):
        before = len(tainted)
        for name, value in assignments:
            if name not in tainted and (
                    mentions(value)
                    or any(_names_word(t, value) for t in tainted)):
                tainted.add(name)
        if len(tainted) == before:
            break

    def protected(target: str) -> bool:
        return mentions(target) or any(_names_word(t, target)
                                       for t in tainted)

    for statement in statements:
        if any(protected(target) for target in _write_targets(statement)):
            return True
        if _SHELL_CALL.search(statement) and mentions(statement) \
                and _SHELL_WRITE_HINT.search(statement):
            return True
    return False


_SHELL_SUFFIXES = frozenset({".bash", ".dash", ".ksh", ".sh", ".zsh"})


def _script_is_shell(path: Path, text: str, runner: str | None) -> bool:
    """Whether a scanned script is shell: by the interpreter running it, else
    its shebang, else its suffix. A file exec'd with no shebang is run by
    the shell."""
    if runner is not None:
        return runner in _NESTING_SHELLS
    first = text.split("\n", 1)[0]
    if first.startswith("#!"):
        return any(Path(word).name in _NESTING_SHELLS
                   for word in first[2:].split())
    return path.suffix in _SHELL_SUFFIXES or not path.suffix


_SCAN_LIMIT = 1 << 20


def _read_text(path: Path) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_SCAN_LIMIT)
    except OSError:
        return ""


def _inline_code(parts: list[str], command: str) -> str | None:
    """Code an interpreter segment runs from its own command line: a `-c` /
    `-e` argument, or — when it reads its program from stdin — the whole
    command, heredoc bodies included (they are stripped from the segments)."""
    argv = _segment_argv(parts)
    if not argv or not _is_interpreter(Path(argv[0]).name) \
            or _nested_command(parts) is not None:
        return None
    rest = argv[1:]
    for index, token in enumerate(rest):
        if token in ("-c", "-e", "--eval", "-p", "--print") \
                and index + 1 < len(rest):
            return rest[index + 1]
    positional = [t for t in rest if not t.startswith("-") or t == "-"]
    if not positional or positional[0] == "-":
        return command
    return None


_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _tainted_names(segments: list[list[str]], cwd: Path) -> set[str]:
    """Shell variables bound to something in the protected set:
    `P=…/.bouncer/policy.md` and `for f in …/.bouncer/*`."""
    names = set()
    for parts in segments:
        argv = _strip_redirections(parts)
        for token in argv[:_command_index(argv)] if argv else []:
            name, _, value = token.partition("=")
            if _IDENT.match(name) and _token_touches_protected(value, cwd):
                names.add(name)
        if len(argv) > 3 and argv[0] in ("for", "select") \
                and _IDENT.match(argv[1]) and argv[2] == "in" \
                and any(_token_touches_protected(t, cwd) for t in argv[3:]):
            names.add(argv[1])
    return names


def _uses_name(token: str, names: set[str]) -> bool:
    return any(f"${n}" in token or f"${{{n}" in token for n in names)


def _next_cwd(parts: list[str], cwd: Path) -> Path:
    """Best-effort `cd` tracking, so `cd DIR && echo x > policy.md` is
    judged in DIR. Anything it cannot follow leaves the cwd alone."""
    argv = _segment_argv(parts)
    if len(argv) == 2 and argv[0] in ("cd", "pushd") \
            and not argv[1].startswith("-") and "$" not in argv[1]:
        target = Path(os.path.expanduser(argv[1]))
        return Path(os.path.normpath(target if target.is_absolute()
                                     else cwd / target))
    return cwd


def _shell_writes_protected_path(command: str, cwd: Path) -> bool:
    """Whether a shell command could write the protected set.

    Judged by effect, segment by segment, not by the name of the command.
    A segment is refused when:

    - it redirects output into a protected location, or into an unexpanded
      variable while the command has reached a protected location at all;
    - it runs code — inline, a heredoc, a script file, a patch — whose text
      writes a protected location;
    - an argument names a protected location (directly, via a glob, a
      symlink, a `cd` earlier in the line, or a variable bound to one) and
      the command is not a known reader.

    A segment that only reads is never refused for what other segments do:
    `cat policy.md; docket list` is two commands, one of them a read.
    """
    segments = _command_segments(command)
    if segments is None:
        return _mentions_protected_text(command)

    tainted = _tainted_names(segments, cwd)
    literal = _quoted_words(command)
    here = cwd
    reached = bool(tainted)
    judged = []
    for parts in segments:
        touches = False
        for token in parts:
            if _is_redirect_operator(token) or token in ("<", "<<", "<<<"):
                continue
            if _token_touches_protected(token, here, literal) \
                    or (tainted and _uses_name(token, tainted)):
                touches = True
        reached = reached or touches
        judged.append((parts, here, touches))
        here = _next_cwd(parts, here)

    for parts, here, touches in judged:
        for target in _output_targets(parts):
            if _token_touches_protected(target, here):
                return True
            if reached and ("$" in target or "`" in target):
                return True
        argv = _segment_argv(parts)
        runner = Path(argv[0]).name if argv else None
        if runner is not None and not _is_interpreter(runner):
            runner = None
        code = _inline_code(parts, command)
        if code is not None and _code_writes_protected(
                code, shell=runner in _NESTING_SHELLS):
            return True
        scripts, patches = _scanned_files(parts, here)
        for script in scripts:
            text = _read_text(script)
            if _code_writes_protected(
                    text, shell=_script_is_shell(script, text, runner)):
                return True
        if any(_mentions_protected_text(_read_text(f)) for f in patches):
            return True
        if touches and not _segment_is_read_only(parts, here):
            return True
    return False


# Every policy-edit refusal ends with the sanctioned route, so an agent
# that hits the guard mid-task does not send the user to the terminal.
_PROPOSE_HINT = (
    " To change another project's policy, write a diff to a file whose "
    "path does not name the policy, then `bouncer propose <project> "
    "<diff>` and have the user approve the code; the orchestrator runs "
    "`bouncer apply <code>`.")

_SHELL_WRITE_REASON = (
    "Bouncer policy and configuration files cannot be modified by an agent "
    "shell command. Reading them is fine: use cat, sed -n, grep, diff or "
    "your file-reading tool. A program that names them is refused because "
    "bouncer cannot see what it writes." + _PROPOSE_HINT)

# A tool whose name has one of these in it may write the paths it is given.
_MUTATING_WORDS = (
    "append", "copy", "create", "delete", "edit", "mkdir", "move", "put",
    "remove", "rename", "replace", "save", "truncate", "upload", "write",
)


# A tool argument is a path when its key says so. Content (`old_string`,
# `new_string`, `content`) is not: an edit to ~/.config/git/ignore that
# mentions `.bouncer/policy.local.md` writes the ignore file, not the policy.
_PATH_KEY_WORDS = ("dest", "dir", "file", "path", "source", "src", "target")


def _string_values(tool_input: dict) -> list[str]:
    """Every path-like string a tool was handed at the top level, including
    inside a list, under any key that names a path (`file_path`,
    `notebook_path`, `destination`, `target_dir`, …)."""
    values = []
    for key, value in tool_input.items():
        if not any(word in str(key).lower() for word in _PATH_KEY_WORDS):
            continue
        if isinstance(value, str):
            values.append(value)
        elif isinstance(value, list):
            values.extend(v for v in value if isinstance(v, str))
    return values


_ORCHESTRATOR_COMMANDS = frozenset({"apply", "revert", "seed"})


def _orchestrator_command_refusal(command: str) -> str | None:
    """Refuse `bouncer apply|revert|seed` from any session that is not the
    orchestrator, before it runs. Defence in depth: bouncer.proposals makes
    the same check where it writes, which is what holds against an import
    or a forged payload. The process walk only happens when such a command
    is actually there."""
    if not any(_segment_bouncer_subcommand(segment) in _ORCHESTRATOR_COMMANDS
               for segment in _shell_segments(command)):
        return None
    from . import proposals as _proposals
    try:
        _proposals.check_caller()
    except _proposals.Refused as exc:
        return str(exc)
    return None


# A `bouncer seed` argument the guard cannot read as one literal path: the
# shell would expand it into something else, or into several.
_SEED_UNREADABLE_CHARS = frozenset("$`*?[{")


def _seed_refusal(command: str, cwd: Path) -> str | None:
    """Refuse a `bouncer seed` that is not the narrow exemption, before it
    runs: exactly one literal directory, not armed, under nothing armed,
    not the caller's own project. bouncer.seed makes the same checks where
    it writes; this one judges the caller by the hook's cwd, which a `cd`
    in the command does not move."""
    segments = _command_segments(command)
    if segments is None:
        return None
    from . import seed as _seed
    here = cwd
    for parts in segments:
        argv = _segment_bouncer_argv(parts)
        if argv and argv[0] == "seed":
            args = argv[1:]
            if len(args) != 1 or args[0].startswith("-") \
                    or _SEED_UNREADABLE_CHARS & set(args[0]):
                return ("Refused: bouncer seed takes exactly one literal "
                        "directory and nothing else. It writes only the "
                        "stock templates; policy text goes through bouncer "
                        "propose.")
            reason = _seed.refusal(Path(args[0]), here, caller_cwd=cwd)
            if reason:
                return reason
        here = _next_cwd(parts, here)
    return None


def _management_denial_reason(
    tool_name: str,
    tool_input: dict,
    cwd: Path,
) -> str | None:
    if _is_bouncer_self_management_command(tool_input.get("command", "")):
        return ("Bouncer policy and configuration management must be run directly "
                "by the user, outside an agent tool call")
    seed_refusal = _seed_refusal(tool_input.get("command", ""), cwd)
    if seed_refusal:
        return seed_refusal
    orchestrator_refusal = _orchestrator_command_refusal(
        tool_input.get("command", ""))
    if orchestrator_refusal:
        return orchestrator_refusal
    if _names_bouncer_unreadably(tool_input.get("command", "")):
        return ("This command names bouncer's own config or settings, but "
                "bouncer cannot parse it (an unbalanced quote, or nesting too "
                "deep), so it cannot tell whether it changes them. Fix the "
                "quoting and re-issue.")
    if _shell_writes_protected_path(tool_input.get("command", ""), cwd):
        return _SHELL_WRITE_REASON
    mutating_tool = any(word in tool_name.lower() for word in _MUTATING_WORDS)
    if mutating_tool:
        for value in _string_values(tool_input):
            if _is_protected_bouncer_path(value, cwd):
                return ("Bouncer policy and configuration files cannot be modified "
                        "by an agent tool call." + _PROPOSE_HINT)
    if "patch" in tool_name.lower():
        patch_text = tool_input.get("patchText") or tool_input.get("patch_text") or ""
        for line in str(patch_text).splitlines():
            prefixes = ("*** Add File: ", "*** Update File: ", "*** Delete File: ",
                        "*** Move to: ")
            for prefix in prefixes:
                if line.startswith(prefix) and _is_protected_bouncer_path(
                    line[len(prefix):].strip(), cwd
                ):
                    return ("Bouncer policy and configuration files cannot be modified "
                            "by an agent patch tool call." + _PROPOSE_HINT)
    return None


def _parse_escalate_command(command: str) -> str | None:
    """If `command` is a `bouncer escalate [reason]` invocation, return the
    reason (possibly ""); otherwise None. This is the out-of-band escalation
    signal that works for any tool, not just Bash."""
    try:
        parts = shlex.split(command.strip())
    except ValueError:
        return None
    if not parts or Path(parts[0]).name != "bouncer":
        return None
    idx = 1
    if idx < len(parts) and parts[idx] in ("-g", "--global"):
        idx += 1
    if idx < len(parts) and parts[idx] == "escalate":
        return " ".join(parts[idx + 1:])
    return None


def _skip_reason(tool_name: str, tool_input: dict, config: dict) -> str | None:
    """
    Why bouncer should skip this call (no LLM, no decision), or None to classify.

    Single source of truth for the config-derived skip conditions, shared by
    get_classification (pure path) and run_classify (so it can bail before
    logging a PENDING entry). The cwd-based project_has_bouncer gate is checked
    by callers before the config is loaded.
    """
    if not config.get("enabled", True):
        return "bouncer disabled in config"
    if not tool_intercepted(tool_name, config):
        return f"tool {tool_name!r} not intercepted (tools/groups config)"
    if _is_bouncer_diagnostic_command(tool_input.get("command", "")):
        return "bouncer diagnostic command"
    return None


_FAST_READ_TOOLS = frozenset({"read", "glob", "grep"})

_READ_ONLY_GIT_COMMANDS = frozenset({
    "cat-file",
    "diff",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "rev-list",
    "rev-parse",
    "show",
    "status",
})

_DANGEROUS_GIT_OPTIONS = frozenset({
    "--ext-diff",
    "--filters",
    "--help",
    "--no-index",
    "--open-files-in-pager",
    "--output",
    "--paginate",
    "--textconv",
})


def _trusted_root_for(value: str, cwd: Path,
                      roots: object) -> Path | None:
    """Return the matching root only when both views remain inside it."""
    if not isinstance(roots, list) or not isinstance(value, str):
        return None
    try:
        raw_path = Path(value).expanduser()
        base = Path(os.path.abspath(cwd.expanduser()))
        lexical = Path(os.path.abspath(
            raw_path if raw_path.is_absolute() else base / raw_path
        ))
        physical = lexical.resolve()
    except (OSError, RuntimeError, ValueError):
        return None

    for item in roots:
        if not isinstance(item, str) or not item.strip():
            continue
        try:
            raw_root = Path(item).expanduser()
            root = Path(os.path.abspath(
                raw_root if raw_root.is_absolute() else base / raw_root
            ))
            physical_root = root.resolve()
            lexical.relative_to(root)
            physical.relative_to(physical_root)
        except (OSError, RuntimeError, ValueError):
            continue
        return root
    return None


def _relative_pattern(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = Path(value).expanduser()
    return not path.is_absolute() and ".." not in path.parts


def _read_tool_path(tool_name: str, tool_input: dict,
                    cwd: Path) -> str | None:
    kind = tool_name.casefold()
    if kind not in _FAST_READ_TOOLS:
        return None
    if kind == "read":
        aliases = [key for key in ("file_path", "filePath")
                   if key in tool_input]
        if len(aliases) != 1 or "path" in tool_input:
            return None
        value = tool_input[aliases[0]]
        return value if isinstance(value, str) and value else None

    if "file_path" in tool_input or "filePath" in tool_input:
        return None
    pattern = tool_input.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return None
    if kind == "glob" and not _relative_pattern(pattern):
        return None
    if kind == "grep" and "include" in tool_input:
        if not _relative_pattern(tool_input["include"]):
            return None
    if "path" not in tool_input:
        return str(cwd)
    value = tool_input["path"]
    return value if isinstance(value, str) and value else None


def _git_option_is_dangerous(value: str) -> bool:
    bundled_editor = (value.startswith("-")
                      and not value.startswith("--")
                      and "O" in value[1:])
    if value == "-h" or bundled_editor:
        return True
    return any(value == option or value.startswith(option + "=")
               for option in _DANGEROUS_GIT_OPTIONS)


def _read_only_git_segment(parts: list[str]) -> bool:
    if parts and parts[0] == "GIT_OPTIONAL_LOCKS=0":
        parts = parts[1:]
    if not parts or parts[0] != "git":
        return False

    index = 1
    while index < len(parts) and parts[index] in (
        "--no-optional-locks", "--no-pager",
    ):
        index += 1
    if index >= len(parts):
        return False

    subcommand = parts[index]
    argv = parts[index + 1:]
    if subcommand == "remote":
        return argv in (["-v"], ["--verbose"])
    if subcommand not in _READ_ONLY_GIT_COMMANDS:
        return False
    return not any(_git_option_is_dangerous(arg) for arg in argv)


def _has_shell_expansion(command: str) -> bool:
    """Reject syntax whose argv changes after lexical inspection."""
    quote: str | None = None
    word_start = True
    index = 0
    while index < len(command):
        char = command[index]
        if quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
            elif char in "$`":
                return True
            index += 1
            continue
        if char == "\\":
            index += 2
            word_start = False
            continue
        if char in "'\"":
            quote = char
            word_start = False
        elif char in "$`*?[{}":
            return True
        elif char == "~" and word_start:
            return True
        else:
            word_start = char.isspace() or char in ";&|()<>"
        index += 1
    return quote is not None


def _is_read_only_git_command(command: str) -> bool:
    """Whether a shell line contains only narrow Git inspection commands."""
    if not command.strip() or _has_shell_expansion(command):
        return False
    parts = _lex_tokens(command.replace("\\\n", "").strip())
    if parts is None:
        return False

    segments: list[list[str]] = []
    current: list[str] = []
    for part in parts:
        if part in (";", "&&", "||", "\n"):
            if not current:
                return False
            segments.append(current)
            current = []
        elif part and all(char in _SEPARATOR_CHARS or char in "<>"
                          for char in part):
            return False
        else:
            current.append(part)
    if not current:
        return False
    segments.append(current)
    return all(_read_only_git_segment(segment) for segment in segments)


def _fast_path_allow_reason(tool_name: str, tool_input: dict, cwd: Path,
                            config: dict) -> str | None:
    fast_path = config.get("fast_path")
    if not isinstance(fast_path, dict):
        return None
    roots = fast_path.get("trusted_roots", [])

    read_tools = fast_path.get("read_tools", [])
    configured_reads = (
        {str(name).casefold() for name in read_tools}
        if isinstance(read_tools, list) else set()
    )
    if tool_name.casefold() in configured_reads:
        value = _read_tool_path(tool_name, tool_input, cwd)
        root = _trusted_root_for(value, cwd, roots) if value else None
        if root is not None:
            return f"trusted-root {tool_name} fast path ({root})"

    command = tool_input.get("command")
    if (tool_name.casefold() == "bash"
            and fast_path.get("read_only_git") is True
            and isinstance(command, str)
            and _trusted_root_for(str(cwd), cwd, roots) is not None
            and _is_read_only_git_command(command)):
        return "read-only Git fast path"
    return None


def _fallback_action(config: dict, key: str, harness: str,
                     permission_mode: str | None = None) -> str:
    """The configured `on_unsure` / `on_unavailable` action, resolved through
    the profile.

    Under a profile with no ASK channel (`solo`), every path that could produce
    an ASK resolves to something else: the harness's own floor where one is
    known to decide without a human, and `deny` where none is. "Known" is
    narrow on purpose — for Claude Code it means the `auto` permission mode
    and nothing else, so an abstain can never turn into a prompt nobody
    answers. Under `live` the configured action is used as written."""
    action = config.get(key, "ask")
    if profile_allows_ask(config):
        return action
    return resolve_unattended_action(action, harness, permission_mode)


def get_classification(
    tool_name: str,
    tool_input: dict,
    cwd: str,
    harness: str = "unknown",
    permission_mode: str | None = None,
) -> tuple[str, str, str | None, int | None, list[dict] | None]:
    """
    Pure logic: get decision and reason for a tool call.
    Returns (decision, reason, action_to_take, prompt_chars, queue_snapshot).

    decision: ALLOW | DENY | UNSURE | ESCALATE | SKIP
    reason:   text explanation
    action_to_take: ALLOW | DENY | ASK | None (if skipped/disabled)
    prompt_chars: combined system+user prompt length, or None if LLM not called
    """
    d = classify_call(tool_name, tool_input, cwd, harness, permission_mode)
    return (d["decision"], d["reason"], d["action"], d["prompt_chars"],
            d["queue_snapshot"])


def _session_launch_dir() -> Path | None:
    """The launch directory of the Claude Code session this hook runs
    under, or None (another harness, or no session). An agent's `cd`
    moves its shell, not this."""
    from . import proposals as _proposals
    try:
        launch, _nested = _proposals.calling_session()
    except Exception:
        return None
    return launch


def effective_cwd(cwd: Path) -> tuple[Path, Path | None]:
    """Where to look for the project, and the launch directory used when
    that is not `cwd` itself.

    The project is found from the hook's cwd, which is the agent's SHELL
    cwd. A session whose shell has moved somewhere unarmed — its scratchpad
    under /private/tmp, say — would otherwise run unjudged. So when `cwd`
    has no bouncer project above it, the session's launch directory is
    used instead, if that one has. The guard still reads paths from `cwd`.
    """
    if project_has_bouncer(cwd):
        return cwd, None
    launch = _session_launch_dir()
    if launch is not None and project_has_bouncer(launch):
        return launch, launch
    return cwd, None


def _llm_input(tool_input: dict) -> tuple[dict, str | None]:
    """The tool input the classifier is shown, and the command as shown
    when it differs from the one that runs."""
    command = tool_input.get("command")
    if not isinstance(command, str) or not command:
        return tool_input, None
    shown = normalize_tool_paths(command)
    if shown == command:
        return tool_input, None
    return dict(tool_input, command=shown), shown


def classify_call(
    tool_name: str,
    tool_input: dict,
    cwd: str,
    harness: str = "unknown",
    permission_mode: str | None = None,
) -> dict:
    """get_classification with everything it learned along the way:
    decision, reason, action, prompt_chars, queue_snapshot, plus
    `explain` (policy_quote, request_fact, tokens — whatever the reply
    carried), `classified_command` (the command as the classifier saw it,
    when it was rewritten) and `cwd_fallback` (the launch directory whose
    project was used, when the cwd had none)."""
    cwd_path = Path(cwd) if cwd else Path.cwd()
    project_cwd, fallback = effective_cwd(cwd_path)
    out = {"decision": "SKIP", "reason": "", "action": None,
           "prompt_chars": None, "queue_snapshot": None, "explain": {},
           "classified_command": None,
           "cwd_fallback": str(fallback) if fallback else None}

    def done(decision, reason, action=None, prompt_chars=None, snap=None):
        out.update(decision=decision, reason=reason, action=action,
                   prompt_chars=prompt_chars, queue_snapshot=snap)
        return out

    bypassed = bypass_source(project_cwd)
    if bypassed is not None:
        return done("SKIP",
                    f"bouncer is bypassed (enabled: bypass in {bypassed})")

    # The hard guard first, armed tree or not: "agents never edit bouncer
    # config" holds everywhere, not only where someone ran `bouncer init`.
    # It reads paths from the real cwd, not the fallback.
    management_denial = _management_denial_reason(tool_name, tool_input, cwd_path)
    if management_denial:
        return done("DENY", management_denial, "DENY", 0)

    config = _merged_config(project_cwd)
    if not project_has_bouncer(project_cwd):
        if _uninitialized_refuses(tool_name, config):
            return done("DENY", _UNINITIALIZED_BLOCKED_REASON, "DENY", 0)
        return done("SKIP", _NO_PROJECT_REASON)

    skip = _skip_reason(tool_name, tool_input, config)
    if skip:
        return done("SKIP", skip)

    command = tool_input.get("command", "")

    escalation = parse_escalation(command)
    if escalation is not None:
        escalate_reason, _underlying = escalation
        if not profile_allows_ask(config):
            return done("DENY", _ESCALATION_OFF_REASON, "DENY")
        return done("ESCALATE", escalate_reason, "ASK")

    fast_allow = _fast_path_allow_reason(
        tool_name, tool_input, cwd_path, config)
    if fast_allow:
        return done("ALLOW", fast_allow, "ALLOW", 0)

    llm_input, out["classified_command"] = _llm_input(tool_input)
    try:
        result = call_llm(tool_name, llm_input, project_cwd, config,
                          shell_cwd=cwd_path)
        decision, reason, prompt_chars, snap = result[:4]
        if len(result) > 4 and isinstance(result[4], dict):
            out["explain"] = result[4]
    except Exception as exc:
        decision, reason, prompt_chars, snap = None, str(exc), None, None

    if decision is None or decision in ("TIMEOUT", "LLM_ERROR"):
        display_dec = decision or "UNSURE"
        fallback_action = _fallback_action(config, "on_unavailable", harness,
                                           permission_mode)
        final_dec, final_reason = resolve_fallback(
            fallback_action,
            f"LLM unavailable: {reason}"
        )
        return done(display_dec, final_reason, final_dec, prompt_chars, snap)

    if decision in ("ALLOW", "DENY"):
        return done(decision, reason, decision, prompt_chars)

    # UNSURE
    fallback_action = _fallback_action(config, "on_unsure", harness,
                                       permission_mode)
    final_dec, final_reason = resolve_fallback(
        fallback_action,
        f"LLM unsure: {reason}"
    )
    return done("UNSURE", final_reason, final_dec, prompt_chars)


_NO_PROJECT_REASON = (
    "no bouncer project at the cwd or at the session's launch directory")


# `uninitialized: blocked` — what an agent is told in a tree with no
# .bouncer/config.yaml. Initializing is the user's step: `bouncer init` is
# self-management, which the guard refuses to every agent.
_UNINITIALIZED_BLOCKED_REASON = (
    "Bouncer is not initialized here: there is no .bouncer/config.yaml in "
    "this directory or any directory above it, and the user's bouncer "
    "config sets `uninitialized: blocked`, so every tool call here is "
    "refused. To work here, the user runs `bouncer init` in the project "
    "root. An agent cannot run it.")


def _uninitialized_refuses(tool_name: str, config: dict) -> bool:
    """Whether a call in an uninitialized tree is refused outright.

    `disabled` (the default) treats the tree exactly like a project with
    `enabled: false`: the guard alone. `blocked` refuses every call bouncer
    would intercept — not harness plumbing excluded from `tools:` (e.g.
    ToolSearch), which bouncer never sees in any project either."""
    return (config.get("uninitialized", "disabled") == "blocked"
            and tool_intercepted(tool_name, config))


def run_classify(
    tool_name: str,
    tool_input: dict,
    cwd: str,
    session_id: str,
    fmt: str = "json",
    harness: str = "unknown",
    permission_mode: str | None = None,
) -> None:
    """
    Legacy/CLI entry point: classifies, logs, updates activity,
    and EXITS the process.
    """
    cwd_path = Path(cwd) if cwd else Path.cwd()
    # The project comes from the cwd, or from the session's launch
    # directory when the cwd has none (see effective_cwd). The guard below
    # still reads paths from cwd_path.
    project_cwd, fallback = effective_cwd(cwd_path)
    base_extra = {"cwd_fallback": str(fallback)} if fallback else {}

    # `enabled: bypass`: nothing runs at all, not even the guard. (cmd_classify
    # checks first; this covers in-process callers.)
    if bypass_source(project_cwd) is not None:
        sys.exit(0)

    # Initialized or not, the guards below run. Only what follows them
    # differs: an uninitialized tree (no .bouncer/config.yaml anywhere up to
    # $HOME) has no project log, no profile state and no escalation, and gets
    # what `uninitialized:` says — see _uninitialized_refuses.
    armed          = project_has_bouncer(project_cwd)
    config         = _merged_config(project_cwd)
    proj_log       = project_log_file(project_cwd) if armed else None
    bouncer_dir    = _find_bouncer_dir(project_cwd) if armed else None
    rid            = os.getpid()
    command        = tool_input.get("command", "")

    # Effective ASK capability = profile ∧ harness. Both halves are needed:
    # the profile says whether anyone is on the line, the format says whether
    # this harness has a channel to reach them at all. It feeds the DENY
    # wording below and, via note_harness, the indicator. An uninitialized
    # tree has nowhere to record a profile and never asks.
    profile_ask = armed and profile_allows_ask(config)
    if armed:
        note_harness(bouncer_dir, harness, harness_can_ask(fmt),
                     permission_mode)

    # Footgun cover, not a security boundary: an agent that notices `bouncer
    # profile` exists must not helpfully flip itself to `live`. The CLI
    # resolves its target project from its own cwd — the same cwd this hook
    # was handed — so any set seen here is a session setting its own profile.
    # Kept separate from _management_denial_reason below: the sets are
    # disjoint, and this one earns its own wording.
    profile_target = _parse_profile_set_command(command)
    if profile_target is not None:
        log_decision(tool_name, tool_input, cwd, "DENY",
                     _PROFILE_SELF_SET_REASON, config, proj_log)
        _emit_hook_response("DENY", _PROFILE_SELF_SET_REASON, fmt, profile_ask)
        return

    management_denial = _management_denial_reason(tool_name, tool_input, cwd_path)
    if management_denial:
        log_decision(tool_name, tool_input, cwd, "DENY", management_denial,
                     config, proj_log, extra=base_extra)
        notify_decision(
            cfg=config,
            tool_name=tool_name,
            tool_input=tool_input,
            cwd=cwd,
            session_id=session_id,
            decision="DENY",
            action="DENY",
            reason=management_denial,
            request_id=None,
            proj_log=proj_log,
        )
        _emit_hook_response("DENY", management_denial, fmt, profile_ask)
        return

    if not armed:
        if _uninitialized_refuses(tool_name, config):
            log_decision(tool_name, tool_input, cwd, "DENY",
                         _UNINITIALIZED_BLOCKED_REASON, config, None)
            _emit_hook_response("DENY", _UNINITIALIZED_BLOCKED_REASON, fmt,
                                False)
            return
        # Unjudged: say so in the user log, so a call that ran with no
        # classifier is never silent.
        log_decision(tool_name, tool_input, cwd, "SKIP", _NO_PROJECT_REASON,
                     config, None)
        sys.exit(0)

    # `bouncer escalate [reason]` is the out-of-band escalation signal that
    # works for any tool: it arms a one-shot grant for this project's most
    # recent denial, then the agent re-issues the denied call. Intercept it
    # here (before skip/LLM) so the arming runs with the hook payload's
    # session_id + cwd. Allowing the command lets the CLI print a confirmation.
    # Under a profile with no ASK channel there is nobody to arm it for, so
    # refuse before any grant state exists — an agent trying from habit or a
    # stale brief gets an immediate answer instead of a wait.
    escalate_reason = _parse_escalate_command(command)
    if escalate_reason is not None:
        if not profile_ask:
            log_decision(tool_name, tool_input, cwd, "DENY",
                         _ESCALATION_OFF_REASON, config, proj_log)
            _emit_hook_response("DENY", _ESCALATION_OFF_REASON, fmt,
                                profile_ask)
            return
        if bouncer_dir is not None:
            arm_escalation(bouncer_dir, escalate_reason)
        _emit_hook_response("ALLOW", "bouncer: escalation armed", fmt,
                            profile_ask)
        return

    # Bail on the config-derived SKIP conditions (disabled, tool not in the
    # intercept list, bouncer's own diagnostic commands) BEFORE logging a
    # PENDING entry — otherwise a non-intercepted call strands a PENDING with
    # no resolving entry. Shares _skip_reason with get_classification.
    skip = _skip_reason(tool_name, tool_input, config)
    if skip:
        log_decision(tool_name, tool_input, cwd, "SKIP", skip, config,
                     proj_log, extra=base_extra)
        sys.exit(0)

    # ESCALATE bypasses the LLM, so we log a single entry (no PENDING).
    if parse_escalation(command) is not None:
        # The profile gate sits ahead of this whole branch, because
        # parse_escalation short-circuits past the LLM straight to
        # _emit_hook_response — a check further down would never run. The
        # agent gets its DENY back immediately and no ASK state is created.
        if not profile_ask:
            log_decision(tool_name, tool_input, cwd, "DENY",
                         _ESCALATION_OFF_REASON, config, proj_log)
            notify_decision(
                cfg=config,
                tool_name=tool_name,
                tool_input=tool_input,
                cwd=cwd,
                session_id=session_id,
                decision="DENY",
                action="DENY",
                reason=_ESCALATION_OFF_REASON,
                request_id=None,
                proj_log=proj_log,
            )
            _emit_hook_response("DENY", _ESCALATION_OFF_REASON, fmt,
                                profile_ask)
            return

        decision, reason, action, _, _snap = get_classification(
            tool_name, tool_input, cwd, harness, permission_mode)
        if decision == "SKIP":
            sys.exit(0)

        # Gate: only honor the escalation if the underlying command was
        # actually attempted (bare, without the prefix) recently this session.
        # Curbs agents that pre-emptively escalate commands they never tried.
        if config.get("escalation_requires_attempt", True):
            underlying = strip_escalate_prefix(command)
            ttl = config.get("escalation_attempt_ttl", 300)
            if not was_attempted(underlying, session_id, ttl):
                reject = (
                    "The command under your `# ESCALATE:` marker doesn't match "
                    "a command you submitted recently. Resubmit it byte-for-byte "
                    "(whitespace aside), changing only the marker, then escalate "
                    "that exact text. Escalation is gated to a command bouncer "
                    "has already seen this session."
                )
                log_decision(tool_name, tool_input, cwd, "DENY", reject,
                             config, proj_log)
                notify_decision(
                    cfg=config,
                    tool_name=tool_name,
                    tool_input=tool_input,
                    cwd=cwd,
                    session_id=session_id,
                    decision="DENY",
                    action="DENY",
                    reason=reject,
                    request_id=None,
                    proj_log=proj_log,
                )
                _emit_hook_response("DENY", reject, fmt, profile_ask)
                return

        log_decision(tool_name, tool_input, cwd, "ESCALATE", reason,
                     config, proj_log)
        notify_decision(
            cfg=config,
            tool_name=tool_name,
            tool_input=tool_input,
            cwd=cwd,
            session_id=session_id,
            decision="ESCALATE",
            action=action,
            reason=reason,
            request_id=None,
            proj_log=proj_log,
        )
        _emit_hook_response(action, f"agent escalation requested: {reason}",
                            fmt, profile_ask)
        return

    # Cross-tool escalation: if the agent armed a grant for this exact call (via
    # `bouncer escalate`) after it was denied, honor it as an ESCALATE without
    # consulting the LLM. One-shot — take_grant consumes it.
    # Cross-tool grants are only consumed while the profile has an ASK
    # channel. Under `solo` the grant is left untouched to expire, and the
    # re-issued call goes to the LLM like any other — which is what a call
    # with no appeal available should do.
    grant_reason = (take_grant(bouncer_dir, tool_name, tool_input)
                    if bouncer_dir is not None and profile_ask else None)
    if grant_reason is not None:
        log_decision(tool_name, tool_input, cwd, "ESCALATE", grant_reason,
                     config, proj_log)
        notify_decision(
            cfg=config,
            tool_name=tool_name,
            tool_input=tool_input,
            cwd=cwd,
            session_id=session_id,
            decision="ESCALATE",
            action="ASK",
            reason=grant_reason,
            request_id=None,
            proj_log=proj_log,
        )
        _emit_hook_response(
            "ASK", f"agent escalation requested: {grant_reason}",
            fmt, profile_ask)
        return

    fast_allow = _fast_path_allow_reason(
        tool_name, tool_input, cwd_path, config)
    if fast_allow:
        log_decision(tool_name, tool_input, cwd, "ALLOW", fast_allow,
                     config, proj_log)
        notify_decision(
            cfg=config,
            tool_name=tool_name,
            tool_input=tool_input,
            cwd=cwd,
            session_id=session_id,
            decision="ALLOW",
            action="ALLOW",
            reason=fast_allow,
            request_id=None,
            prompt_chars=0,
            proj_log=proj_log,
        )
        _emit_hook_response("ALLOW", fast_allow, fmt, profile_ask)
        return

    signal.signal(signal.SIGUSR1, lambda sig, frame: ABORT_EVENT.set())

    log_decision(tool_name, tool_input, cwd, "PENDING", "calling LLM",
                 None, proj_log, rid)

    t0 = time.monotonic()
    detail = classify_call(tool_name, tool_input, cwd, harness,
                           permission_mode)
    decision, reason, action = (detail["decision"], detail["reason"],
                                detail["action"])
    prompt_chars, snap = detail["prompt_chars"], detail["queue_snapshot"]
    elapsed = time.monotonic() - t0

    if decision == "SKIP":
        sys.exit(0)

    if ABORT_EVENT.is_set():
        if config.get("on_abort") == "deny":
            decision, reason, action = "DENY", "aborted — refused", "DENY"
        else:
            decision, reason, action = ("ALLOW", "user aborted — allowing",
                                        "ALLOW")

    # Why, as fields: the policy line relied on, the fact in the request that
    # triggered it, the command as the classifier saw it if that was
    # rewritten, and the launch directory if the cwd had no project.
    extra = dict(base_extra, **detail["explain"])
    if detail["classified_command"]:
        extra["classified_command"] = detail["classified_command"]
    log_decision(tool_name, tool_input, cwd, decision, reason,
                 config, proj_log, rid,
                 elapsed_s=elapsed, prompt_chars=prompt_chars,
                 queue_snapshot=snap, extra=extra)
    # Record this bare attempt so a later `# ESCALATE:` of the same command is
    # recognized as a genuine retry rather than a pre-emptive escalation.
    if config.get("escalation_requires_attempt", True):
        record_attempt(command, session_id)
    # Remember a denial so a later `bouncer escalate` can route this exact call
    # to the user — the cross-tool equivalent of the bash attempt gate.
    if decision == "DENY" and bouncer_dir is not None:
        record_denial(bouncer_dir, tool_name, tool_input, reason)
    notify_decision(
        cfg=config,
        tool_name=tool_name,
        tool_input=tool_input,
        cwd=cwd,
        session_id=session_id,
        decision=decision,
        action=action,
        reason=reason,
        request_id=rid,
        elapsed_s=elapsed,
        prompt_chars=prompt_chars,
        proj_log=proj_log,
    )

    if action:
        _emit_hook_response(action, reason, fmt, profile_ask)
    else:
        sys.exit(0)
