#!/usr/bin/env python3
"""bouncer-badge (badge/bouncer-badge.c) prints what the Python badges
print, byte for byte, in every profile state; it serves from the cache only
while nothing it depends on has changed; and it draws the activity strip
from the live log. Everything runs in a scratch HOME."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "badge" / "bouncer-badge.c"
CC = shutil.which("cc")


@unittest.skipUnless(CC, "no C compiler")
class Badge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(tempfile.mkdtemp())
        cls.exe = cls.build / "bouncer-badge"
        subprocess.run([CC, "-O2", "-Wall", "-Wextra", "-Werror", "-o",
                        cls.exe, SRC], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.build, ignore_errors=True)

    def setUp(self):
        self.home = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        (self.home / ".config/bouncer").mkdir(parents=True)
        (self.home / ".config/bouncer/config.yaml").write_text(
            "enabled: true\ndefault_profile: live\n")
        self.proj = self.home / "proj"
        (self.proj / ".bouncer").mkdir(parents=True)
        (self.proj / ".bouncer/config.yaml").write_text("enabled: true\n")
        self.sub = self.proj / "src/deep"
        self.sub.mkdir(parents=True)
        self.plain = self.home / "elsewhere"
        self.plain.mkdir()
        # Python's own `bouncer`, first on PATH: the reader's fallback.
        py = Path(sys.executable).parent        # bouncer needs 3.11+
        self.env = {"HOME": str(self.home), "LANG": "en_US.UTF-8",
                    "PATH": f"{HERE / 'bin'}:{py}:/usr/bin:/bin"}

    # -- the two sides ----------------------------------------------------

    def python(self, kind, cwd, width=10):
        cmd = [str(HERE / "bin/bouncer"), kind, "--cwd", str(cwd),
               "--as", "tmux"]
        if kind == "activity":
            cmd += ["--project"] + ([] if width is None
                                    else ["--width", str(width)])
        p = subprocess.run(cmd, env=self.env, capture_output=True)
        return p.stdout

    def badge(self, kind, cwd, width=10, hit_only=False):
        """hit_only: no `bouncer` on PATH, so only a cache hit can answer."""
        env = dict(self.env)
        if hit_only:
            env["PATH"] = "/usr/bin:/bin"
        cmd = [str(self.exe), kind, str(cwd)]
        if kind == "activity" and width is not None:
            cmd.append(str(width))
        p = subprocess.run(cmd, env=env, capture_output=True)
        return p.stdout, p.returncode

    def same(self, kind, cwd, width=10, hit=True):
        """Python and the reader agree, cold and warm; warm is a hit."""
        want = self.python(kind, cwd, width)
        cold, _ = self.badge(kind, cwd, width)
        self.assertEqual(cold, want, f"cold {kind} {cwd}")
        warm, code = self.badge(kind, cwd, width, hit_only=hit)
        self.assertEqual(warm, want, f"warm {kind} {cwd}")
        if hit:
            self.assertEqual(code, 0)
        return want

    def log(self, *rows, raw=None):
        lines = [json.dumps(r) if isinstance(r, dict) else r for r in rows]
        text = "\n".join(lines) + "\n" if raw is None else raw
        (self.proj / ".bouncer/log.jsonl").write_text(text, encoding="utf-8")

    def set_profile(self, name):
        subprocess.run([str(HERE / "bin/bouncer"), "profile", name],
                       cwd=self.proj, env=self.env, check=True,
                       capture_output=True)

    def note_harness(self, can_ask):
        code = ("import sys; sys.path.insert(0, %r);"
                "from pathlib import Path; from bouncer import profile as p;"
                "p.note_harness(Path(%r) / '.bouncer', 'codex', %r)"
                % (str(HERE), str(self.proj), can_ask))
        subprocess.run([sys.executable, "-c", code], env=self.env,
                       check=True)

    # -- profile states -----------------------------------------------------

    def test_profile_states(self):
        for cwd in (self.proj, self.sub, self.plain):
            self.same("profile", cwd)
        self.assertEqual(self.python("profile", self.proj),
                         b"#[fg=green]live#[default]")
        self.assertEqual(self.python("profile", self.plain), b"")

    def test_solo_degraded_bypass_disabled_and_back(self):
        outs = []
        self.set_profile("solo")
        outs.append(self.same("profile", self.sub))
        self.set_profile("live")
        outs.append(self.same("profile", self.sub))
        self.note_harness(False)                 # live, but nobody to ask
        outs.append(self.same("profile", self.sub))
        cfg = self.proj / ".bouncer/config.yaml"
        cfg.write_text("enabled: bypass\n")
        outs.append(self.same("profile", self.sub))
        cfg.write_text("enabled: false\n")
        outs.append(self.same("profile", self.sub))
        cfg.write_text("enabled: true\n")
        outs.append(self.same("profile", self.sub))
        self.assertEqual(outs, [
            b"#[fg=red]solo#[default]", b"#[fg=green]live#[default]",
            b"#[bg=yellow,fg=black,bold]solo#[default]",
            b"#[bg=red,fg=white,bold]bypass#[default]", b"",
            b"#[bg=yellow,fg=black,bold]solo#[default]"])

    def test_user_config_change_is_seen(self):
        self.same("profile", self.proj)
        (self.home / ".config/bouncer/config.yaml").write_text(
            "enabled: true\ndefault_profile: solo\n")
        self.assertEqual(self.same("profile", self.proj),
                         b"#[fg=red]solo#[default]")

    def test_a_new_project_below_is_seen(self):
        self.same("profile", self.sub)
        inner = self.proj / "src/.bouncer"
        inner.mkdir()
        (inner / "config.yaml").write_text("enabled: bypass\n")
        self.assertEqual(self.same("profile", self.sub),
                         b"#[bg=red,fg=white,bold]bypass#[default]")

    # -- activity -----------------------------------------------------------

    ROWS = [
        {"decision": "ALLOW", "tool": "Bash"},
        {"decision": "DENY", "tool": "Edit"},
        {"decision": "UNSURE", "tool": "Read"},
        {"decision": "TIMEOUT", "tool": "Write"},
        {"decision": "LLM_ERROR", "tool": "Glob"},
        {"decision": "ESCALATE", "tool": "Grep"},
        {"decision": "BREAK"},
        {"decision": "PENDING", "tool": "Bash"},
        {"decision": "SKIP", "tool": "mcp__x__y"},
        {"decision": "allow", "tool": "bash"},
        {"decision": "ALLOW", "tool": "mcp__polly__reply"},
        {"decision": "BLOCK", "tool": "WebFetch"},
        {"decision": "ALLOW", "tool": "WEBSEARCH"},
        "",
        "   ",
        "not json",
        '{"decision": "DENY", "tool": "Task", "decision": "ALLOW"}',
        '{"decision": "ALL\\u004fW", "tool": "Bash", "x": [1, {"y": null}]}',
        {"decision": "NEWKIND", "tool": "Task"},
        {"decision": "", "tool": "Bash"},
        {"tool": "Bash"},
        {"decision": "ALLOW", "tool": "Bash", "reason": "café — ok"},
    ]

    def test_activity_matches_across_widths(self):
        self.log(*self.ROWS)
        for width in (1, 3, 10, 40, 0, -2, None):
            with self.subTest(width=width):
                self.same("activity", self.sub, width)

    def test_activity_markers(self):
        self.same("activity", self.plain)            # no project
        self.same("activity", self.proj)             # no log yet
        self.log("", "junk")
        self.same("activity", self.proj)             # nothing to show
        (self.proj / ".bouncer/config.yaml").write_text("enabled: false\n")
        self.same("activity", self.proj)             # ⊘ in red

    def test_colour_overrides(self):
        (self.proj / ".bouncer/config.yaml").write_text(
            "enabled: true\nactivity:\n  colors:\n    ALLOW: dim\n"
            "    DENY: nosuchstyle\n    NEWKIND: cyan\n")
        self.log(*self.ROWS)
        self.same("activity", self.proj, 40)

    def test_new_log_rows_need_no_python(self):
        self.log({"decision": "ALLOW", "tool": "Bash"})
        self.same("activity", self.proj)
        with open(self.proj / ".bouncer/log.jsonl", "a") as f:
            f.write(json.dumps({"decision": "DENY", "tool": "Edit"}) + "\n")
        got, code = self.badge("activity", self.proj, hit_only=True)
        self.assertEqual(code, 0)
        self.assertEqual(got, self.python("activity", self.proj))
        self.assertIn(b"#[fg=red]E", got)

    def test_a_long_log(self):
        rows = [{"decision": "ALLOW", "tool": "Bash", "pad": "x" * 300}] * 900
        rows += [{"decision": "DENY", "tool": "Edit"}]
        self.log(*rows)
        self.same("activity", self.proj, 500)

    def test_lines_it_does_not_read_go_to_python(self):
        for raw in (
                '{"decision": "ALLOW", "tool": "Bash"}\r\n',
                '{"decision": "ALLOW", "tool": "B ash"}\n',
                '{"decision": "ALLÖW", "tool": "Bash"}\n',
                '{"decision": 5, "tool": "Bash"}\n',
                '[1, 2]\n',
                '{"decision": "ALLOW", "tool": "Bash\\u0000"}\n'):
            with self.subTest(raw=raw):
                self.log(raw=raw)
                self.python("activity", self.proj)   # leaves the cache
                got, code = self.badge("activity", self.proj, hit_only=True)
                want = self.python("activity", self.proj)
                self.assertNotEqual(code, 0, "read it itself")  # to Python
                self.assertEqual(got, b"")
                self.assertEqual(self.badge("activity", self.proj)[0], want)


if __name__ == "__main__":
    unittest.main()
