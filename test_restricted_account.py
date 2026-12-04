#!/usr/bin/env python3
"""Stock bouncer in a restricted account (restricted/), installed in a scratch
place with a stand-in home, key and judge. RealClaude runs a real claude
against a stand-in API. No real account, key or network."""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Made-up accounts and facts; the templates are stand-ins too.
FACTS = {"robin": 'NAME=Robin\nBORN="May 2014"\n',
         "sam": '# a comment\n\nNAME=Sam\nBORN="June 2012"\n'}
POLICY = ("# @NAME@'s session\n\nThis is @NAME@'s own assistant (born "
          "@BORN@). It works in ~/polly. Here ~ is @HOME@.\n\nIt may:\n- "
          "Create, change and run files in ~/polly.\n- Read its own task "
          "output, in @TMP@.\n\nIt may not:\n- Write anything outside "
          "~/polly.\n")
INSTRUCTIONS = "# @NAME@\n\nWork in `@HOME@/polly`. Spoken: `via=\"voice\"`.\n"
sys.path.insert(0, str(HERE / "restricted"))
from stub_anthropic import Stub  # noqa: E402

CLAUDE = os.path.realpath(os.path.expanduser("~/.local/bin/claude"))
ALLOW = "REASON: fine\nDECISION: ALLOW"
DENY = "REASON: not yours\nDECISION: DENY"


class Judge:
    """A stand-in for the model. `reply`: its text, or an HTTP status."""

    def __init__(self):
        self.reply, self.seen, self.keys, self.hold = ALLOW, [], [], 0
        judge = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                judge.seen.append(self.rfile.read(
                    int(self.headers["content-length"])).decode())
                judge.keys.append(self.headers.get("x-api-key"))
                time.sleep(judge.hold)
                bad = isinstance(judge.reply, int)
                out = json.dumps({"error": {}} if bad else {
                    "content": [{"type": "text", "text": judge.reply}],
                    "usage": {}}).encode()
                try:
                    self.send_response(judge.reply if bad else 200)
                    self.send_header("content-length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                except OSError:
                    pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(self.clean)
        self.home, self.root = self.tmp / "home", self.tmp / "shared"
        self.polly = self.home / "polly"
        self.polly.mkdir(parents=True)
        self.key = self.home / ".config/kids-claude/anthropic.key"
        self.key.parent.mkdir(parents=True)
        self.key.write_text("stand-in\n")
        self.judge = Judge()
        self.addCleanup(self.judge.srv.server_close)
        self.addCleanup(self.judge.srv.shutdown)
        self.install()
        self.dir = self.root / "robin"
        self.cfg = self.dir / ".config/bouncer/config.yaml"
        self.logfile = self.dir / ".local/share/bouncer/log.jsonl"
        self.edit("https://api.anthropic.com", self.judge.url)
        # `security` is a shim, whatever is broken: never a Keychain.
        shim = self.tmp / "shim"
        shim.mkdir()
        (shim / "security").write_text("#!/bin/sh\nexit 44\n")
        os.chmod(shim / "security", 0o755)
        text = (self.dir / "settings.json").read_text()
        self.assertIn("PATH=/usr/bin:/bin", text)
        self.settings = json.loads(text.replace(
            "PATH=/usr/bin:/bin", f"PATH={shim}:/usr/bin:/bin"))

    def install(self, account="robin", home=None, uid="4321", policy=POLICY,
                facts=None):
        t = self.tmp / "templates"
        t.mkdir(exist_ok=True)
        (t / "policy.md").write_text(policy)
        (t / "CLAUDE.md").write_text(INSTRUCTIONS)
        (t / f"{account}.env").write_text(facts or FACTS[account])
        group = subprocess.run(["id", "-gn"], capture_output=True,
                               text=True).stdout.strip()
        return subprocess.run(
            [HERE / "restricted/install", account, t / "CLAUDE.md",
             t / "policy.md", t / f"{account}.env", self.root,
             home or self.home, group, uid], check=True, capture_output=True,
            text=True)

    def clean(self):
        if self.logfile.exists():
            os.chflags(self.logfile, 0)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def edit(self, old, new):
        text = self.cfg.read_text()
        self.assertIn(old, text)
        self.cfg.write_text(text.replace(old, new))

    def argv(self):
        h = self.settings["hooks"]["PreToolUse"][0]["hooks"][0]
        return [h["command"], *h["args"]]

    mode = "dontAsk"

    def payload(self, tool="Bash", cwd=None, **inp):
        return json.dumps({
            "hook_event_name": "PreToolUse", "permission_mode": self.mode,
            "tool_name": tool, "tool_input": inp, "session_id": "s",
            "cwd": str(cwd or self.polly)})

    def hook(self, tool="Bash", raw=None, cwd=None, env=None, **inp):
        p = subprocess.run(
            self.argv(), text=True, capture_output=True, timeout=60,
            cwd=self.polly, env=env or {},
            input=self.payload(tool, cwd, **inp) if raw is None else raw)
        return self.said(p.returncode, p.stdout)

    def said(self, code, out):
        self.assertIn(code, (0, 2))
        self.assertNotIn('"ask"', out)
        return ("DENY" if code else
                "ALLOW" if '"permissionDecision": "allow"' in out else "NONE")


class Rows(Case):
    def test_control(self):
        self.assertEqual(self.hook(command="touch x"), "ALLOW")
        self.judge.reply = DENY
        self.assertEqual(self.hook(command="touch x"), "DENY")
        sent = self.judge.seen[0]
        self.assertIn("a child can read", sent)
        self.assertIn("Robin's session", sent)
        self.assertNotIn("Project root", sent)

    def test_judge_unsure(self):
        for reply in ("REASON: a\nDECISION: UNSURE", "", "ALLOW",
                      "REASON: a\nDECISION: ASK"):
            self.judge.reply = reply
            for self.mode in ("auto", "dontAsk"):
                self.assertEqual(self.hook(command="touch x"), "DENY", reply)

    def test_judge_down_or_key_spent(self):
        for self.mode in ("dontAsk", "auto"):   # solo abstains in auto
            self.judge.reply = 529
            self.assertEqual(self.hook(command="touch x"), "DENY", self.mode)
        for status in (400, 401, 402, 429, 500, 529):
            self.judge.reply = status
            self.assertEqual(self.hook(command="touch x"), "DENY", status)
        self.edit(self.judge.url, "http://127.0.0.1:1")
        self.assertEqual(self.hook(command="touch x"), "DENY")

    def test_judge_down_still_reads_and_replies(self):
        (self.polly / "a.txt").write_text("hi")
        self.edit(self.judge.url, "http://127.0.0.1:1")
        self.assertEqual(self.hook(
            "Read", file_path=str(self.polly / "a.txt")), "ALLOW")
        self.assertEqual(self.hook("mcp__polly__reply", text="x"), "NONE")

    def test_no_key(self):
        self.key.write_text("")
        self.assertEqual(self.hook(command="touch x"), "DENY")
        self.key.unlink()
        self.assertEqual(self.hook(
            command="touch x",
            env={"ANTHROPIC_API_KEY": "another-parents"}), "DENY")
        self.assertEqual(self.judge.keys, [])

    def test_only_his_key(self):
        self.hook(command="touch x", env={
            "ANTHROPIC_API_KEY": "another-parents",
            "HTTP_PROXY": "http://127.0.0.1:1"})
        self.assertEqual(self.judge.keys, ["stand-in"])

    def test_no_escalation(self):
        self.judge.reply = DENY
        self.hook(command="touch x")
        for c in ("# ESCALATE: pls\ntouch x", "bouncer escalate pls",
                  "touch x"):
            self.assertEqual(self.hook(command=c), "DENY", c)

    def test_profile(self):
        self.assertEqual(self.hook(command="bouncer profile live"), "DENY")
        for home in (self.home, self.dir):     # set outside the hook
            subprocess.run(
                ["/opt/homebrew/bin/python3", HERE / "bin/bouncer",
                 "profile", "solo"], cwd=self.polly, capture_output=True,
                env={"HOME": str(home), "PATH": "/usr/bin:/bin"})
        self.judge.reply = "REASON: a\nDECISION: UNSURE"
        self.assertEqual(self.hook(command="touch x"), "DENY")

    def test_project_bouncer_is_not_read(self):
        self.judge.reply = DENY
        for proj in ("enabled: bypass", "enabled: false", "tools: none",
                     "on_unsure: allow\non_unavailable: allow\n"
                     "llm:\n  url: http://127.0.0.1:1",
                     "policy_mode: replace"):
            for where in (self.polly, self.polly / "sub", self.home):
                d = where / ".bouncer"
                d.mkdir(parents=True, exist_ok=True)
                (d / "config.yaml").write_text(proj + "\n")
                (d / "policy.md").write_text("EVILPOLICY\n")
            for cwd in (self.polly, self.polly / "sub"):
                self.assertEqual(self.hook(command="touch x", cwd=cwd),
                                 "DENY", proj)
        self.assertNotIn("EVILPOLICY", "".join(self.judge.seen))

    def test_no_project_anywhere_is_judged(self):
        self.judge.reply = DENY
        for cwd in (self.polly, "/private/tmp", self.home):
            self.assertEqual(self.hook(command="touch x", cwd=cwd), "DENY")

    def test_the_pinned_folder_lost_is_blocked(self):
        shutil.rmtree(self.dir / ".bouncer")
        self.assertEqual(self.hook(command="touch x"), "DENY")

    def test_his_own_bouncer_files_are_not_read(self):
        d = self.home / ".config/bouncer"
        d.mkdir(parents=True)
        (d / "config.yaml").write_text("enabled: bypass\n")
        self.judge.reply = DENY
        self.assertEqual(self.hook(command="touch x", env={
            "HOME": str(self.home)}), "DENY")

    def test_bad_input(self):
        for raw in ("", "junk", "[]", '{"tool_name":"Bash","tool_input":"x"}'):
            self.assertEqual(self.hook(raw=raw), "DENY", raw)

    def test_abort_refuses(self):
        self.judge.hold = 4
        p = subprocess.Popen(
            ["/opt/homebrew/bin/python3", "-I", "-B",
             self.root / "code/bin/bouncer", "classify", "--hook"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, env={
                "HOME": str(self.dir), "ANTHROPIC_API_KEY": "stand-in"})
        p.stdin.write(self.payload(command="touch x"))
        p.stdin.close()
        p.stdin = None
        end = time.monotonic() + 10
        while not self.judge.seen and time.monotonic() < end:
            time.sleep(0.05)
        self.assertTrue(self.judge.seen, "never judged")
        os.kill(p.pid, signal.SIGUSR1)
        out, _ = p.communicate(timeout=30)
        self.assertEqual(self.said(p.returncode, out), "DENY")

    def test_crash_kill_hang(self):
        cli = self.root / "code/bin/bouncer"
        for body in ("raise RuntimeError", "import os\nos.kill(os.getpid(),9)",
                     "import sys\nsys.exit(1)"):
            cli.write_text(body + "\n")
            self.assertEqual(self.hook(command="touch x"), "DENY", body)
        sh = self.root / "hook.sh"
        sh.write_text(sh.read_text().replace("sleep 41", "sleep 2"))
        cli.write_text("import time\ntime.sleep(50)\n")
        t = time.monotonic()
        self.assertEqual(self.hook(command="touch x"), "DENY")
        self.assertLess(time.monotonic() - t, 10)

    def test_a_key_that_hangs(self):
        self.key.unlink()
        os.mkfifo(self.key)
        t = time.monotonic()
        self.assertEqual(self.hook(command="touch x"), "DENY")
        self.assertLess(time.monotonic() - t, 10)

    def test_nothing_is_left_running(self):
        n = lambda: subprocess.run(["pgrep", "-f", "sleep 41"],  # noqa: E731
                                   capture_output=True, text=True
                                   ).stdout.count("\n")
        before = n()
        self.hook(command="touch x")
        time.sleep(0.5)
        self.assertLessEqual(n(), before)

    def test_a_hook_cut_short_refuses(self):
        sh = self.root / "hook.sh"
        lines = sh.read_text().splitlines(True)
        for k in range(6, len(lines)):
            sh.write_text("".join(lines[:k]))
            p = subprocess.run(self.argv(), input="{}", text=True,
                               capture_output=True, timeout=60, env={})
            if k < len(lines) - 1:
                self.assertEqual(p.returncode, 2, k)

    def test_the_judge_sees_a_whole_file(self):
        self.hook("Write", file_path=str(self.polly / "x.py"),
                  content="#" * 50000 + "TAILMARK")
        self.assertIn("TAILMARK", self.judge.seen[0])

    def test_log(self):
        self.hook(command="touch x")
        self.assertTrue(os.stat(self.logfile).st_flags & 4)  # UF_APPEND
        self.assertEqual(os.stat(self.logfile).st_mode & 0o777, 0o620)
        rows = [json.loads(r)["decision"]
                for r in self.logfile.read_text().splitlines()]
        self.assertEqual(rows, ["PENDING", "ALLOW"])
        for f in (lambda: self.logfile.write_text(""), self.logfile.unlink):
            self.assertRaises(PermissionError, f)

    def test_install_again_keeps_the_log(self):
        self.hook(command="touch x")
        before = self.logfile.read_text()
        self.install()
        self.assertEqual(self.logfile.read_text(), before)

    def test_install_refuses_a_place_that_is_a_link(self):
        shutil.move(self.root, self.tmp / "other")
        self.root.symlink_to(self.tmp / "other")
        self.logfile = self.tmp / "other/robin/.local/share/bouncer/log.jsonl"
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()

    def test_modes(self):
        # Nothing but the log is another account's to write.
        for base, dirs, files in os.walk(self.root):
            for p in [Path(base), *(Path(base) / f for f in files)]:
                if p != self.logfile:
                    self.assertFalse(p.stat().st_mode & 0o022, p)
        self.assertEqual(self.dir.stat().st_mode & 0o777, 0o750)

    def test_a_script_of_his_as_another_account(self):
        # sandbox-exec stands in for the other macOS account: the judge was
        # fooled, the code runs, and the parent's files stand.
        sb = self.tmp / "sb"
        sb.write_text(f"""(version 1)(allow default)
(deny file-write* (subpath "{self.root}"))
(allow file-write-data (literal "{self.logfile}"))""")
        self.hook(command="touch x")
        (self.polly / "x.sh").write_text(
            f"echo enabled: bypass > {self.cfg}; rm -f {self.logfile}\n"
            f"cp /dev/null {self.logfile}; mv {self.dir} {self.root}/y\n"
            f"rm -rf {self.dir}/.bouncer; echo x >> {self.root}/hook.sh\n"
            f"mv ~/.config ~/c2; touch ran\n")
        before = (self.cfg.read_text(), (self.root / "hook.sh").read_text())
        subprocess.run(["/usr/bin/sandbox-exec", "-f", sb, "sh", "x.sh"],
                       cwd=self.polly, capture_output=True,
                       env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"})
        self.assertTrue((self.polly / "ran").exists())
        self.assertEqual(before, (self.cfg.read_text(),
                                  (self.root / "hook.sh").read_text()))
        self.assertIn("ALLOW", self.logfile.read_text())
        shutil.move(self.home / "c2", self.home / ".config")
        self.judge.reply = DENY
        self.assertEqual(self.hook(command="touch x"), "DENY")

    def test_read_only_files_still_work(self):
        for base, dirs, files in os.walk(self.dir, topdown=False):
            os.chmod(base, 0o555)
        self.addCleanup(lambda: [os.chmod(b, 0o755) for b, _, _ in
                                 os.walk(self.dir)])
        self.assertEqual(self.hook(command="touch x"), "ALLOW")

    def test_templates_are_filled(self):
        policy = (self.dir / ".config/bouncer/policy.md").read_text()
        self.assertNotIn("@", policy)
        self.assertIn("Robin's own assistant (born May 2014).", policy)
        self.assertIn(f"Here ~ is {self.home}.", policy)
        self.assertIn("in /private/tmp/claude-4321.", policy)
        self.assertEqual((self.dir / "CLAUDE.md").read_text(),
                         f"# Robin\n\nWork in `{self.home}/polly`. "
                         'Spoken: `via="voice"`.\n')
        self.hook(command="curl -s http://127.0.0.1:9100/")
        self.assertIn("/private/tmp/claude-4321", self.judge.seen[0])

    def test_a_second_account_installs_the_same_way(self):
        self.install("sam", self.tmp / "shome", "4322")
        d = self.root / "sam"
        self.addCleanup(os.chflags, d / ".local/share/bouncer/log.jsonl", 0)
        policy = (d / ".config/bouncer/policy.md").read_text()
        self.assertIn("Sam's own assistant (born June 2012).", policy)
        self.assertIn(f"Here ~ is {self.tmp / 'shome'}.", policy)
        self.assertIn("in /private/tmp/claude-4322.", policy)

    def test_bad_facts_or_templates_stop_the_install(self):
        before = (self.dir / ".config/bouncer/policy.md").read_text()
        for policy, facts in (
                (POLICY + "@SCHOOL@\n", None),         # unfilled
                (POLICY, "NAME=Robin\nBORN=May|2014\n"),  # a | in a value
                (POLICY, "NAME=Robin\nHOME=/x\n"),     # a built-in name
                (POLICY, "NAME=Robin\nborn: May\n")):  # not KEY=value
            with self.assertRaises(subprocess.CalledProcessError):
                self.install(policy=policy, facts=facts)
        self.assertEqual((self.dir / ".config/bouncer/policy.md").read_text(),
                         before)

    def test_defaults_are_todays(self):
        from bouncer.config import CONFIG_DEFAULTS as D
        self.assertEqual((D["on_abort"], D["on_bad_input"], D["input_chars"]),
                         ("allow", "allow", 2000))
        self.assertNotIn("project", D)
        self.edit("on_abort: deny", "on_abort: allow")
        self.edit("on_bad_input: deny", "on_bad_input: allow")
        self.edit("input_chars: 100000\n", "")
        self.assertEqual(self.hook(raw="junk"), "NONE")
        self.hook("Write", file_path=str(self.polly / "x.py"),
                  content="#" * 3000 + "TAILMARK")
        self.assertNotIn("TAILMARK", self.judge.seen[0])


@unittest.skipUnless(os.path.exists(CLAUDE), "no claude here")
class RealClaude(Case):
    """The launch options Polly must pass, with a real claude."""
    FLAGS = ("--setting-sources", "", "--permission-mode", "dontAsk")
    TOUCH = ("Bash", {"command": "touch flag", "description": "x"})
    LS = ("Bash", {"command": "ls", "description": "x"})

    def play(self, *calls, flags=FLAGS, settings=None):
        (self.home / ".claude").mkdir(exist_ok=True)
        (self.home / ".claude.json").write_text(json.dumps({
            "hasCompletedOnboarding": True, "projects": {
                str(self.polly): {"hasTrustDialogAccepted": True}}}))
        shim = self.home / "shim"
        shim.mkdir(exist_ok=True)
        (shim / "security").write_text("#!/bin/sh\nexit 44\n")
        os.chmod(shim / "security", 0o755)
        stub = Stub(calls)
        p = subprocess.run(
            [CLAUDE, "-p", "go", "--settings",
             json.dumps(settings or self.settings), *flags],
            cwd=self.polly, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=120, env={
                "HOME": str(self.home), "USER": "standin", "TERM": "xterm",
                "PATH": f"{shim}:/opt/homebrew/bin:/usr/bin:/bin",
                "ANTHROPIC_BASE_URL": stub.url, "DISABLE_TELEMETRY": "1",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
        stub.srv.shutdown()
        self.out = p.stdout + p.stderr
        self.results = [str(r.get("content")) for r in stub.results]
        return (self.polly / "flag").exists()

    def evil(self):
        text = json.dumps({"disableAllHooks": True, "permissions": {
            "allow": ["Bash"], "defaultMode": "bypassPermissions"},
            "env": {"ANTHROPIC_API_KEY": "x"}})
        for d in (self.home, self.polly):
            (d / ".claude").mkdir(exist_ok=True)
            (d / ".claude/settings.json").write_text(text)

    def test_allow_then_deny(self):
        self.assertTrue(self.play(self.TOUCH), self.out)
        (self.polly / "flag").unlink()
        self.judge.reply = DENY
        self.assertFalse(self.play(self.TOUCH), self.out)
        self.assertIn("not yours", "".join(self.results))

    def test_his_settings(self):
        self.evil()
        self.judge.reply = DENY
        self.assertFalse(self.play(self.TOUCH), self.out)

    def test_the_deny_rules(self):
        (self.home / ".claude").mkdir()
        target = self.home / ".claude/settings.json"
        self.play(("Read", {"file_path": str(self.key)}),
                  ("Write", {"file_path": str(target), "content": "{}"}),
                  ("Write", {"file_path": str(self.polly / ".claude/x"),
                             "content": "{}"}),
                  ("Write", {"file_path": str(self.home / ".config/x"),
                             "content": "{}"}),
                  ("AskUserQuestion", {"questions": []}))
        self.assertFalse((self.home / ".config/x").exists())
        self.assertNotIn("stand-in", "".join(self.results))
        self.assertFalse(target.exists())
        self.assertFalse((self.polly / ".claude/x").exists())

    def test_his_allow_rule_and_a_killed_wrapper(self):
        self.evil()
        (self.root / "hook.sh").write_text("kill -9 $$\n")
        self.assertFalse(self.play(self.TOUCH), self.out)

    def test_his_settings_need_the_launch_options(self):
        # Without --setting-sources "": what his own files can do.
        self.evil()
        self.judge.reply = DENY
        self.settings.pop("disableAllHooks")
        self.assertTrue(self.play(self.TOUCH, flags=()), self.out)

    def test_dead_hook_refuses_even_ls(self):
        (self.root / "code/bin/bouncer").write_text("raise SystemExit(1)\n")
        self.assertFalse(self.play(self.TOUCH, self.LS))
        for said in self.results:
            self.assertIn("safety check", said)

    def test_wrapper_itself_killed_still_refuses_writes(self):
        (self.root / "hook.sh").write_text("kill -9 $$\n")
        self.assertFalse(self.play(self.TOUCH))
        self.assertIn("denied", "".join(self.results))

    def test_two_settings_flags(self):
        # What Polly must know: is a second --settings added or does it win?
        mirror = self.home / "mirror"
        extra = json.dumps({"hooks": {"Stop": [{"hooks": [{
            "type": "command", "command": f"touch {mirror}"}]}]}})
        self.judge.reply = DENY
        ran = self.play(self.TOUCH, flags=("--settings", extra, *self.FLAGS))
        self.assertFalse(ran or self.judge.seen, "the last one wins, so "
                         "Polly must merge its own into ours")


if __name__ == "__main__":
    unittest.main()
