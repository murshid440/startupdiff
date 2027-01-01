import contextlib
import io
import shlex
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from startupdiff.__main__ import main
from startupdiff.collect import Inventory
from startupdiff.safe import LIMIT, capture

SECRET = "sk-sample123456"


def empty(argv):
    return b""


class Confined(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=str(Path.cwd()))
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.home = self.base / "home"
        self.root = self.base / "root"
        self.project = self.base / "project"
        for path in (self.home, self.root, self.project):
            path.mkdir()
        self.folder = self.home / ".local/state/startupdiff"
        self.saved = self.folder / "snapshot.json"
        self.command = empty
        self.platform = "linux"

    def factory(self):
        return Inventory(self.home, self.root, self.project, self.command, self.platform)

    def add(self, path, text=SECRET):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(args), factory=self.factory, folder=self.folder)
        result = out.getvalue()
        for value in (result, self.saved.read_text() if self.saved.is_file() else ""):
            self.assertNotIn(SECRET, value)
            self.assertNotIn("\x1b", value)
        return code, result


class Fixture(Confined):
    def test_files(self):
        paths = {
            self.root: ["etc/crontab", "etc/cron.d/job", "etc/cron.daily/job",
                        "etc/systemd/system/a.timer", "usr/lib/systemd/user/b.service",
                        "Library/LaunchAgents/job.plist", "Library/LaunchDaemons/job.plist",
                        "etc/sudoers.d/grant", "etc/profile.d/init"],
            self.home: [".bashrc", ".zshrc", ".config/fish/config.fish",
                        ".config/systemd/user/job.timer", "Library/LaunchAgents/job.plist",
                        ".ssh/authorized_keys", ".ssh/config", ".gitconfig", ".config/git/config"],
            self.project: [".git/hooks/pre-commit", ".claude/commands/start.md"]}
        for base, files in paths.items():
            for file in files:
                added = self.add(base / file)
                if file.endswith("hooks/pre-commit"):
                    added.chmod(0o755)
        code, result = self.cli("scan", "--json")
        self.assertEqual(code, 1)
        rows = json.loads(result)
        self.assertFalse(rows["skipped"])
        self.assertEqual(len(rows["findings"]), sum(map(len, paths.values())))
        expected = {
            "Runs by itself": [
                "System crontab /etc/crontab", "Cron /etc/cron.d job", "Cron /etc/cron.daily job",
                "systemd unit or timer /etc/systemd/system a.timer",
                "systemd unit or timer /usr/lib/systemd/user b.service",
                "systemd unit or timer ~/.config/systemd/user job.timer",
                "Launch agent /Library/LaunchAgents job.plist",
                "Launch agent ~/Library/LaunchAgents job.plist",
                "Launch daemon /Library/LaunchDaemons job.plist",
                "Shell startup /etc/profile.d init", "Shell startup ~/.bashrc",
                "Shell startup ~/.zshrc", "Shell startup ~/.config/fish/config.fish",
                "Git hook .git/hooks pre-commit"],
            "Grants access": ["Sudo rules /etc/sudoers.d grant", "SSH keys ~/.ssh/authorized_keys",
                              "SSH config ~/.ssh/config"],
            "Changed settings": ["Global Git config ~/.gitconfig", "Global Git config ~/.config/git/config",
                                 "Agent config .claude commands/start.md"]}
        self.assertEqual([(r["group"], r["item"]) for r in rows["findings"]],
                         [(group, item) for group, items in expected.items() for item in sorted(items)])
        self.assertFalse(self.folder.exists())

    def test_packages(self):
        for path in ("usr/local/lib/node_modules/pkg/package.json",
                     "usr/lib/node_modules/@scope/pkg/package.json",
                     "usr/lib/python3/dist-packages/pkg.dist-info/METADATA",
                     "opt/homebrew/Cellar/pkg/1/INSTALL_RECEIPT.json",
                     "usr/local/Caskroom/pkg/.metadata/1/2/Casks/pkg.rb"):
            self.add(self.root / path)
        code, data = self.cli("scan", "--all")
        self.assertEqual(code, 0)
        self.assertEqual(data.count("present"), 5)
        for client in ("npm", "pip", "brew"):
            self.assertIn(client + " uninstall", data)

    def test_commands(self):
        for self.platform in ("linux", "darwin"):
            def fake(args):
                self.assertIsInstance(args, list)
                if "-lnu" in args or "-iUDP" in args:
                    return (b"UNCONN 0 0 *:1234 *:*\nESTAB 0 0 *:4321 *:90"
                            if self.platform == "linux" else b"p23\nn*:1234\nn*:4321->*:90\n")
                return {"dscl": b"", "crontab": SECRET.encode(), "ss": b"LISTEN 0 20 *:1234 *:*",
                        "lsof": b"p23\nn*:1234\n"}[Path(args[0]).name]
            self.command = fake
            code, out = self.cli("scan", "--all")
            self.assertEqual(code, 1)
            self.assertIn("User crontab", out)
            for proto in ("TCP", "UDP"):
                self.assertIn("Listening " + proto + " port 1234", out)
            # Connected UDP sockets are not listeners.
            self.assertNotIn("4321", out)
            self.assertEqual(out.count("undo: /usr/bin/ss" if self.platform == "linux"
                                       else "undo: /usr/sbin/lsof"), 2)
            self.assertNotIn("stop", out)

    def test_failed_commands(self):
        def fail(args):
            raise OSError(SECRET)
        self.command = fail
        self.assertEqual(self.cli("scan", "--verbose")[1].count("Skipped"), 3)
        self.command = lambda args: b"bad data"
        self.assertIn("Skipped now Listening", self.cli("scan", "--verbose")[1])

    def test_agent_changes(self):
        path = self.add(self.home / ".claude/settings.json", '{"hooks": {}, "permissions": {}}')
        self.add(self.home / ".claude.json", '{"projects":{"sample":{"mcpServers":{"one":{}}}}}')
        self.add(self.project / ".claude/settings.local.json", '{"permissions": {"allow":[]}}')
        self.add(self.home / ".codex/config.toml",
                 'sandbox_mode="read-only"\n[mcp_servers.sample]\ncommand="' + SECRET + '"')
        data = self.cli("scan")[1]
        # Empty hooks/permissions and read-only sandbox grant nothing.
        for term in ("permissions", "MCP server", ".claude"):
            self.assertIn(term, data)
        self.assertNotIn("hooks", data)
        self.assertNotIn("sandbox mode", data)
        self.assertEqual(data.count("MCP server"), 2)
        self.cli("snapshot")
        self.add(path, '{"hooks":{"PostToolUse": ["' + SECRET + '"]}, "permissions":{}}')
        code, data = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("added Agent config ~/.claude/settings.json hooks", data)
        self.assertNotIn("permissions", data)

    def test_invalid_json(self):
        for data in ("{", '{"hooks":1,"hooks":2}', "[" * 2000, '{"mcpServers":null}'):
            self.add(self.project / ".mcp.json", data)
            self.assertIn("Skipped", self.cli("scan", "--verbose")[1])

    def test_run(self):
        script = self.add(self.base / "demo.py", """
from pathlib import Path
base = Path(__file__).parent
for path, value in [
    ("root/etc/cron.d/demo", "* * * * * date"),
    ("home/.bashrc", "export TOKEN=sk-sample123456"),
    ("home/.ssh/authorized_keys", "ssh-ed25519 sample"),
    ("project/.mcp.json", '{"mcpServers":{"demo":{"command":"sample"}}}')
]:
    p = base / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(value)
""")
        code, data = self.cli("run", "--", sys.executable, "-I", "-B", str(script))
        self.assertEqual(code, 1)
        for term in ("Cron", ".bashrc", "authorized_keys", "MCP server", "Command exit 0"):
            self.assertIn(term, data)
        self.assertEqual(self.cli("diff")[1], data.split("\n", 1)[1].split("Command exit")[0])

    def test_redaction_and_modes(self):
        path = self.add(self.home / ".bashrc")
        self.assertEqual(self.cli("snapshot")[0], 0)
        self.assertEqual(self.saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.cli("diff")[0], 0)
        path.write_text("export TOKEN=" + SECRET + "\x1b[2J")
        self.assertIn("changed", self.cli("diff")[1])
        self.cli("snapshot")
        path.chmod(0o600 if path.stat().st_mode & 0o777 != 0o600 else 0o644)
        self.assertIn("changed", self.cli("diff")[1])
        path.unlink()
        code, out = self.cli("diff")
        self.assertEqual(code, 0)
        self.assertIn("removed", out)

    def test_unreadable(self):
        path = self.add(self.home / ".bashrc")
        self.cli("snapshot")
        path.chmod(0)
        self.add(self.home / ".profile", "x" * (LIMIT + 1))
        (self.home / ".ssh").symlink_to(self.project)
        os.mkfifo(self.home / ".zshrc")
        self.add(self.root / "etc/cron.d" / (SECRET + "\x1b[2J"))
        (self.home / ".zlogin").symlink_to(path)
        out = self.cli("diff", "--verbose")[1]
        self.assertEqual(out.count("Skipped"), 6)
        self.assertNotIn("removed", out)
        self.cli("snapshot")
        path.chmod(0o600)
        out = self.cli("diff", "--verbose")[1]
        self.assertIn("Skipped before", out)
        self.assertIn("unverified", out)

    def test_state_links(self):
        self.folder.parent.mkdir(parents=True)
        self.folder.symlink_to(self.project)
        self.assertEqual(self.cli("snapshot")[0], 2)
        self.assertFalse(list(self.project.iterdir()))
        self.folder.unlink()
        self.folder.mkdir()
        victim = self.add(self.project / "victim", "untouched")
        self.saved.symlink_to(victim)
        self.assertEqual(self.cli("snapshot")[0], 2)
        self.saved.unlink()
        os.link(victim, self.saved)
        self.assertEqual(self.cli("snapshot")[0], 2)
        self.assertEqual(victim.read_text(), "untouched")

    def test_bad_state(self):
        self.assertEqual(self.cli("diff")[0], 2)
        self.cli("snapshot")
        data = json.loads(self.saved.read_text())
        data["skipped"] = [["\x1b[2J" + SECRET, ""]]
        self.saved.write_text(json.dumps(data))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["diff", "--json"], factory=self.factory, folder=self.folder), 2)
        self.assertNotIn(SECRET, output.getvalue())

    def test_capture_kill_refused(self):
        # macOS refuses killpg with EPERM when the group has only exited
        # processes. The original failure must still be what is raised.
        with patch("os.killpg", side_effect=PermissionError):
            with self.assertRaises(ValueError):
                capture([sys.executable, "-I", "-B", "-c", "print('x'*50000)"],
                        cwd=str(self.base), limit=512)

    def test_capture(self):
        def run(src, **kw):
            return capture([sys.executable, "-I", "-B", "-c", src], cwd=str(self.base), **kw)
        self.assertEqual(run("print(123)"), b"123\n")
        with self.assertRaises(ValueError):
            run("print('x'*50000)", limit=512)
        with self.assertRaises(ValueError):
            run("import time; time.sleep(3)", timeout=0.1)
        with self.assertRaises(ValueError):
            run("raise SystemExit(3)")

    def test_cron_wildcard(self):
        self.add(self.root / "etc/cron.custom/sub/job")
        self.add(self.root / "etc/cron.extra")
        self.add(self.root / "etc/cron.d/normal")
        self.add(self.root / "etc/other")
        out = self.cli("scan")[1]
        self.assertEqual(out.count("present Cron"), 3)
        self.assertIn("cron.custom/sub/job", out)

    def test_nested_settings(self):
        self.add(self.home / ".claude/settings.json", '{"nested":' * 40 + '{}' + '}' * 40)
        self.assertIn("Skipped", self.cli("scan", "--verbose")[1])

    def test_failed_run(self):
        code, out = self.cli("run", "--json", "--", sys.executable, "-I", "-B",
                             "-c", "raise SystemExit(7)")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["command_exit"], 7)

    def test_foreign_snapshot(self):
        self.cli("snapshot")
        self.project = self.home
        self.assertEqual(self.cli("diff")[0], 2)

    def test_macos_paths(self):
        self.platform = "darwin"
        self.add(self.root / "private/etc/crontab")
        self.add(self.root / "System/Library/LaunchDaemons/test.plist")
        data = self.cli("scan")[1]
        self.assertIn("System crontab", data)
        self.assertIn("Launch daemon", data)

    def test_environment_state_selection(self):
        def confined(home, root, project, platform):
            self.assertEqual(home, self.home)
            return Inventory(home, self.root, self.project, empty, platform)

        custom = self.base / "state"
        env = {"HOME": str(self.home), "XDG_STATE_HOME": str(custom)}
        with patch.dict(os.environ, env), patch("startupdiff.__main__.Inventory", confined):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["snapshot"]), 0)
                saved = custom / "startupdiff/snapshot.json"
                self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
                self.assertFalse(self.folder.exists())
                original = saved.read_bytes()
                self.add(self.home / ".bashrc")
                self.assertEqual(main(["diff"]), 1)
                self.assertEqual(saved.read_bytes(), original)
                os.environ["XDG_STATE_HOME"] = ""
                self.assertEqual(main(["snapshot"]), 0)
                self.assertTrue(self.saved.exists())
            self.assertNotIn(SECRET, out.getvalue())

    def test_toml_fallback(self):
        self.add(self.home / ".codex/config.toml",
                 'sandbox_mode="sample"\n[mcp_servers.demo]\ncommand="' + SECRET + '"')
        with patch("startupdiff.collect.tomllib", None):
            code, output = self.cli("scan", "--verbose")
        self.assertEqual(code, 1)
        self.assertNotIn("Skipped", output)
        for term in ("sandbox mode", "MCP server demo"):
            self.assertIn(term, output)

    def test_state_failure_prevents_run(self):
        self.folder.parent.mkdir(parents=True)
        self.folder.symlink_to(self.project)
        with patch("startupdiff.__main__.subprocess.run") as child:
            self.assertEqual(self.cli("run", "--", "sample")[0], 2)
            child.assert_not_called()

    def test_run_streams(self):
        for flags in ([], ["--json"]):
            with tempfile.TemporaryFile(dir=self.base) as stdout, tempfile.TemporaryFile(dir=self.base) as stderr:
                saved = [os.dup(1), os.dup(2)]
                try:
                    os.dup2(stdout.fileno(), 1)
                    os.dup2(stderr.fileno(), 2)
                    code, report = self.cli("run", *flags, "--", sys.executable, "-I", "-B",
                                             "-c", "import os; os.write(1,b'out'); os.write(2,b'err')")
                finally:
                    for number, fd in enumerate(saved, 1):
                        os.dup2(fd, number)
                        os.close(fd)
                self.assertEqual(code, 0)
                stdout.seek(0)
                stderr.seek(0)
                self.assertEqual(stdout.read(), b"" if flags else b"out")
                self.assertEqual(stderr.read(), b"outerr" if flags else b"err")
                if flags:
                    self.assertEqual(json.loads(report)["command_exit"], 0)

    def test_service_link(self):
        unit = self.add(self.root / "etc/systemd/system/demo.service")
        link = unit.parent / "default.target.wants/demo.service"
        link.parent.mkdir()
        self.cli("snapshot")
        link.symlink_to("../demo.service")
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("added systemd unit or timer /etc/systemd/system default.target.wants/demo.service link", out)
        self.cli("snapshot")
        unit.write_text("different")
        self.assertNotIn("changed systemd unit or timer /etc/systemd/system default.target.wants/", self.cli("diff")[1])
        link.unlink()
        link.symlink_to(SECRET)
        self.assertIn("changed systemd", self.cli("diff")[1])
        self.cli("snapshot")

    def test_many_skips(self):
        folder = self.root / "etc/cron.d"
        folder.mkdir(parents=True, exist_ok=True)
        for number in range(9):
            (folder / "link{}".format(number)).symlink_to("../missing")
        out = self.cli("scan")[1]
        self.assertIn("9 places could not be read (--verbose)", out)
        data = json.loads(self.cli("scan", "--json")[1])
        self.assertEqual(len([s for s in data["skipped"] if "/etc/cron.d link" in s]), 9)

    def test_partial_tree(self):
        base = self.root / "etc/cron.d"
        child = self.add(base / "blocked/job")
        sibling = self.add(base / "old")
        self.cli("snapshot")
        child.parent.chmod(0)
        try:
            sibling.unlink()
            out = self.cli("diff", "--verbose")[1]
            self.assertIn("removed Cron /etc/cron.d old", out)
            self.assertNotIn("blocked/job", out)
            self.assertIn("Skipped now Cron /etc/cron.d blocked", out)
            self.cli("snapshot")
        finally:
            child.parent.chmod(0o700)
        self.add(base / "new")
        out = self.cli("diff", "--verbose")[1]
        self.assertIn("added Cron /etc/cron.d new", out)
        self.assertIn("unverified Cron /etc/cron.d blocked/job", out)

    def test_toml_sections(self):
        with patch("startupdiff.collect.tomllib", None):
            text = """# sandbox_mode = 'sample'
note = '''[mcp_servers.wrong]
sandbox_mode = "example"'''
[other]
sandbox_mode = 'ignore'
"""
            path = self.add(self.home / ".codex/config.toml", text)
            self.assertEqual(self.cli("scan")[0], 0)
            text = ('"sandbox_mode" = "sample"\nmcp_servers."one.two" = {command="a#b"}\n' +
                    text + "[mcp_servers.next]\nargs = [\n'one', # comment\n]\n")
            path.write_text(text)
            out = self.cli("scan", "--verbose")[1]
            self.assertNotIn("Skipped", out)
            self.assertIn("MCP server one.two", out)
            self.assertIn("MCP server next", out)
            self.cli("snapshot")
            path.write_text(text.replace("ignore", "other"))
            self.assertEqual(self.cli("diff")[0], 0)
            path.write_text(text.replace("one',", "two',"))
            out = self.cli("diff")[1]
            self.assertIn("changed Agent config ~/.codex/config.toml MCP server next", out)
            self.assertNotIn("sandbox mode", out)
            path.write_text("sandbox_mode = ")
            self.assertIn("Skipped", self.cli("scan", "--verbose")[1])

    def test_inactive_json(self):
        self.add(self.project / ".claude/data.json", '{"permissions":{},"hooks":{}}')
        self.add(self.project / ".mcp.json", '{"hooks":{}}')
        self.add(self.home / ".claude/settings.json",
                 '{"other":{"hooks":{},"permissions":{},"mcpServers":{"bad":{}}}}')
        code, out = self.cli("scan", "--verbose")
        self.assertEqual(code, 0)
        self.assertNotIn("Skipped", out)

    def test_linked_hooks(self):
        common = self.base / "main/.git"
        meta = common / "worktrees/demo"
        marker = self.add(self.project / ".git", "gitdir: ../main/.git/worktrees/demo\n")
        shared = self.add(meta / "commondir", "../..\n")
        self.add(common / "hooks/pre-commit").chmod(0o755)
        for location in ("../main/.git/worktrees/demo", str(meta)):
            marker.write_text("gitdir: " + location)
            code, out = self.cli("scan", "--verbose")
            self.assertEqual(code, 1)
            self.assertIn("Git hook .git/hooks pre-commit", out)
            self.assertNotIn("Skipped", out)
        shared.unlink()
        shared.symlink_to(marker)
        self.assertIn("Skipped now Git hook", self.cli("scan", "--verbose")[1])
        marker.write_text("gitdir: missing")
        self.assertIn("Skipped now Git hook", self.cli("scan", "--verbose")[1])

    def test_framework(self):
        self.platform = "darwin"
        path = "Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/site-packages/pkg.dist-info/METADATA"
        self.add(self.root / path)
        code, data = self.cli("scan", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(data)["findings"][0]["item"],
                         "pip site /" + path.replace("Versions/", "Versions "))

    def test_safe_names(self):
        name = "job '$(echo sample)'; *"
        base = self.root / "etc/cron.d"
        path = self.add(base / name)
        self.add(base / "control\n\x1b")
        self.add(base / SECRET)
        self.add(self.project / ".mcp.json", json.dumps({"mcpServers": {
            "demo\x1b": {}, SECRET: {}, "ghp_123456789": {}}}))
        for action in ("scan", "snapshot"):
            out = self.cli(action)[1]
            self.assertNotIn("ghp_123456789", out)
        self.assertNotIn("ghp_123456789", self.saved.read_text())
        rows = json.loads(self.cli("scan", "--json")[1])["findings"]
        row = next(r for r in rows if r["item"].endswith(name))
        self.assertEqual(shlex.split(row["undo"]), ["vi", "/etc/cron.d/" + name])
        out = self.cli("scan")[1]
        self.assertIn("control", out)
        self.assertIn("MCP server demo", out)
        path.unlink()
        self.assertIn("removed Cron /etc/cron.d " + name, self.cli("diff")[1])
