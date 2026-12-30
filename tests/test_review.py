import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
from unittest.mock import Mock, patch

from startupdiff.__main__ import main
from startupdiff.safe import LIMIT, capture
from tests import test_cli


class Review(test_cli.Confined):
    def test_autostart(self):
        self.cli("snapshot")
        self.add(self.home / ".config/autostart/new.desktop")
        self.add(self.root / "etc/xdg/autostart/job.desktop")
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("new.desktop", out)
        self.assertIn("job.desktop", out)

    def test_accounts(self):
        self.cli("snapshot")
        self.add(self.root / "etc/passwd", "sample:discard:0:1::/sample:/bin/sh\nplain:x:55:88::/plain:/bin/sh")
        self.add(self.root / "etc/group", "docker:discard:88:sample\nteam:x:89:")
        for path in ("root/.ssh/authorized_keys", "sample/.ssh/authorized_keys", "etc/sudoers"):
            self.add(self.root / path)
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        for value in ("sample", "uid 0", "/bin/sh", "plain uid 55", "docker", "team gid 89",
                      "/root/.ssh", "/sample/.ssh", "/etc/sudoers"):
            self.assertIn(value, out)
        self.cli("snapshot")
        self.assertNotIn("discard", out + self.saved.read_text())
        self.add(self.root / "etc/group", "docker:new:88:sample\nteam:x:89:")
        self.assertEqual(self.cli("diff")[1], "No findings in the data read.\n")

    def test_directory_service(self):
        values = {"UniqueID": "sample 501", "PrimaryGroupID": "sample 20",
                  "UserShell": "sample /bin/sh", "NFSHomeDirectory": "sample /Users/sample",
                  "GroupMembership": "admin sample"}
        self.platform = "darwin"
        self.command = lambda args: (("admin 80" if args[-2:] == ["/Groups", "PrimaryGroupID"]
                                      else values.get(args[-1], "")).encode())
        self.add(self.root / "Users/sample/.ssh/authorized_keys")
        out = self.cli("scan")[1]
        for term in ("sample uid 501", "admin gid 80", "/Users/sample/.ssh"):
            self.assertIn(term, out)

    def test_startup(self):
        for path in ("ld.so.preload", "rc.local", "environment", "udev/rules.d/test.rules"):
            self.add(self.root / "etc" / path)
        for path in (".xprofile", ".xsessionrc", ".bash_logout", ".config/environment.d/demo.conf"):
            self.add(self.home / path)
        rows = json.loads(self.cli("scan", "--json")[1])["findings"]
        self.assertCountEqual([(r["item"], r["group"]) for r in rows], [
            ("System startup /etc/ld.so.preload", "Runs by itself"),
            ("System startup /etc/rc.local", "Runs by itself"),
            ("Environment /etc/environment", "Changed settings"),
            ("udev /etc/udev/rules.d test.rules", "Runs by itself"),
            ("Shell startup ~/.xprofile", "Runs by itself"),
            ("Shell startup ~/.xsessionrc", "Runs by itself"),
            ("Shell startup ~/.bash_logout", "Runs by itself"),
            ("Environment ~/.config/environment.d demo.conf", "Changed settings"),
        ])

    def test_new_limits(self):
        path = self.add(self.root / "etc/passwd", "a" * (LIMIT + 1))
        os.mkfifo(path.parent / "sudoers")
        (self.home / ".xprofile").symlink_to(".xprofile")
        self.assertEqual(len(json.loads(self.cli("scan", "--json")[1])["skipped"]), 3)

    def test_git_commands(self):
        config = self.add(self.home / ".gitconfig", '[alias]\nlist = log\n[core]\npager = cat\n')
        self.assertEqual(self.cli("scan")[0], 0)
        for section, key, value in [("core", "hooksPath", "hooks"), ("core", "sshCommand", "demo"),
                                    ("core", "pager", "demo"), ("alias", "go", '"!demo"'),
                                    ('credential "sample"',"helper", "store")]:
            with self.subTest(key=key):
                config.write_text(f"[{section}]\n{key} = {value}\n")
                self.assertEqual(self.cli("scan")[0], 1)
                self.cli("snapshot")
                config.write_text(config.read_text()+"[user]\nname = demo")
                self.assertEqual(self.cli("diff")[0], 0)

    def test_pipe(self):
        for stage in ("write", "flush"):
            stream = Mock()
            stream.fileno.side_effect = io.UnsupportedOperation
            stream.isatty.return_value = False
            getattr(stream, stage).side_effect = BrokenPipeError
            with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(io.StringIO()) as err:
                main(["scan"], factory=self.factory, folder=self.folder)
            self.assertFalse(err.getvalue())
            getattr(stream, stage).assert_called()

    def test_exit_pipe(self):
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as pipe:
            result = subprocess.run([sys.executable, "-B", "-s", "-c",
                "from tests.test_cli import Fixture; from startupdiff.__main__ import main; "
                "f=Fixture(); f.setUp(); main(['scan'],factory=f.factory,folder=f.folder); f.doCleanups()"],
                stdout=pipe, stderr=subprocess.PIPE)
        self.assertFalse(result.stderr)

    def test_long_names_and_undo(self):
        paths = [".config/systemd/user/org.freedesktop.NetworkManagerDispatcher.service",
                 "Library/LaunchAgents/com.apple.CoreLocationAgentHelperService.plist",
                 ".config/autostart/UpdateBackgroundTaskSchedulerAgent.desktop"]
        server = "LocalBackgroundTaskSchedulerServer"
        value = "HiddenBackgroundTaskSchedulerCommand"
        self.cli("snapshot")
        for path in paths:
            self.add(self.home / path, value)
        self.add(self.project / ".mcp.json", json.dumps({"mcpServers": {server: {"command": value}}}))
        for output in (self.cli("diff")[1], self.cli("scan")[1]):
            for name in [path.split("/")[-1] for path in paths] + [server]:
                self.assertTrue(any(name in line and name in line.partition("| undo: ")[2]
                                    for line in output.splitlines()), output)
            self.assertNotIn(value, output)
        self.cli("snapshot")
        self.assertNotIn(value, self.saved.read_text())
        self.assertEqual(self.cli("diff")[0], 0)

    def test_other_counts_and_risk(self):
        base = self.root / "usr/lib/python3/dist-packages"

        def install(*args, **kwargs):
            for name in ("one", "two", "startup"):
                target = self.add(base / (name + ".dist-info/METADATA"))
            (self.home / ".profile").symlink_to(target)
            self.command = lambda args: b"LISTEN 0 0 *:1234 *:*" if "-lnt" in args else b""
            return Mock(returncode=0)

        with patch("subprocess.run", side_effect=install):
            run = self.cli("run", "--", "sample")[1]
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("startup.dist-info/METADATA", out)
        self.assertIn("one.dist-info", out)
        self.assertIn("two.dist-info", out)
        self.assertIn("1 Listening TCP port (--all)", out)
        for full in (run, self.cli("diff")[1], self.cli("scan", "--all")[1],
                     self.cli("scan", "--json")[1]):
            for item in ("one.dist-info", "two.dist-info", "startup.dist-info", "port 1234"):
                self.assertIn(item, full)

    def test_only_verified_package_metadata_is_grouped(self):
        base = "usr/lib/node_modules/"
        statuses = {"modified": (True, True), "unowned": (False, None),
                    "unchecked": (True, None), "unknown": (None, None),
                    "verified": (True, False)}
        packages = {}
        for name, status in statuses.items():
            self.add(self.root / base / name / "package.json")
            packages["/" + base + name + "/package.json"] = status
        with patch("startupdiff.ownership.check", return_value=(packages, True)):
            out = self.cli("scan")[1]
        for name in ("modified", "unowned", "unchecked", "unknown"):
            self.assertIn(name + "/package.json", out)
        self.assertIn("1 npm /usr/lib/node_modules (--all)", out)
        self.assertNotIn("verified/package.json", out)

    def test_names(self):
        stock = "systemd-ask-password-console.service"
        self.add(self.home / ".config/systemd/user" / stock)
        self.assertIn(stock, self.cli("scan")[1])
        # Generated sample, so no key-shaped text is stored here.
        key = base64.b64encode(hashlib.sha256(b"sample").digest()).decode().translate({43: "A", 47: "B", 61: None})[:32]
        self.add(self.home / ".config/systemd/user" / ("password-token-"+key+".service"))
        self.add(self.project / ".mcp.json", '{"mcpServers":{"secret-ghp_123456789-test":{}}}')
        self.cli("snapshot")
        out = self.cli("scan")[1] + self.saved.read_text()
        self.assertIn("password-token-" + key + ".service", out)
        self.assertNotIn("ghp_123456789", out)
        self.assertIn("secret-[redacted]-test", out)

    def test_ownership(self):
        paths = ["/etc/cron.d/"+x for x in ("stock", "edited", "extra")]
        for path in paths:
            self.add(self.root / path[1:], "ok")
        calls = []
        md5 = hashlib.md5(b"ok").hexdigest()

        def query(args):
            calls.append(args)
            if "-S" in args:
                return ("pkg: "+paths[0]+"\npkg: "+paths[1]+"\n").encode()
            if "-W" in args:
                return f"pkg\n {paths[0]} {md5}\n {paths[1]} {'0'*32}\n".encode()
            return b""

        self.command = query
        out = self.cli("scan")[1]
        self.assertNotIn("stock", out)
        self.assertIn("edited", out)
        self.assertIn("extra", out)
        self.assertIn("1 unchanged package files", out)
        self.assertEqual(len([a for a in calls if "-S" in a]), 1)
        self.assertIn("stock", self.cli("scan", "--all")[1])
        rows = json.loads(self.cli("scan", "--json")[1])["findings"]
        self.assertEqual([r["owned"] for r in rows], [True, False, True])
        self.assertTrue(rows[0]["modified"])
        self.command = lambda args: (_ for _ in ()).throw(OSError())
        self.assertIn("ownership", self.cli("scan")[1])
        self.assertIsNone(json.loads(self.cli("scan", "--json")[1])["findings"][0]["owned"])

    def test_rpm(self):
        self.cli("snapshot")
        self.add(self.root / "etc/rc.local", "ok")

        def query(args):
            if "dpkg" in args[0]:
                raise FileNotFoundError
            if "-qf" in args:
                return b"pkg\npkg\n"
            if "rpm" in args[0]:
                self.assertEqual(args.count("pkg"), 1)
                return ("8\t"+hashlib.sha256(b"ok").hexdigest()+"\t/etc/rc.local\n").encode()
            return b""

        self.command = query
        self.assertNotIn("rc.local", self.cli("scan")[1])
        self.assertIn("rc.local", self.cli("diff")[1])
        self.add(self.root / "etc/rc.local", "edited")
        self.assertIn("rc.local", self.cli("scan")[1])

    def test_skips(self):
        unit = self.add(self.root / "etc/systemd/system/job")
        (unit.parent / "link").symlink_to("job")
        self.add(self.home / ".xprofile").chmod(0)
        self.cli("snapshot")
        self.assertIn("1 places could not be read (--verbose)", self.cli("diff")[1])
        self.assertNotIn("link", self.cli("diff", "--verbose")[1])

    def test_summary(self):
        with patch("startupdiff.__main__.subprocess.run") as child:
            def add(*args, **kwargs):
                self.add(self.home / ".profile")
                self.add(self.home / ".ssh/authorized_keys")
                return Mock(returncode=0)
            child.side_effect = add
            self.assertTrue(self.cli("run", "--", "sample")[1].startswith(
                "1 thing will now run by itself, 1 grants access\n"))

    def test_old(self):
        self.cli("snapshot")
        data = json.loads(self.saved.read_text())
        for version in (2, 3):
            data["version"] = version
            self.saved.write_text(json.dumps(data))
            self.assertIn("new snapshot", self.cli("diff")[1])

    def test_merged_lib(self):
        (self.root / "lib").symlink_to("usr/lib")
        unit = self.add(self.root / "usr/lib/systemd/system/demo.service", "ok")
        link = self.root / "etc/systemd/system/demo.service"
        link.parent.mkdir(parents=True)
        link.symlink_to("/lib/systemd/system/demo.service")
        (self.home / ".xprofile").symlink_to(unit)

        def query(args):
            if "-S" in args and "/lib/systemd/system/demo.service" in args:
                return b"pkg: /lib/systemd/system/demo.service"
            if "-W" in args:
                return b"pkg\n"
            if "--control-show" in args:
                return b"444bcb3a3fcf8389296c49467f27e1d6  lib/systemd/system/demo.service\n"
            return b""

        self.command = query
        data = json.loads(self.cli("scan", "--json")[1])
        self.assertFalse(data["skipped"])
        self.assertIn("2 unchanged package files", self.cli("scan")[1])

    def test_unusual_names(self):
        base = self.home / ".config/systemd/user"
        self.add(base / "\n" / "token.service")
        self.add(base / "pass\nword.service")
        self.add(base / "demo-aB34Cd78_Ef90Gh12_Ij34Kl56_Mn78Op90.timer")
        self.cli("snapshot")
        self.assertEqual(self.cli("diff")[0], 0)
        out = self.cli("scan")[1]
        self.assertIn("aB34Cd78_Ef90Gh12_Ij34Kl56_Mn78Op90.timer", out)
        self.assertNotIn("vi ~/.config/systemd/user/password.service", out)
        self.assertIn("password.service", out)

    def test_partial_manifest_failure(self):
        self.add(self.root / "etc/cron.d/one", "ok")
        self.add(self.root / "etc/cron.d/two", "ok")

        def query(args):
            if "-S" in args:
                return b"a1: /etc/cron.d/one\na2: /etc/cron.d/two"
            if "-W" in args:
                return b"a1\na2\n"
            if "--control-show" in args:
                if "a2" in args:
                    raise ValueError
                return b"444bcb3a3fcf8389296c49467f27e1d6  etc/cron.d/one"
            return b""

        self.command = query
        out = self.cli("scan")[1]
        self.assertIn("ownership", out)
        self.assertIn("two", out)
        self.assertNotIn("cron.d one", out)

    def test_account_gaps(self):
        passwd = self.add(self.root / "etc/passwd", "demo:x:10:20::/demo:/bin/sh")
        self.add(self.root / "demo/.ssh/authorized_keys")
        self.cli("snapshot")
        passwd.chmod(0)
        self.assertNotIn("removed SSH keys", self.cli("diff")[1])

    def test_membership(self):
        self.add(self.root / "etc/passwd", "demo:x:10:20::/demo:/bin/sh")
        group = self.add(self.root / "etc/group", "wheel:x:30:")
        self.assertEqual(self.cli("scan")[0], 0)
        self.cli("snapshot")
        group.write_text("wheel:x:30:demo")
        code, report = self.cli("diff", "--json")
        self.assertEqual(code, 1)
        rows = json.loads(report)["findings"]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["group"] == "Grants access" for r in rows))

    def test_config_secret(self):
        key = "ghp_sample123456789"
        self.add(self.home / ".gitconfig", "[core]\nsshCommand = sample " + key)
        self.add(self.home / ".config/systemd/user" / ("job-sk-123456789-end.service"))
        self.cli("snapshot")
        data = self.cli("scan", "--json")[1] + self.saved.read_text()
        self.assertNotIn(key, data)
        self.assertIn("job-[redacted]-end.service", data)

    def test_package_misses(self):
        launch = subprocess.Popen
        for args, script in [
            (["/usr/bin/dpkg-query", "-S", "/sample"],
             "import sys; print('dpkg-query: no path found matching pattern /sample', file=sys.stderr)"),
            (["/usr/bin/rpm", "-qf", "--qf", "%{NAME}", "/sample"],
             "print('file /sample is not owned by any package')"),
        ]:
            def child(argv, **kwargs):
                return launch([sys.executable, "-IB", "-c", script + "; raise SystemExit(1)"], **kwargs)

            with self.subTest(tool=args[0]), patch("subprocess.Popen", child):
                data = capture(args, cwd=self.base)
                self.assertIsInstance(data, bytes)
                self.assertEqual(data, b"" if "-S" in args else b"file /sample is not owned by any package\n")

    def test_package_error(self):
        self.add(self.root / "etc/rc.local")
        with patch("startupdiff.ownership.check", side_effect=RuntimeError):
            code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("ownership", out)
        self.assertIn("rc.local", out)

    def test_duplicates(self):
        self.add(self.root / "etc/passwd", "demo:x:0:1::/a:/bin/sh\ndemo:x:20:2::/b:/bin/sh")
        self.add(self.root / "etc/group", "wheel:x:1:\nwheel:x:3:")
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        for term in ("demo uid 0", "demo uid 20", "wheel gid 1", "wheel gid 3", "duplicate"):
            self.assertIn(term, out)
        self.cli("snapshot")
        self.assertEqual(self.cli("diff")[0], 0)

    def test_linked_settings(self):
        target = self.add(self.home / ".gitconfig", "[user]\nname = demo")
        (self.home / ".profile").symlink_to(".gitconfig")
        self.cli("snapshot")
        target.write_text("[user]\nname = sample")
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("Runs by itself\n  changed Global Git config ~/.gitconfig", out)

    def test_embedded_keys(self):
        self.add(self.home / ".config/systemd/user/jobsk-sample123456.service")
        self.add(self.project / ".mcp.json", '{"mcpServers":{"demo2sk-sample123456.test":{}}}')
        self.cli("snapshot")
        for data in (self.cli("scan")[1], self.saved.read_text()):
            self.assertIn("job[redacted].service", data)
            self.assertIn("demo2[redacted].test", data)

    def test_encoded_name(self):
        token = "aB2dxw8Fg9Kj7m/No0Pq3Rs4Tuv56"
        self.add(self.project / ".mcp.json", json.dumps({"mcpServers": {"demo-"+token+".test": {}}}))
        self.cli("snapshot")
        for data in (self.cli("scan")[1], self.saved.read_text()):
            self.assertIn("demo-" + token + ".test", data)

    def test_bad_rows(self):
        self.add(self.root / "etc/passwd", "bad\nsample:x:10:2::/sample:/bin/sh")
        self.add(self.root / "etc/group", "bad:x:oops:\nadmin:x:3:sample")
        self.add(self.root / "sample/.ssh/authorized_keys")
        data = json.loads(self.cli("scan", "--json")[1])
        self.assertCountEqual(data["skipped"], ["now Group", "now User"])
        self.assertEqual([r["group"] for r in data["findings"]], ["Grants access"] * 3)

    def test_git_bom(self):
        self.add(self.home / ".gitconfig", "\ufeff[core]\npager = demo")
        self.assertEqual(self.cli("scan")[0], 1)

    def test_git_continuation(self):
        for prefix in ("# comment", "name = demo ; comment", 'name = "a#b" # comment'):
            with self.subTest(prefix=prefix):
                self.add(self.home / ".gitconfig", "[core]\n" + prefix + "\\\nsshCommand = demo")
                self.assertEqual(self.cli("scan")[0], 1)
        self.add(self.home / ".gitconfig", '[alias]\ngo = "!demo#;\\\nmore"')
        self.assertEqual(self.cli("scan")[0], 1)
        self.add(self.home / ".gitconfig", "[core]\nname = demo\\\npager = demo")
        self.assertEqual(self.cli("scan")[0], 0)

    def test_changed_home(self):
        path = self.add(self.root / "etc/passwd", "demo:x:20:2::/a:/bin/sh")
        self.cli("snapshot")
        path.write_text("demo:x:20:2::/b:/bin/sh")
        self.assertIn("changed User demo", self.cli("diff")[1])

    def test_partial_batches(self):
        for name in ("first", "second"):
            self.add(self.root / "etc/cron.d" / name, "ok")

        def query(args):
            if "-S" in args:
                if args[-1].endswith("second"):
                    raise ValueError
                return b"pkg: /etc/cron.d/first"
            if "-W" in args:
                return b"pkg\n /etc/cron.d/first 444bcb3a3fcf8389296c49467f27e1d6"
            return b""

        self.command = query
        with patch("startupdiff.ownership.batches", lambda items: ([item] for item in sorted(items))):
            out = self.cli("scan")[1]
        self.assertIn("ownership", out)
        self.assertIn("second", out)
        self.assertNotIn("first", out)

    def test_enablement(self):
        path = "/usr/lib/systemd/user/demo.service"
        content = "[Install]\nAlias=alternate.service\n"
        unit = self.add(self.root / path[1:], content)
        checksum = hashlib.md5(content.encode()).hexdigest()

        def query(args):
            if "-S" in args:
                return ("pkg: " + path).encode()
            if "-W" in args:
                return f"pkg\n {path} {checksum}".encode()
            return b""

        self.command = query
        self.cli("snapshot")
        base = self.root / "etc/systemd/user"
        for name in ("default.target.wants/demo.service", "default.target.requires/demo.service",
                     "alternate.service", "wrong.service"):
            link = base / name
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(path)
        out = self.cli("scan")[1]
        self.assertIn("4 unchanged package files", out)
        self.assertIn("wrong.service", out)
        for args in [("scan", "--all"), ("diff",)]:
            self.assertIn("default.target.wants/demo.service", self.cli(*args)[1])
        unit.write_text(content + "# changed")
        self.assertIn("default.target.wants/demo.service", self.cli("scan")[1])
        self.command = test_cli.empty
        unit.write_text(content)
        self.assertIn("default.target.wants/demo.service", self.cli("scan")[1])

    def test_nested_filename_baseline(self):
        self.add(self.root / "etc/cron.d/ExampleFolder/ExampleScript")
        self.cli("snapshot")
        self.assertEqual(self.cli("diff")[0], 0)

    def test_directory_service_rows(self):
        self.platform = "darwin"
        values = {"UniqueID": "bad ?\ndemo 0\ndemo 501", "PrimaryGroupID": "bad 20\ndemo 20\ndemo 20",
                  "UserShell": "bad sh\ndemo sh\ndemo sh", "NFSHomeDirectory": "bad /bad\ndemo /a\ndemo /b"}
        self.command = lambda args: (values.get(args[-1], "").encode() if "/Users" in args else b"")
        code, out = self.cli("scan", "--verbose")
        self.assertEqual(code, 1)
        for term in ("Skipped now User", "demo uid 0", "demo uid 501", "duplicate"):
            self.assertIn(term, out)

    def test_vendor_enablement_run(self):
        path = "/usr/lib/systemd/system/demo.service"
        unit = self.add(self.root / path[1:], "ok")
        link = unit.parent / "default.target.wants/demo.service"
        link.parent.mkdir()

        def query(args):
            if "-S" in args:
                return ("pkg: " + path).encode()
            if "-W" in args:
                return f"pkg\n {path} 444bcb3a3fcf8389296c49467f27e1d6".encode()
            return b""

        self.command = query
        with patch("subprocess.run", side_effect=lambda *a, **kw:
                   link.symlink_to("../demo.service") or Mock(returncode=0)):
            code, out = self.cli("run", "--json", "--", "sample")
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(out)["findings"][0]["owned"])
        self.assertIn("2 unchanged package files", self.cli("scan")[1])

    def test_rpm_batch_error(self):
        for name in ("first", "second"):
            self.add(self.root / "etc/cron.d" / name, "ok")

        def query(args):
            if "-S" in args:
                raise FileNotFoundError
            if "-qf" in args:
                if args[-1].endswith("second"):
                    raise RuntimeError
                return b"pkg"
            if "-q" in args:
                return b"1\t444bcb3a3fcf8389296c49467f27e1d6\t/etc/cron.d/first"
            return b""

        self.command = query
        with patch("startupdiff.ownership.batches", lambda items: ([item] for item in sorted(items))):
            out = self.cli("scan")[1]
        self.assertIn("ownership", out)
        self.assertIn("second", out)
        self.assertNotIn("first", out)

    def test_package_unit_links(self):
        base = "/usr/lib/systemd/system/"
        unit = self.add(self.root / base[1:] / "getty@.service", "ok")
        links = {"autovt@.service": unit.name, "masked.service": "/dev/null",
                 "unknown.service": "/dev/null", "outside.service": "/other"}

        def query(args):
            if "-S" in args:
                return "\n".join("pkg: " + p for p in args[2:] if p != base + "unknown.service").encode()
            if "-W" in args:
                return b"pkg\n"
            if "--control-show" in args:
                return f"{hashlib.md5(b'ok').hexdigest()}  {base[1:]}{unit.name}".encode()
            return b""

        self.command = query
        def install(*args, **kwargs):
            for name, target in links.items():
                (unit.parent / name).symlink_to(target)
            return Mock(returncode=0)

        with patch("subprocess.run", side_effect=install):
            run = self.cli("run", "--", "sample")[1]
        out = self.cli("scan", "--verbose")[1]
        self.assertIn("3 unchanged package files", out)
        self.assertNotIn("ownership", out)
        for name in ("unknown.service", "outside.service"):
            self.assertIn(name, out)
        for name in ("autovt@.service", "masked.service"):
            self.assertNotIn(name, out)
            self.assertIn(name, run)
            self.assertIn(name, self.cli("scan", "--all")[1])
            self.assertIn(name, self.cli("diff")[1])
        unit.write_text("changed")
        self.assertIn("autovt@.service", self.cli("scan")[1])

    def test_literal_dpkg_patterns(self):
        base = "/lib/systemd/system/"
        names = [r"system-systemd\x2dcryptsetup.slice", "test*?[a].service"]
        for name in names:
            self.add(self.root / base[1:] / name, "ok")
        searches = []

        def query(args):
            if "-S" in args:
                searches.extend(args[2:])
                return "\n".join("pkg: " + base + n for n in names).encode()
            if "-W" in args:
                return b"pkg\n"
            if "--control-show" in args:
                return "\n".join(f"{hashlib.md5(b'ok').hexdigest()}  {base[1:]}{n}" for n in names).encode()
            return b""

        self.command = query
        out = self.cli("scan")[1]
        self.assertCountEqual(searches, [base + r"system-systemd\\x2dcryptsetup.slice",
                                         base + r"test\*\?\[a].service"])
        self.assertIn("2 unchanged package files", out)

    def test_disabled_privileged_user_is_visible(self):
        self.add(self.root / "etc/passwd", "service:x:5:6::/srv:/usr/sbin/nologin\n")
        self.add(self.root / "etc/group", "sudo:x:6:\n")
        code, out = self.cli("scan")
        self.assertEqual(code, 1)
        self.assertIn("Grants access", out)
        self.assertIn("present User service uid 5 gid 6 shell /usr/sbin/nologin groups sudo", out)
        self.assertIn("1 other accounts and groups (--all)", out)

    def test_compact_accounts(self):
        passwd = self.add(self.root / "etc/passwd", "service:x:5:5::/srv:/usr/sbin/nologin\n"
                          "sample:x:0:0::/sample:/bin/false\nlogin:x:10:10::/login:/bin/sh")
        group = self.add(self.root / "etc/group", "team:x:5:service\nsudo:x:6:\nlxd:x:7:login")
        out = self.cli("scan")[1]
        self.assertIn("3 other accounts and groups (--all)", out)
        for term in ("sample uid 0", "login uid 10", "lxd gid 7"):
            self.assertIn(term, out)
        for term in ("service uid", "team gid", "sudo gid"):
            self.assertNotIn(term, out)
            self.assertIn(term, self.cli("scan", "--all")[1])

        def edit(*args, **kwargs):
            passwd.write_text("service:x:5:5::/srv:/bin/false")
            group.write_text("team:x:5:login")
            return Mock(returncode=0)

        with patch("subprocess.run", side_effect=edit):
            run = self.cli("run", "--", "sample")[1]
        for report in (run, self.cli("diff")[1]):
            self.assertIn("changed User service", report)
            self.assertIn("changed Group team", report)

    def test_digest_output(self):
        self.add(self.root / "etc/cron.d/demo")
        self.add(self.home / ".profile", "sample\n" * 27)
        out = self.cli("scan")[1]
        self.assertIn("demo  | undo:", out)
        self.assertNotIn("[redacted]", out)
        self.assertIn("[27 lines redacted]", out)
