"""Scan-noise regressions: inert and stock entries must not cry wolf."""

import json
import os
import unittest
from unittest.mock import patch

from startupdiff import ownership
from startupdiff.safe import capture
from tests.test_cli import Confined


class Noise(Confined):
    def test_inert_hooks_and_sudoers(self):
        self.add(self.project / ".git/hooks/pre-commit.sample", "#!/bin/sh\n")
        self.add(self.project / ".git/hooks/pre-push", "#!/bin/sh\n")  # not executable
        self.add(self.root / "etc/sudoers.d/grant.bak", "stock\n")
        code, out = self.cli("scan", "--verbose")
        self.assertEqual(code, 0)
        self.assertNotIn("Git hook", out)
        self.assertNotIn("Sudo rules", out)
        # Making the hook executable is exactly the change that matters.
        self.assertEqual(self.cli("snapshot")[0], 0)
        (self.project / ".git/hooks/pre-push").chmod(0o755)
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("added Git hook .git/hooks pre-push", out)

    def test_sudoers_readme_is_read_by_sudo(self):
        # sudo skips names with a dot or a trailing ~, but not README.
        self.assertEqual(self.cli("snapshot")[0], 0)
        self.add(self.root / "etc/sudoers.d/README", "demo ALL=(ALL) NOPASSWD: ALL\n")
        code, out = self.cli("diff")
        self.assertEqual(code, 1)
        self.assertIn("added Sudo rules /etc/sudoers.d README", out)

    def test_empty_files_are_not_findings(self):
        self.add(self.home / ".bashrc", "\n  \n")
        self.add(self.home / ".ssh/authorized_keys", "")
        code, out = self.cli("scan")
        self.assertEqual(code, 0)
        self.assertNotIn("Shell startup", out)
        self.assertNotIn("SSH keys", out)

    def test_settings_key_reorder_is_not_a_change(self):
        path = self.add(self.project / ".mcp.json",
                        '{"mcpServers": {"demo": {"command": "x", "args": ["a"]}}}')
        self.assertEqual(self.cli("snapshot")[0], 0)
        path.write_text('{"mcpServers": {"demo": {"args": ["a"], "command": "x"}}}')
        code, out = self.cli("diff", "--json")
        self.assertEqual(code, 0)
        # The file itself changed; the MCP server definition did not.
        self.assertNotIn("MCP server", out)

    def test_no_crontab_is_absent_not_skipped(self):
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        os.write(err_w, b"no crontab for murshid\n")
        os.close(out_w)
        os.close(err_w)

        class Result:
            stdout = os.fdopen(out_r, "rb")
            stderr = os.fdopen(err_r, "rb")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def wait(self, timeout=None):
                return 1

            def kill(self):
                pass

        with patch("startupdiff.safe.subprocess.Popen", return_value=Result()):
            self.assertEqual(capture(["/usr/bin/crontab", "-l"]), b"")

    def test_macos_ownership_is_not_a_warning(self):
        class Inv:
            mac = True
            files = {"/etc/cron.d/job": ("a" * 32, "b" * 64)}

        self.assertEqual(ownership.check(Inv()), ({}, False))

    def test_adm_is_not_privilege(self):
        self.add(self.root / "etc/group", "adm:x:4:murshid\nsudo:x:27:\n")
        self.add(self.root / "etc/passwd",
                 "murshid:x:1000:1000::/home/murshid:/bin/bash\n")
        code, out = self.cli("scan", "--all")
        self.assertNotIn("Grants access", out)


if __name__ == "__main__":
    unittest.main()
