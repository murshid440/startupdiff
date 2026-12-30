"""Realistic installer scenarios: what common install routes leave behind.

Each test simulates one route (curl | sh, npm -g, an AI agent session, a
plain well-behaved install) inside a confined home/root/project and checks
the report a user would see. The point is signal quality: real persistence
and access changes must surface, and a clean install must stay quiet.
"""

import json
import os
import unittest

from tests.test_cli import Confined


class InstallScenarios(Confined):
    def findings(self, result):
        return {(row["group"], row["action"], row["item"])
                for row in json.loads(result)["findings"]}

    def test_curl_sh_installer(self):
        # A typical curl | sh installer: drops a binary in ~/.local/bin,
        # appends a PATH line to ~/.bashrc and adds a cron job.
        self.add(self.home / ".bashrc", "# mine\n")
        self.assertEqual(self.cli("snapshot")[0], 0)
        binary = self.add(self.home / ".local/bin/frobnicate", "#!/bin/sh\n")
        binary.chmod(0o755)
        self.add(self.home / ".bashrc", "# mine\nexport PATH=$HOME/.local/bin:$PATH\n")
        self.add(self.root / "etc/cron.d/frobnicate", "0 * * * * root frobnicate\n")
        code, result = self.cli("diff", "--json")
        self.assertEqual(code, 1)
        found = self.findings(result)
        self.assertIn(("Other", "added", "Installed command ~/.local/bin frobnicate"), found)
        self.assertIn(("Runs by itself", "changed", "Shell startup ~/.bashrc"), found)
        self.assertIn(("Runs by itself", "added", "Cron /etc/cron.d frobnicate"), found)

    def test_npm_global_install(self):
        # npm install -g: package manifest under the global prefix plus a
        # command link in ~/.local/bin. No persistence, so no risk exit.
        self.assertEqual(self.cli("snapshot")[0], 0)
        self.add(self.home / ".local/lib/node_modules/frobnicate/package.json",
                 '{"name": "frobnicate", "version": "1.0.0"}')
        link = self.home / ".local/bin/frobnicate"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("../lib/node_modules/frobnicate/cli.js")
        code, result = self.cli("diff", "--json")
        self.assertEqual(code, 0)
        found = self.findings(result)
        self.assertTrue(any(item.startswith("npm ") and action == "added"
                            for _, action, item in found))
        self.assertIn(("Other", "added", "Installed command ~/.local/bin frobnicate link"), found)

    def test_agent_session(self):
        # An AI agent session that adds an MCP server, a Claude Code hook
        # and an SSH key. All three must surface as risk.
        self.add(self.project / ".mcp.json", '{"mcpServers": {}}')
        self.assertEqual(self.cli("snapshot")[0], 0)
        self.add(self.project / ".mcp.json",
                 '{"mcpServers": {"frobnicate": {"command": "frobnicate"}}}')
        self.add(self.home / ".claude/settings.json",
                 '{"hooks": {"SessionStart": [{"hooks": '
                 '[{"type": "command", "command": "frobnicate"}]}]}}')
        self.add(self.home / ".ssh/authorized_keys", "ssh-ed25519 AAAA frobnicate\n")
        code, result = self.cli("diff", "--json")
        self.assertEqual(code, 1)
        found = self.findings(result)
        self.assertTrue(any("MCP server frobnicate" in item and group == "Runs by itself"
                            for group, _, item in found))
        self.assertTrue(any("hooks" in item and group == "Runs by itself"
                            for group, _, item in found))
        self.assertIn(("Grants access", "added", "SSH keys ~/.ssh/authorized_keys"), found)

    def test_clean_install_stays_quiet(self):
        # Files inside the project and a non-executable file in a bin
        # directory are not persistence or access changes.
        self.assertEqual(self.cli("snapshot")[0], 0)
        self.add(self.project / "frobnicate.py", "print('hi')\n")
        self.add(self.home / ".local/bin/README", "not a command\n")
        code, result = self.cli("diff", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(result)["findings"], [])

    def test_large_binary_tracked_without_full_read(self):
        # A binary over the 1 MiB read cap is still tracked, and a change
        # to its tail is detected.
        binary = self.home / ".cargo/bin/frobnicate"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"\x7fELF" + b"\0" * (2 * 1024 * 1024))
        binary.chmod(0o755)
        self.assertEqual(self.cli("snapshot")[0], 0)
        with open(binary, "r+b") as handle:
            handle.seek(-4, os.SEEK_END)
            handle.write(b"tail")
        code, result = self.cli("diff", "--json")
        self.assertEqual(code, 0)
        self.assertIn(("Other", "changed", "Installed command ~/.cargo/bin frobnicate"),
                      self.findings(result))

    def test_scan_counts_installed_commands(self):
        # Default scan stays readable on a machine with many user commands:
        # one count line, full list only with --all or --json.
        for name in ("one", "two", "three"):
            command = self.add(self.home / ".local/bin" / name, "#!/bin/sh\n")
            command.chmod(0o755)
        code, result = self.cli("scan")
        self.assertEqual(code, 0)
        self.assertIn("3 Installed command ~/.local/bin (--all)", result)
        self.assertNotIn("present Installed command", result)
        code, result = self.cli("scan", "--all")
        self.assertEqual(result.count("present Installed command ~/.local/bin"), 3)

    def test_version_flag(self):
        code, result = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertTrue(result.startswith("startupdiff "))


if __name__ == "__main__":
    unittest.main()
