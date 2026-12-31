# startupdiff

[![CI](https://github.com/murshid440/startupdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/murshid440/startupdiff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/murshid440/startupdiff/blob/main/LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Linux | macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](https://github.com/murshid440/startupdiff#install)

[Try it](https://github.com/murshid440/startupdiff#install) · [What it catches](https://github.com/murshid440/startupdiff#what-it-checks) ·
[Commands](https://github.com/murshid440/startupdiff#commands) · [Comparison](https://github.com/murshid440/startupdiff#how-it-compares) ·
[Coverage](https://github.com/murshid440/startupdiff/blob/main/docs/coverage.md)

**What did that install script — or that AI agent — leave behind?**

`git diff` shows what changed inside your repository. It does not show the
cron job, the new SSH key, the MCP server, the shell startup line or the
command now sitting in `~/.local/bin`. startupdiff compares startup and
access settings before and after a command on Linux and macOS, and prints
what is different, grouped by what it means. Python 3.9+, no dependencies,
no root, no network requests.

- **Runs by itself** — cron, systemd/launchd, shell startup, hooks, MCP servers
- **Grants access** — SSH keys/config, sudoers, privileged accounts, sandbox mode
- **Changed settings** — global Git and agent configuration
- **Other** — listening ports, installed commands, package metadata

![startupdiff run demo](https://raw.githubusercontent.com/murshid440/startupdiff/main/docs/demo.gif)

*Example output, matching the confined-fixture tests. Line contents are
redacted to counts; the tool never shows secrets.*

## Install

Requires Python 3.9 or later.

```sh
pipx install startupdiff        # or: uv tool install startupdiff
```

If that reports no such package (the first PyPI release may not be out yet),
or to track `main`, install from GitHub:

```sh
pipx install git+https://github.com/murshid440/startupdiff
```

## 30-second example

Wrap any installer, setup script or agent session:

```console
$ startupdiff run -- sh install.sh
2 things will now run by themselves, 1 grants access
Runs by itself
  added Cron /etc/cron.d frobnicate  | undo: vi /etc/cron.d/frobnicate
  changed Shell startup ~/.bashrc [1 line redacted]  | undo: vi ~/.bashrc
Grants access
  added SSH keys ~/.ssh/authorized_keys [1 line redacted]  | undo: vi ~/.ssh/authorized_keys
Other
  added Installed command ~/.local/bin frobnicate  | undo: vi ~/.local/bin/frobnicate
Command exit 0
```

Exit code is **1** when anything that runs by itself or grants access was
added or changed, so it drops into CI and shell scripts. Undo lines are
suggestions for you to review — the tool never runs them and never deletes
anything.

## Commands

| Command | Use |
| --- | --- |
| `startupdiff run -- COMMAND ARG ...` | Save the pre-run baseline (replacing any saved snapshot), run the command, report what changed. |
| `startupdiff snapshot` | Save a baseline, replacing the previous one. |
| `startupdiff diff` | Compare the same home and working directory with that baseline. |
| `startupdiff scan` | List current findings with no baseline. Package-owned system files and installed commands are counted, not listed; `--all` expands them. |
| `startupdiff --version` | Print the version. |

Add `--json` for machine-readable findings, skipped sources and, for `run`,
the child exit status. `--verbose` lists places that could not be read —
check those even on exit 0, an unreadable source can hide changes.

Exit codes: **0** nothing that runs by itself or grants access changed
(in `scan`, verified unchanged package files do not count); **1** something
did; **2** usage/state error or a failed child command. Removals alone
never exit 1.

## What it checks

Cron and user crontab; systemd units/timers and launchd agents/daemons;
desktop autostart, `ld.so.preload`, udev rules; shell and environment
startup files; sudoers; SSH keys and config; local users/groups and
privileged membership; Git hooks and executable Git config; Claude Code
hooks/permissions/MCP servers; Codex MCP servers and sandbox mode;
executables in `~/.local/bin`, `~/bin` and `~/.cargo/bin`; listening TCP/UDP
ports; global npm/pip/Homebrew package metadata. On Linux, system files
that match installed package records are grouped in `scan` so the report
stays readable.

Full coverage table, report semantics, limits and snapshot format:
[docs/coverage.md](https://github.com/murshid440/startupdiff/blob/main/docs/coverage.md).

## Honest limits

**This check provides no sandbox.** The command you pass to `run` has your
full privileges and network access, and a hostile process with your rights
can edit the snapshot. startupdiff is a receipt, not a guardrail: it tells
you what changed, after the fact, in the places it knows to look. Disabled
units, comments and restrictive settings can trigger findings; transient
changes and custom prefixes can be missed. Collectors make no network
requests, request no privilege escalation, and store only digests and
sanitized names — never file contents, setting values or secrets.

## How it compares

| Tool | When it acts | Platforms | Covers / limits |
| --- | --- | --- | --- |
| **startupdiff** | After the fact: `scan` anytime, or diff around one command | Linux, macOS | Cron, systemd/launchd, shell startup, sudoers, `authorized_keys`, users/groups, Git hooks and risky Git settings, Claude Code/Codex hooks, permissions and MCP servers, installed commands, listening ports, global packages. Groups unchanged package-owned system files on Linux. Line counts, never line contents. No daemon, no root, no blocking, no Windows. |
| [leftbehind](https://github.com/onetwothird/leftbehind) | After the fact: diff around a command, or a receipt per Claude Code session | Windows, macOS, Linux | Single Rust binary. Global packages, shell/Git/SSH/npm/cloud/agent settings, MCP for Claude Code, Cursor, Gemini and Windsurf, listening programs, startup items, cron/scheduled tasks. Receipts can include the actual new lines, secrets redacted best-effort. |
| [KnockKnock](https://objective-see.org/products/knockknock.html) | On-demand scan; compares two saved scans | macOS | GUI catalogue of persistent software: launch items, browser extensions, authorization plugins, cron and more, with code-signing info and JSON export. Not a before/after command diff; no Linux or agent-config focus. |
| [BlockBlock](https://objective-see.org/products/blockblock.html) | Continuously, at install time | macOS | Always-on monitor that alerts and can block persistence installs. Needs system privileges and Full Disk Access. Prevention, where startupdiff is reporting. |
| [try](https://github.com/binpash/try) | Before the fact: overlay, then commit or discard | Linux | Shows every file change a command makes, then applies or throws it away. Network still allowed; not for commands you do not trust. Sees all files but assigns no meaning; no macOS, ports or accounts view. |

The before/after receipt idea is not unique — leftbehind has it too, plus
Windows and more MCP clients. startupdiff's ground is depth on Unix system
state (systemd trees and timers, sudoers, accounts, other users' SSH keys),
the baseline-free `scan`, package-ownership noise reduction, stricter
redaction, and the CI-friendly exit code. Cursor/Gemini/Windsurf MCP
coverage and an optional Claude Code session hook are the obvious next
steps.

## FAQ

**Does it need root?** No. Places it cannot read are reported as skipped,
never silently ignored.

**Does it block anything?** No. It reports after the fact and never runs
its own undo suggestions.

**Windows?** No — Linux and macOS only.

**Will it flag legitimate software?** Yes. Findings are indicators, not
verdicts; unchanged package-owned files are grouped to cut the noise.

## Development

```sh
python3 -m unittest discover
```

Security reports: see [SECURITY.md](https://github.com/murshid440/startupdiff/blob/main/SECURITY.md).

## Releasing

Releases reach PyPI through trusted publishing; see
[docs/releasing.md](https://github.com/murshid440/startupdiff/blob/main/docs/releasing.md).

MIT licensed. See
[LICENSE](https://github.com/murshid440/startupdiff/blob/main/LICENSE).
