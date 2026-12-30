# startupdiff

[![CI](https://github.com/murshid440/startupdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/murshid440/startupdiff/actions/workflows/ci.yml)

startupdiff compares startup and access settings before and after a command
on Linux and macOS.

`startupdiff scan` works without an earlier snapshot. It checks cron, systemd,
sudoers, users and groups. On Linux, the default report filters out individual
system files that match installed package records and shows counts instead.

## Install

Requires Python 3.9 or later, Git and pipx.

```sh
pipx install git+https://github.com/murshid440/startupdiff
```

## Usage

| Command | Use |
| --- | --- |
| `startupdiff snapshot` | Save a baseline, replacing the previous one. |
| `startupdiff diff` | Compare the same home and working directory with that baseline. |
| `startupdiff scan` | List current findings without reading or writing a baseline. |
| `startupdiff run -- COMMAND ARG ...` | Save a baseline, run the command directly, then compare against the in-memory baseline. |

Add `--json` before the command separator for machine-readable findings,
skipped sources and, for `run`, the child exit status. Plain reports count unread places once across both
observations. Use `--verbose` to list individual gaps.

By default, `scan` groups system files whose contents match local package
records. Each group shows how many of those files are flagged. Use `scan --all`
to expand them. Unowned files, modified files and files without proof of a
match stay visible. A warning explains when package verification is unavailable.

For accounts, `scan` shows UID 0, users with login shells, users in privileged
groups, privileged groups with listed members and duplicate names. It counts
the rest on one line.
Use `scan --all` to expand both summaries. Neither `diff` nor `run` hides changes.

JSON includes every finding. For checked files, `owned` is true or false and
`modified` indicates a mismatch with a recorded checksum. For recognized
systemd links the rules below also count as a match. A null value means
unknown or inapplicable. Package status is separate from the snapshot.

**This check provides no sandbox.** A hostile process with your rights can edit
the snapshot. The command you supply to `run` has your full privileges and
network access. Child output passes through unchanged and may contain secrets
or terminal controls. With `--json`, both child streams go to stderr so stdout
contains only the JSON report.

## Terminal demo

Captured with the CLI test fixture on a fake home, project and system root.
The fixture supplied empty command results. Its sample script added a cron
file, one shell line, an SSH key and an MCP server. The prompts abbreviate the
interpreter and temporary paths.

```console
$ startupdiff run -- python3 demo.py
3 things will now run by themselves, 1 grants access
Runs by itself
  added Agent config .mcp.json MCP server demo  | undo: vi .mcp.json  # server demo
  added Cron /etc/cron.d demo  | undo: vi /etc/cron.d/demo
  added Shell startup ~/.bashrc [1 line redacted]  | undo: vi ~/.bashrc
Grants access
  added SSH keys ~/.ssh/authorized_keys [1 line redacted]  | undo: vi ~/.ssh/authorized_keys
Changed settings
  added Agent config .mcp.json  | undo: vi .mcp.json
Command exit 0
$ echo $?
1
$ startupdiff scan
Runs by itself
  present Agent config .mcp.json MCP server demo  | undo: vi .mcp.json  # server demo
  present Cron /etc/cron.d demo  | undo: vi /etc/cron.d/demo
  present Shell startup ~/.bashrc [1 line redacted]  | undo: vi ~/.bashrc
Grants access
  present SSH keys ~/.ssh/authorized_keys [1 line redacted]  | undo: vi ~/.ssh/authorized_keys
Changed settings
  present Agent config .mcp.json  | undo: vi .mcp.json
$ echo $?
1
```

The file and its MCP definition are tracked separately. A file edit can
change unrelated settings while leaving the server definition intact.

## Reading a report

- **Runs by itself** covers scheduled jobs, startup files, hooks and MCP servers.
- **Grants access** covers SSH, privilege rules, permissions and sandbox mode.
- **Changed settings** covers global Git and agent configuration files.
- **Other** covers TCP listeners, bound UDP endpoints and package metadata.

Exit **1** means at least one present, added, changed or unverified item in
the first two groups, including grouped package files. Removal alone does not trigger it. **2** indicates a
usage or state error, or a failed child without a higher-priority finding.
**0** includes successful snapshots and reports without those risk flags.
Always check `skipped` even on exit 0. An unreadable source can hide changes.
Previously unread paths and their descendants are marked `unverified` when
first observed. Current gaps suppress removal claims only within those gaps.

Undo suggestions are manual templates. Replace angle brackets before using
one. Review the exact change first, especially before stopping services or
uninstalling packages. The tool never executes a suggestion and keeps no
backup of the original contents.

Reports show relative filenames and MCP server names with control characters
removed. Tokens with recognized key prefixes are redacted in these names.
Other long mixed strings can remain visible.
Line counts mark withheld text. Digest-only entries have no redaction label.
Undo suggestions avoid directing edits to a sanitized filename. Detection is
heuristic, so review names before sharing a report. Listener IDs hash the
address and port. Use the suggested inspection command to find the owner.

## Coverage and limits

| Area | Checks |
| --- | --- |
| Cron | Current user's `crontab -l`, system crontab and `/etc/cron.*`. On macOS the system configuration root is `/private/etc`. |
| Services | User and system systemd unit trees including timers and drop-ins, plus user, local and system launchd agents and daemons. |
| Desktop and startup | `*.desktop` under `~/.config/autostart` and `/etc/xdg/autostart`, `/etc/ld.so.preload`, `/etc/rc.local` and udev rules under `/etc`, `/run`, `/lib`, `/usr/lib` and `/usr/local/lib`. |
| Shell and environment | Common Bash, Zsh, sh, ksh, csh and fish startup paths, profile fragments, `~/.xprofile`, `~/.xsessionrc`, `~/.bash_logout`, `/etc/environment` and `~/.config/environment.d/*.conf`. |
| Access | System `sudoers` and `sudoers.d`, `~/.ssh/config`, and readable `.ssh/authorized_keys` for the current user, root and discovered local homes. |
| Accounts | Local users and groups via `/etc/passwd` and `/etc/group` or macOS `dscl`. Tracks names, numeric IDs, shells, home changes and group membership. UID 0, duplicate names and primary or explicit membership in sudo, wheel, admin, docker, lxd, disk, shadow, adm, root, libvirt, kvm, systemd-journal or incus-admin flag access. Malformed rows mark a gap while later rows are checked. Password fields are excluded and the shadow database is never queried. |
| Git | Current directory's `.git/hooks` including common hooks in linked worktrees, `~/.gitconfig` and `~/.config/git/config`. Separately flags executable `core.hooksPath`, `core.sshCommand`, `core.pager`, shell aliases starting with `!` and `credential.helper`. |
| Claude Code | Hooks, permissions and MCP servers in `~/.claude/settings{,.local}.json`, `~/.claude.json`, home and project `.mcp.json`, and project `.claude/` files. |
| Codex | MCP servers and sandbox mode in `~/.codex/config.toml`. Python 3.11+ parses TOML. Earlier versions parse a subset including dotted keys, tables, arrays and inline tables. Unsupported syntax can cause a skip. |
| Ports | Visible listening TCP and bound UDP endpoints via numeric `ss` on Linux or `lsof` on macOS. |
| Packages | Global npm manifests, Python dist-info METADATA in site/dist-packages, Homebrew receipts and cask metadata. Searches conventional prefixes under `/usr`, `/usr/local`, `/opt/homebrew`, `/home/linuxbrew/.linuxbrew`, `~/.local` and macOS `/Library/Frameworks/Python.framework/Versions`. |

These are indicators. Disabled units, sample hooks, comments and restrictive
settings can trigger findings. A digest cannot establish intent, who made a
change, or whether an entry ran. The check
can miss transient changes, unlisted accounts, nested groups, custom prefixes, virtual environments,
redirected hooks, included files and changes to executables referenced
by unchanged settings. Link text is hashed without following links. A destination
counts as unread unless an independent check covered it. Changes to a covered
startup link target count under “Runs by itself”. A path observed to be absent contributes no entry.

Linux package checks use local, read-only `dpkg-query` searches, conffile
records and per-package md5sums, or RPM ownership and file digest queries.
Paths and packages are batched where supported. Checks compare file contents
only. Failed batches leave their entries visible. Package metadata can be
incomplete or tampered with. For systemd links in the system and user unit
trees under `/etc`, `/lib` and `/usr/lib`, scan counts a top-level link or a
`.wants` or `.requires` link as owned when its independently checked target
matches a package checksum in the same scope and has the same unit name or
declares the link name as a literal `[Install]` alias. Under `/usr/lib/systemd`
and `/lib/systemd`, scan also groups package-owned links pointing directly to
`/dev/null` or a unit matching its package checksum. These checks cannot
establish who set the link or whether its destination has changed since
installation. Other links, project and home entries stay visible.
macOS has no package filter.

Collectors make no network requests and request no privilege escalation. System commands use fixed argument lists, a four-second
timeout and a combined 1 MiB output limit. Missing commands, nonzero exits
(including some empty crontabs) and diagnostics count as skips. File reads
reject special files and symlinks, cap each regular file at 1 MiB and track
its mode. Traversal stops at 16 nested levels. The entire inventory shares
limits of 50,000 directory entries and 128 MiB of file input. Each source
can store up to 12,000 records. Parse and limit failures
produce skips. Filesystem reads are point-in-time observations and can race
with other processes.

Snapshots live at `$XDG_STATE_HOME/startupdiff/snapshot.json`, defaulting to
`~/.local/state/startupdiff/snapshot.json`, with mode `0600`. Only snapshot
storage is written by the checker. The state contains SHA-256 digests,
labels, filtered relative filenames and server names, counts, numeric ports
and skip information, plus the account details and key file paths described
above. Take a new snapshot after upgrading from formats 1 through 3.
File contents, setting values, command arguments and raw collector output
stay out of the snapshot and report. Digests can reveal guesses about predictable inputs.
Keep the state private.

## Related tools

[onetwothird/leftbehind](https://github.com/onetwothird/leftbehind) is a similar
before-and-after tool.

Objective-See's [KnockKnock](https://objective-see.org/products/knockknock.html)
and [BlockBlock](https://objective-see.org/products/blockblock.html) cover
macOS persistence. [binpash/try](https://github.com/binpash/try) offers sandboxed
installs.

MIT licensed. See [LICENSE](LICENSE).
