"""Keep only sanitized names and permission-sensitive digests."""

import fnmatch
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from . import accounts, gitconfig
from .names import filename as display_name, identifier, visible
from .simple_toml import loads
from .safe import DIR, capture, digest, directory, read_at

try:
    import tomllib
except ImportError:
    tomllib = None

RUN, ACCESS, SETTINGS, OTHER = range(4)
MCP_KINDS = ("mcpServers", "mcp_servers")
FEATURES = {"hooks": (RUN, "hooks"), "permissions": (ACCESS, "permissions"),
            "mcpServers": (RUN, "MCP server"), "mcp_servers": (RUN, "MCP server"),
            "sandbox_mode": (ACCESS, "sandbox mode")}
FEATURES.update({key: (RUN, key) for key in (*gitconfig.CORE.values(), "alias !", "credential.helper")})
FEATURES.update({"user": (SETTINGS, ""), "group": (SETTINGS, ""),
                 "privileged": (ACCESS, ""), "keys": (ACCESS, "")})
CRON_DIRS = ("d", "hourly", "daily", "weekly", "monthly", "yearly")
ERRORS = (OSError, ValueError, RecursionError, OverflowError)


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def unit_aliases(data):
    """Accept only literal Alias entries in the unit's Install section."""
    aliases = set()
    install = False
    for raw in data.split(b"\n"):
        line = raw.strip()
        if line.endswith(b"\\"):
            return set()
        if line.startswith(b"["):
            install = line == b"[Install]"
        key, sep, value = line.partition(b"=")
        if install and sep and key.strip() == b"Alias":
            if not value.strip():
                aliases.clear()
            aliases.update(map(os.fsdecode, value.split()))
    return aliases


class Inventory:
    def __init__(self, home, root, project, command=capture, platform="linux"):
        self.home, self.root, self.project = map(Path, (home, root, project))
        self.command = command
        self.mac = platform == "darwin"
        self.records = {}
        self.skips = {}
        self.sources = {}
        self.paths = {}
        self.files = {}
        self.covered = {}
        self.run_targets = set()
        self.units = {}
        self.unit_links = {}
        self.vendor_links = {}
        self.quiet_accounts = set()
        self.links = {}
        self.merged_lib = False
        self.linked = False
        self.remaining = 50000
        self.bytes_left = 128 * 1024 * 1024

    def start(self, label, level, undo):
        self.label = label
        self.sources[label] = (level, undo)
        self.records[label] = {}

    def skip(self, name=""):
        self.skips[self.label, digest(name) if name else ""] = identifier(name)

    def put(self, name, data, kind="", server=None):
        if len(self.records[self.label]) >= 12000:
            raise ValueError
        filename = name.split("\0", 1)[0] if self.label in self.paths else ""
        parents = [digest(str(p)) for p in Path(filename).parents if str(p) != "."]
        if filename and filename != name:
            parents.append(digest(filename))
        sanitize = identifier if kind in MCP_KINDS else visible
        self.records[self.label][digest(name)] = [
            kind, digest(data), parents, display_name(filename),
            sanitize(server) if server is not None else None]

    def settings(self, name, data, toml):
        path = self.paths[self.label]
        if path == ".claude" and name not in ("settings.json", "settings.local.json", ".mcp.json"):
            return
        if toml:
            doc = (tomllib.loads if tomllib else loads)(data.decode())
        else:
            doc = json.loads(data, object_pairs_hook=unique)
        if not isinstance(doc, dict):
            raise ValueError

        def check(obj, depth=0):
            if depth > 32:
                raise ValueError
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if len(key) > 4096 or "\0" in key:
                        raise ValueError
                    check(value, depth + 1)
            elif isinstance(obj, list):
                for value in obj:
                    check(value, depth + 1)

        def servers(obj, prefix, key):
            values = obj.get(key, {})
            if not isinstance(values, dict):
                raise ValueError
            for server, config in values.items():
                self.put(prefix + "\0" + key + "\0" + server,
                         json.dumps(config, sort_keys=True, default=repr), key, server)

        check(doc)
        servers(doc, name, "mcp_servers" if toml else "mcpServers")
        if path == "~/.claude.json":
            projects = doc.get("projects", {})
            if not isinstance(projects, dict):
                raise ValueError
            for project, config in projects.items():
                if isinstance(config, dict):
                    servers(config, name + "\0projects\0" + project, "mcpServers")
        if toml or (name or path).endswith(("settings.json", "settings.local.json")):
            for key in (("sandbox_mode",) if toml else ("hooks", "permissions")):
                if key not in doc or doc[key] in ({}, [], ""):
                    continue
                if key == "sandbox_mode" and doc[key] == "read-only":
                    continue
                self.put(name + "\0" + key,
                         json.dumps(doc[key], sort_keys=True, default=repr), key)

    def file(self, parent, leaf, name, parser):
        data, mode = read_at(parent, leaf)
        self.bytes_left -= len(data)
        if self.bytes_left < 0:
            raise ValueError
        path = self.target / name if name else self.target
        self.covered[path] = self.label, digest(name)
        if self.paths[self.label].startswith("/"):
            self.files[self.label, digest(name)] = (
                "/" + str(path.relative_to(self.root)),
                hashlib.md5(data, usedforsecurity=False).hexdigest(), digest(data))
            if (self.label.startswith("systemd ") and path.parent == self.target
                    and path.suffix in (".service", ".socket", ".target", ".timer", ".path",
                                        ".mount", ".automount", ".swap", ".slice", ".device", ".scope")):
                self.units[path] = unit_aliases(data)
        if parser == "lines":
            if data.strip():
                count = data.count(b"\n") + int(not data.endswith(b"\n"))
                self.put(name, mode.to_bytes(2, "big") + data, "lines " + str(count))
        else:
            self.put(name, mode.to_bytes(2, "big") + data)
        if parser == "git":
            for slot, kind, value in gitconfig.commands(data):
                self.put(name + "\0" + slot, value, kind)
        if parser == "toml" or (parser == "json" and leaf.endswith(".json")):
            self.settings(name, data, parser == "toml")

    def link(self, fd, leaf, name):
        dest = os.readlink(leaf, dir_fd=fd)
        self.put(name, b"link\0" + os.fsencode(dest), "link")
        self.skip(name)
        path = self.target / name if name else self.target
        self.links[path] = (dest, (self.label, digest(name) if name else ""))

    def walk(self, fd, prefix, pattern, parser, depth=0, ignore=None):
        if depth > 16 or not os.fstat(fd).st_mode & 0o444:
            raise ValueError
        with os.scandir(fd) as entries:
            for entry in entries:
                self.remaining -= 1
                if self.remaining < 0 or self.bytes_left < 0:
                    raise ValueError
                leaf = entry.name
                if ignore and ignore(leaf):
                    continue
                if pattern and not fnmatch.fnmatchcase(leaf, pattern[0]):
                    continue
                if parser == "cron" and not depth and leaf[5:] in CRON_DIRS:
                    continue
                name = prefix + "/" + leaf if prefix else leaf
                try:
                    info = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        self.link(fd, leaf, name)
                    elif stat.S_ISDIR(info.st_mode):
                        if len(pattern) == 1 and parser != "cron":
                            raise ValueError
                        child = os.open(leaf, DIR, dir_fd=fd)
                        try:
                            self.walk(child, name, pattern[1:], parser, depth + 1, ignore)
                        finally:
                            os.close(child)
                    elif len(pattern) > 1:
                        if not stat.S_ISREG(info.st_mode):
                            raise ValueError
                    elif parser == "git-hooks" and (
                            leaf.endswith(".sample")
                            or not info.st_mode & 0o111):
                        # Git only runs executable, non-sample hooks.
                        # Making one executable later surfaces as added.
                        continue
                    else:
                        self.file(fd, leaf, name, parser)
                except ERRORS:
                    self.skip(name)

    def source(self, path, level, title, tree=False, parser="", pattern="", undo=None, target=None, ignore=None):
        label = title + " " + path
        if parser == "cron":
            label += "/cron.*"
        self.start(label, level, undo)
        self.paths[label] = path
        if target is None:
            if path.startswith("~/"):
                target = self.home / path[2:]
            elif path.startswith("/"):
                target = self.root / path[1:]
            else:
                target = self.project / path
        if self.merged_lib and path.startswith("/lib/"):
            # The identical /usr/lib source is already in the inventory.
            return
        self.target = target
        try:
            if tree:
                with directory(target) as fd:
                    self.walk(fd, "", pattern.split("/") if pattern else [], parser, ignore=ignore)
            else:
                with directory(target.parent) as fd:
                    if stat.S_ISLNK(os.stat(target.name, dir_fd=fd, follow_symlinks=False).st_mode):
                        self.link(fd, target.name, "")
                    else:
                        self.file(fd, target.name, "", parser)
        except FileNotFoundError:
            # Absence is observable. A failed read of an existing entry is not.
            try:
                with directory(target.parent) as fd:
                    os.stat(target.name, dir_fd=fd, follow_symlinks=False)
                self.skip()
            except FileNotFoundError:
                pass
            except ERRORS:
                self.skip()
        except ERRORS:
            self.skip()

    def bin_dirs(self):
        # Where curl | sh installers, pipx and cargo install drop new
        # commands. Top level only, executable entries only. Large
        # binaries are identified by mode, size and head/tail digests so
        # a multi-megabyte binary is tracked without reading it whole.
        for path in ("~/.local/bin", "~/bin", "~/.cargo/bin"):
            label = "Installed command " + path
            self.start(label, OTHER, None)
            self.paths[label] = path
            self.target = self.home / path[2:]
            try:
                with directory(self.target) as fd:
                    if not os.fstat(fd).st_mode & 0o444:
                        raise ValueError
                    with os.scandir(fd) as entries:
                        for entry in entries:
                            self.remaining -= 1
                            if self.remaining < 0:
                                raise ValueError
                            leaf = entry.name
                            try:
                                info = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                                if stat.S_ISLNK(info.st_mode):
                                    dest = os.readlink(leaf, dir_fd=fd)
                                    # The link target is the record; an
                                    # uncovered target is not a read gap.
                                    self.put(leaf, b"link\0" + os.fsencode(dest), "link")
                                elif stat.S_ISREG(info.st_mode) and info.st_mode & 0o111:
                                    mode = (info.st_mode & 0o7777).to_bytes(2, "big")
                                    if info.st_size <= 1024 * 1024:
                                        data, _ = read_at(fd, leaf)
                                        self.bytes_left -= len(data)
                                        if self.bytes_left < 0:
                                            raise ValueError
                                        self.put(leaf, mode + data)
                                    else:
                                        handle = os.open(
                                            leaf, os.O_RDONLY | os.O_NOFOLLOW
                                            | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=fd)
                                        try:
                                            if not os.path.samestat(info, os.fstat(handle)):
                                                raise ValueError
                                            head = os.pread(handle, 65536, 0)
                                            tail = os.pread(handle, 65536,
                                                            info.st_size - 65536)
                                        finally:
                                            os.close(handle)
                                        self.bytes_left -= len(head) + len(tail)
                                        if self.bytes_left < 0:
                                            raise ValueError
                                        self.put(leaf, mode + info.st_size.to_bytes(8, "big")
                                                 + head + tail)
                            except ERRORS:
                                self.skip(leaf)
            except FileNotFoundError:
                pass
            except ERRORS:
                self.skip()

    def hooks(self):
        try:
            with directory(self.project) as fd:
                try:
                    info = os.stat(".git", dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    self.start("Git hook .git/hooks", RUN, None)
                    return
                if stat.S_ISDIR(info.st_mode):
                    self.source(".git/hooks", RUN, "Git hook", True, parser="git-hooks")
                    return
                marker = read_at(fd, ".git", 4096)[0].rstrip(b"\r\n")
            if not marker.startswith(b"gitdir: "):
                raise ValueError
            target = self.metadata(self.project, marker[8:])
            with directory(target) as meta:
                try:
                    common = read_at(meta, "commondir", 4096)[0]
                except FileNotFoundError:
                    pass
                else:
                    target = self.metadata(target, common.rstrip(b"\r\n"))
                    with directory(target):
                        pass
        except ERRORS:
            self.start("Git hook .git/hooks", RUN, None)
            self.skip()
            return
        self.linked = True
        self.source(".git/hooks", RUN, "Git hook", True, parser="git-hooks", target=target / "hooks")

    def metadata(self, base, raw):
        if not raw or any(c in raw for c in (b"\0", b"\n", b"\r")):
            raise ValueError
        # Accept leading parent references (typically ../.. in commondir).
        # Never collapse a component followed by .. across a possible symlink.
        path = Path(os.fsdecode(raw))
        if not path.is_absolute():
            parts = list(path.parts)
            while parts and parts[0] == "..":
                base = base.parent
                parts.pop(0)
            path = base.joinpath(*parts)
        if ".." in path.parts:
            raise ValueError
        if self.root != Path("/") and not path.is_relative_to(self.project.parent):
            raise ValueError
        return path

    def packages(self):
        if self.mac:
            self.source("/Library/Frameworks/Python.framework/Versions", OTHER, "pip site",
                        True, pattern="*/lib/python*/site-packages/*.dist-info/METADATA",
                        undo="python3 -m pip uninstall <package>")
        for base in ("/usr", "/usr/local", "/opt/homebrew", "/home/linuxbrew/.linuxbrew",
                     "~/.local"):
            for scoped in (False, True):
                self.source(base + "/lib/node_modules", OTHER,
                            "Scoped npm" if scoped else "npm", True,
                            pattern="@*/*/package.json" if scoped else "[!@]*/package.json",
                            undo="npm uninstall -g <package>")
            for site in ("site", "dist"):
                self.source(base + "/lib", OTHER, "pip " + site, True,
                            pattern="python*/" + site + "-packages/*.dist-info/METADATA",
                            undo="python3 -m pip uninstall <package>")
            if base in ("/usr/local", "/opt/homebrew", "/home/linuxbrew/.linuxbrew"):
                for folder, pattern in (("Cellar", "*/*/INSTALL_RECEIPT.json"),
                                        ("Caskroom", "*/.metadata/*/*/Casks/*")):
                    self.source(base + "/" + folder, OTHER, "brew", True,
                                pattern=pattern, undo="brew uninstall <package>")

    def commands(self):
        self.start("User crontab", RUN, "crontab -e")
        try:
            data = self.command(["/usr/bin/crontab", "-l"])
            if data.strip():
                self.put("", data)
        except ERRORS:
            self.skip()
        for proto in ("TCP", "UDP"):
            self.listeners(proto)

    def listeners(self, proto):
        tcp = proto == "TCP"
        args = (["/usr/sbin/lsof", "-Di", "-nP", "-i" + proto] +
                (["-sTCP:LISTEN"] if tcp else []) if self.mac else
                ["/usr/bin/ss", "-H", "-lnt" if tcp else "-lnu"])
        self.start("Listening " + proto + " port", OTHER,
                   " ".join(args if self.mac else args + ["-p"]))
        try:
            data = self.command(args + ["-Fn"] if self.mac else args)
            for line in data.splitlines():
                if self.mac:
                    if re.fullmatch(rb"p[0-9]+|f[0-9]+", line) or b"->" in line:
                        # Connected UDP sockets are not listeners.
                        continue
                    if not line.startswith(b"n"):
                        raise ValueError
                    address = line[1:].split(b"->", 1)[0]
                else:
                    parts = line.split()
                    if len(parts) < 5 or parts[0] != (b"LISTEN" if tcp else b"UNCONN"):
                        raise ValueError
                    address = parts[3]
                port = address.rsplit(b":", 1)[-1]
                if b":" not in address or not port.isdigit() or len(port) > 5 or int(port) > 65535:
                    raise ValueError
                self.put(address, address, str(int(port)))
        except ERRORS:
            self.skip()

    def check_links(self):
        # Only clear a gap if a separately read file proves coverage.
        for link, (destination, gap) in self.links.items():
            vendor = self.paths.get(gap[0], "").startswith(("/usr/lib/systemd/", "/lib/systemd/"))
            if vendor and destination == "/dev/null":
                # A systemd mask has no unit contents to read.
                self.skips.pop(gap, None)
                self.vendor_links[gap] = None
                self.files[gap] = ("/" + str(link.relative_to(self.root)), None, None)
                continue
            path = link
            for depth in range(40):
                if path not in self.links:
                    break
                dest = Path(self.links[path][0])
                if dest.is_absolute():
                    if not dest.is_relative_to(self.root) and not dest.is_relative_to(self.home):
                        dest = self.root.joinpath(*dest.parts[1:])
                else:
                    base = path.parent
                    parts = list(dest.parts)
                    while parts and parts[0] == "..":
                        base = base.parent
                        parts.pop(0)
                    dest = base.joinpath(*parts)
                if ".." in dest.parts:
                    break
                path = dest
                if self.merged_lib and path.is_relative_to(self.root / "lib"):
                    path = self.root / "usr/lib" / path.relative_to(self.root / "lib")
                if path in self.covered:
                    self.skips.pop(gap, None)
                    if self.sources[gap[0]][0] == RUN:
                        self.run_targets.add(self.covered[path])
                    if path in self.units and self.unit_link(link, gap[0], path):
                        self.unit_links[gap] = self.files[self.covered[path]][0]
                    elif vendor and depth == 0 and path in self.units:
                        self.vendor_links[gap] = self.files[self.covered[path]][0]
                        self.files[gap] = ("/" + str(link.relative_to(self.root)), None, None)
                    break

    def unit_link(self, link, label, target):
        base = self.paths[label]
        if not label.startswith("systemd ") or not base.startswith(("/etc/", "/lib/", "/usr/lib/")):
            return False
        folder = self.root / base[1:]
        if folder.name != target.parent.name:
            return False
        if link.parent != folder and not (link.parent.parent == folder and
                                          link.parent.name.endswith((".wants", ".requires"))):
            return False
        return link.name == target.name or (link.suffix == target.suffix and
                                            link.name in self.units[target])

    def accounts(self):
        def rows(groups):
            return (accounts.dscl(self.command, groups, self.skip) if self.mac
                    else accounts.local(self.root, groups, self.skip))

        def account(name, detail, kind, extra=None, quiet=False):
            occurrence = seen.get(name, 0)
            seen[name] = occurrence + 1
            if occurrence:
                self.quiet_accounts.discard((self.label, digest(name)))
                name += "\0" + str(occurrence)
                detail += " (duplicate)"
                kind = "privileged"
            elif quiet:
                self.quiet_accounts.add((self.label, digest(name)))
            self.put(name, detail if extra is None else detail + "\0" + extra, kind, detail)

        seen = {}

        privileged = {}
        self.start("Group", SETTINGS, "review local groups")
        try:
            for name, gid, members in rows(True):
                detail = f"{name} gid {gid}"
                kind = "group"
                if name in accounts.PRIVILEGED:
                    gids, users = privileged.setdefault(name, (set(), set()))
                    gids.add(gid)
                    users.update(members)
                    detail += " members " + (",".join(sorted(members)) or "-")
                    if members:
                        kind = "privileged"
                extra = ",".join(sorted(members)) if members and name not in accounts.PRIVILEGED else None
                account(name, detail, kind, extra, quiet=kind == "group")
        except ERRORS + (KeyError,):
            self.skip()

        seen.clear()
        homes = {"/var/root" if self.mac else "/root"}
        self.start("User", SETTINGS, "review local accounts")
        try:
            for name, uid, gid, home, shell in rows(False):
                groups = sorted(group for group, (gids, members) in privileged.items()
                                if gid in gids or name in members)
                detail = f"{name} uid {uid} gid {gid} shell {shell} groups " + (",".join(groups) or "-")
                disabled = Path(shell).name in ("nologin", "false", "sync", "halt", "shutdown")
                account(name, detail, "privileged" if uid == 0 or groups else "user", home,
                        quiet=uid != 0 and disabled and not groups)
                if home.startswith("/") and ".." not in Path(home).parts:
                    homes.add(home)
        except ERRORS + (KeyError,):
            self.skip()

        self.start("SSH keys", ACCESS, "review authorized_keys")
        for home in sorted(homes):
            if self.bytes_left < 0:
                self.skip()
                break
            if self.mac and home.startswith("/var/"):
                home = "/private" + home
            target = self.root.joinpath(*Path(home).parts[1:])
            if target == self.home:
                continue
            name = "/" + str((target / ".ssh/authorized_keys").relative_to(self.root))
            try:
                with directory(target / ".ssh") as fd:
                    data, mode = read_at(fd, "authorized_keys")
                self.bytes_left -= len(data)
                if self.bytes_left < 0:
                    raise ValueError
                self.covered[target / ".ssh/authorized_keys"] = self.label, digest(name)
                if data.strip():
                    self.put(name, mode.to_bytes(2, "big") + data, "keys", name)
            except FileNotFoundError:
                pass
            except ERRORS:
                try:
                    os.stat(target / ".ssh/authorized_keys")
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError:
                    self.skip(name)
                else:
                    self.skip(name)

    def collect(self):
        etc = "/private/etc" if self.mac else "/etc"
        try:
            with directory(self.root) as fd:
                self.merged_lib = os.readlink("lib", dir_fd=fd).removeprefix("./").rstrip("/") in ("usr/lib", "/usr/lib")
        except OSError:
            pass
        self.accounts()
        self.source(etc + "/sudoers", ACCESS, "Sudo rules", undo="visudo")
        for path in ("~/.config/autostart", etc + "/xdg/autostart"):
            self.source(path, RUN, "Desktop autostart", True, pattern="*.desktop")
        for path in ("ld.so.preload", "rc.local"):
            self.source(etc + "/" + path, RUN, "System startup")
        for base in (etc, "/usr/lib", "/lib", "/run", "/usr/local/lib"):
            self.source(base + "/udev/rules.d", RUN, "udev", True, pattern="*.rules")
        self.source(etc + "/environment", SETTINGS, "Environment")
        self.source("~/.config/environment.d", SETTINGS, "Environment", True, pattern="*.conf")
        for path in ("~/.xprofile", "~/.xsessionrc", "~/.bash_logout"):
            self.source(path, RUN, "Shell startup", parser="lines")
        self.source(etc + "/crontab", RUN, "System crontab")
        self.source(etc, RUN, "Cron", True, "cron", "cron.*")
        for suffix in CRON_DIRS:
            self.source(etc + "/cron." + suffix, RUN, "Cron", True)
        self.source(etc + "/sudoers.d", ACCESS, "Sudo rules", True, undo="visudo -f <file>",
                    # sudo's own skip rule. It does read a file named README.
                    ignore=lambda name: "." in name or name.endswith("~"))
        for base in (etc, "/usr/lib", "/usr/local/lib", "/run", "~/.config", "~/.local/share"):
            for scope in (("user",) if base.startswith("~") else ("system", "user")):
                self.source(base + "/systemd/" + scope, RUN, "systemd unit or timer", True)
        if not self.mac:
            self.source("/lib/systemd/system", RUN, "systemd unit or timer", True)
            self.source("/lib/systemd/user", RUN, "systemd unit or timer", True)
        for base in ("~/Library", "/Library", "/System/Library"):
            self.source(base + "/LaunchAgents", RUN, "Launch agent", True)
            if not base.startswith("~"):
                self.source(base + "/LaunchDaemons", RUN, "Launch daemon", True)
        for file in ("profile", "bashrc", "bash_profile", "bash_login", "zshenv",
                     "zprofile", "zshrc", "zlogin", "kshrc", "cshrc", "login"):
            self.source("~/." + file, RUN, "Shell startup", parser="lines")
            self.source(etc + "/" + file, RUN, "Shell startup", parser="lines")
        self.source(etc + "/bash.bashrc", RUN, "Shell startup", parser="lines")
        self.source(etc + "/zsh", RUN, "Shell startup", True)
        self.source(etc + "/profile.d", RUN, "Shell startup", True)
        self.source("~/.config/fish/config.fish", RUN, "Shell startup", parser="lines")
        self.source("~/.config/fish/conf.d", RUN, "Shell startup", True)
        self.source("~/.ssh/authorized_keys", ACCESS, "SSH keys", parser="lines")
        self.source("~/.ssh/config", ACCESS, "SSH config", parser="lines")
        self.hooks()
        for path in ("~/.gitconfig", "~/.config/git/config"):
            self.source(path, SETTINGS, "Global Git config", parser="git")
        for path in ("~/.claude/settings.json", "~/.claude/settings.local.json",
                     "~/.claude.json", "~/.mcp.json", ".mcp.json", ".claude"):
            self.source(path, SETTINGS, "Agent config", path == ".claude", "json")
        self.source("~/.codex/config.toml", SETTINGS, "Agent config", parser="toml")
        self.packages()
        self.bin_dirs()
        self.check_links()
        self.commands()
        return self
