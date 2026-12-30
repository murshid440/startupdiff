import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from . import ownership
from .collect import ERRORS, FEATURES, MCP_KINDS, OTHER, Inventory
from .names import filename as display_name, identifier, quoted, relative, visible
from .safe import digest, state

GROUPS = ("Runs by itself", "Grants access", "Changed settings", "Other")


def snapshot(inv):
    return {"version": 5, "context": digest(str(inv.home) + "\0" + str(inv.project)),
            "records": inv.records,
            "skipped": sorted((label, key, name) for (label, key), name in inv.skips.items())}


def validate(old, inv):
    # A snapshot is untrusted too. Only render labels from the current inventory.
    if (not isinstance(old, dict) or old.get("version") != 5 or
            old.get("context") != snapshot(inv)["context"] or
            not isinstance(old.get("records"), dict) or old["records"].keys() != inv.sources.keys()):
        raise ValueError
    for label, items in old["records"].items():
        if not isinstance(items, dict):
            raise ValueError
        for key, (kind, value, parents, filename, server) in items.items():
            if not isinstance(parents, list) or len(parents) > 18 or any(
                    not re.fullmatch("[a-f0-9]{64}", parent) for parent in parents):
                raise ValueError
            sanitize_server = identifier if kind in MCP_KINDS else visible
            for name, sanitize in ((filename, display_name), (server, sanitize_server)):
                if name is not None and (not isinstance(name, str) or "\0" in name
                                         or sanitize(name) != name):
                    raise ValueError
            if filename and not relative(filename):
                raise ValueError
            if not re.fullmatch("[a-f0-9]{64}", key) or not re.fullmatch("[a-f0-9]{64}", value):
                raise ValueError
            if re.fullmatch("lines [0-9]{1,7}", kind):
                continue
            if kind not in ("", "link") and kind not in FEATURES and not (
                    label in ("Listening TCP port", "Listening UDP port") and re.fullmatch("[0-9]{1,5}", kind)):
                raise ValueError
    for label, key, name in old["skipped"]:
        if name and (identifier(name) != name):
            raise ValueError
        if label not in inv.sources or (key != "" and not re.fullmatch("[a-f0-9]{64}", key)):
            raise ValueError


def suggestion(inv, label, key, filename, action, kind, undo):
    if label not in inv.paths:
        return undo
    if filename is None or (filename and kind not in FEATURES and digest(filename) != key):
        return "inspect original name locally"
    path = inv.paths[label]
    destination = quoted(path, home=True)
    if path == ".git/hooks" and inv.linked:
        destination = '"$(git rev-parse --git-path hooks)"'
    if filename:
        destination += "/" + quoted(filename)
    if action == "removed" and kind not in FEATURES:
        return "cp <backup> " + destination
    if kind == "link":
        return "readlink " + destination
    if undo and not undo.startswith("visudo"):
        return undo
    return ("visudo -f " if undo else "vi ") + destination


def report(inv, old=None, saving=False, check_packages=True, compact=False, scan=False):
    rows, skipped, counts = [], [], {}
    if old is not None:
        validate(old, inv)
    packages, unknown = {}, False
    if check_packages and not saving:
        try:
            packages, unknown = ownership.check(inv)
        except Exception:
            # Package filtering is optional. Keep the full inventory on failure.
            unknown = True
    previous = {(label, key): name for label, key, name in old["skipped"]} if old else {}

    def missing(gaps, label, key, record):
        # Home discovery depends on the account list.
        if label == "SSH keys" and ("User", "") in gaps:
            return True
        return any((label, entry) in gaps for entry in ("", key, *record[2]))

    for when, entries in (("now", inv.skips), ("before", previous)):
        for label, key in sorted(entries):
            name = entries[label, key]
            suffix = " " + name if name else " #" + key[:12] if key else ""
            skipped.append(when + " " + label + suffix)
            counts[when + " " + label] = counts.get(when + " " + label, 0) + 1
    other_counts = {}
    risk = False
    if not saving:
        for label, items in inv.records.items():
            before = old["records"][label] if old else {}
            for key in items.keys() | before.keys():
                if key not in items:
                    if missing(inv.skips, label, key, before[key]):
                        continue
                    action = "removed"
                elif key not in before:
                    action = "added" if old else "present"
                    if missing(previous, label, key, items[key]):
                        action = "unverified"
                elif items[key] != before[key]:
                    action = "changed"
                else:
                    continue
                kind, _, _, filename, server = items.get(key) or before[key]
                level, undo = inv.sources[label]
                if (label, key) in inv.run_targets:
                    level = 0
                title = label
                if filename:
                    title += " " + filename
                undo = suggestion(inv, label, key, filename, action, kind, undo)
                content = ""
                if kind.startswith("lines "):
                    count = int(kind.split()[1])
                    if count:
                        content = "[{} {} redacted]".format(count, "line" if count == 1 else "lines")
                elif kind in FEATURES:
                    level, feature = FEATURES[kind]
                    if feature:
                        title += " " + feature
                    if server is not None:
                        title += " " + (server or "''")
                        if kind in MCP_KINDS:
                            undo += "  # server " + quoted(server)
                elif kind:
                    title += " " + kind
                path = inv.files.get((label, key), (None,))[0]
                owned, modified = packages.get(path, ownership.UNKNOWN)
                if packages.get(inv.unit_links.get((label, key))) == (True, False):
                    owned, modified = True, False
                if level < 2 and action != "removed" and not (
                        scan and owned and modified is False):
                    # Verified package files are stock system state, not a
                    # scan finding. diff/run still flag them: an installer
                    # adding a package-owned unit must exit 1.
                    risk = True
                if compact and (label, key) in inv.quiet_accounts:
                    continue
                if (filename is None or (kind in MCP_KINDS and server is None)
                        or label.startswith("Listening ")
                        or (kind == "mcpServers" and label.endswith("~/.claude.json"))):
                    title += " #" + key[:12]
                if compact and level == OTHER and (
                        label.startswith("Installed command ")
                        or (label.startswith(("npm ", "Scoped npm ", "pip ", "brew "))
                            and (inv.mac or " ~/" in label))
                        or (kind != "link" and (label.startswith("Listening ")
                                                or (owned and modified is False)))):
                    other_counts[label] = other_counts.get(label, 0) + 1
                    continue
                rows.append({"group": GROUPS[level], "action": action, "item": title,
                             "content": content, "undo": undo, "owned": owned, "modified": modified})
    rows.sort(key=lambda r: (GROUPS.index(r["group"]), r["item"]))
    result = {"snapshot_saved": saving, "findings": rows, "skipped": skipped,
              "skipped_counts": counts, "ownership_unknown": unknown,
              "unread": len(inv.skips.keys() | previous.keys())}
    if other_counts:
        result["other_counts"] = other_counts
    return result, int(risk)


def display(result, machine, scan=False, show_all=False, verbose=False, accounts=0):
    if machine:
        print(json.dumps(result))
        return
    rows = result["findings"]
    if "command_exit" in result:
        runs, access = (sum(row["group"] == group and row["action"] != "removed"
                            for row in rows) for group in GROUPS[:2])
        print("{} {} will now run by {}, {} {} access".format(
            runs, "thing" if runs == 1 else "things", "itself" if runs == 1 else "themselves",
            access, "grants" if access == 1 else "grant"))
    if result["snapshot_saved"]:
        print("Snapshot saved.")
    if result["ownership_unknown"]:
        print("Cannot verify package ownership or contents for some files. Showing them.")
    for group in GROUPS:
        entries = [row for row in rows if row["group"] == group]
        summaries = result.get("other_counts", {}) if group == GROUPS[OTHER] else {}
        if not entries and not summaries:
            continue
        print(group)
        hidden = 0
        for row in entries:
            if scan and not show_all and row["owned"] and row["modified"] is False:
                hidden += 1
                continue
            suffix = " " + row["content"] if row["content"] else ""
            print("  {action} {item}{suffix}  | undo: {undo}".format(suffix=suffix, **row))
        for label, count in sorted(summaries.items()):
            print("  {} {} (--all)".format(count, label))
        if hidden:
            print("  {} unchanged package files (--all)".format(hidden))
    if accounts:
        print("{} other accounts and groups (--all)".format(accounts))
    elif not rows and not result.get("other_counts") and not result["snapshot_saved"] and not result["unread"]:
        print("No findings in the data read.")
    if verbose:
        for skip in result["skipped"]:
            print("Skipped " + skip)
    elif result["unread"]:
        print("{} places could not be read (--verbose)".format(result["unread"]))
    if "command_exit" in result:
        print("Command exit", result["command_exit"])


def main(argv=None, *, factory=None, folder=None):
    try:
        code = run_cli(argv, factory, folder)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Prevent another buffered write during interpreter shutdown.
        if sys.stdout is sys.__stdout__:
            try:
                sys.stdout.close()
            except BrokenPipeError:
                pass
        return 0


def run_cli(argv, factory, folder):
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--version"], ["-V"]):
        try:
            from importlib.metadata import version
            release = version("startupdiff")
        except Exception:
            try:
                from ._version import VERSION as release
            except Exception:
                release = "unknown"
        print("startupdiff " + release)
        return 0
    parser = argparse.ArgumentParser(prog="startupdiff", usage="startupdiff [--json] [--verbose] [--all] {snapshot,diff,scan,run -- COMMAND ...} | startupdiff --version")
    parser.add_argument("action", choices=["snapshot", "diff", "scan", "run"])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    command = None
    if "--" in args:
        pos = args.index("--")
        command, args = args[pos+1:], args[:pos]
    if any(a not in ("--help", "-h", "--json", "--all", "--verbose", "run", "snapshot", "diff", "scan") for a in args):
        parser.error("invalid arguments")
    opts = parser.parse_args(args)
    if (opts.action == "run" and not command) or (opts.action != "run" and command is not None):
        parser.error("use run -- COMMAND ...")
    try:
        if factory is None:
            home = Path(os.environ["HOME"]).resolve()
            project = Path.cwd().resolve()
            if not home.is_absolute() or ".." in home.parts:
                raise ValueError
            base = os.environ.get("XDG_STATE_HOME") or home / ".local/state"
            folder = Path(base) / "startupdiff"

            def factory():
                return Inventory(home, "/", project, platform=sys.platform)
        old = None
        if opts.action == "diff":
            old = state(folder)
            if not isinstance(old, dict):
                raise ValueError
        inv = factory().collect()
        if opts.action in ("snapshot", "run"):
            old = snapshot(inv)
            state(folder, old)
        if command:
            try:
                status = subprocess.run(command, stdout=2 if opts.json else None).returncode
            except OSError:
                status = 127
            inv = factory().collect()
        saving = opts.action == "snapshot"
        scan = opts.action == "scan"
        compact = scan and not opts.all and not opts.json
        result, code = report(inv, None if saving else old, saving, scan or opts.json, compact, scan)
        if command:
            result["command_exit"] = status
            if status and not code:
                code = 2
        display(result, opts.json, scan, opts.all, opts.verbose,
                len(inv.quiet_accounts) if compact else 0)
        return code
    except BrokenPipeError:
        raise
    except ERRORS + (TypeError, KeyError, AttributeError, IndexError):
        message = "Cannot complete check. Verify paths and private state, or take a new snapshot."
        if opts.json:
            print(json.dumps({"error": message}))
        else:
            print(message, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
