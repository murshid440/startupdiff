"""Compare already-read bytes with local package records."""

import os
import re

from .names import visible

DPKG = "/usr/bin/dpkg-query"
RPM = "/usr/bin/rpm"
UNKNOWN = (None, None)


def batches(items):
    items = list(items)
    for start in range(0, len(items), 256):
        yield items[start:start + 256]


def query(command, args, fallback=False):
    try:
        return os.fsdecode(command(args)).splitlines()
    except FileNotFoundError:
        if fallback:
            raise
    except Exception:
        # A failed query leaves just this batch unverified.
        pass
    return None


def dpkg(command, files, fallback=True):
    packages = {}
    result = {}
    for batch in batches(files):
        owners = {}
        patterns = [re.sub(r"([\\*?\[])", r"\\\1", path) for path in batch]
        lines = query(command, [DPKG, "-S", *patterns], fallback)
        fallback = False
        if lines is None:
            continue
        for line in lines:
            if line.startswith("diversion by "):
                continue
            package, sep, path = line.partition(": ")
            if not sep or path not in batch or not re.fullmatch(r"[a-z0-9][a-z0-9.+:-]*", package):
                break
            owners[path] = package
        else:
            for path in batch:
                if path in owners and files[path][0] is None:
                    result[path] = (True, None)  # Symlinks have no content checksum.
                elif path in owners:
                    packages.setdefault(owners[path], set()).add(path)
                else:
                    result[path] = (False, None)

    for batch in batches(packages):
        lines = query(command, [DPKG, "-W", "-f=${binary:Package}\\n${Conffiles}\\n", *batch])
        if lines is None:
            continue
        package = None
        for line in lines:
            if line in batch:
                package = line
            elif line.strip():
                match = re.fullmatch(r" (/.+) ([0-9a-f]{32})(?: obsolete)?", line)
                if not package or not match:
                    continue
                path, checksum = match.groups()
                if path in packages[package]:
                    result[path] = (True, checksum != files[path][0])
        for package in batch:
            pending = packages[package] - result.keys()
            if pending:
                # --control-show accepts one package. Fetch its manifest once.
                lines = query(command, [DPKG, "--control-show", package, "md5sums"])
                for line in lines or ():
                    checksum, sep, name = line.partition("  ")
                    if checksum.startswith("\\"):
                        checksum = checksum[1:]
                        name = name.replace("\\\\", "\\")
                    path = "/" + name
                    if sep and path in pending and re.fullmatch("[0-9a-f]{32}", checksum):
                        result[path] = (True, checksum != files[path][0])
                if lines is not None:
                    # Owned, but the package records no checksum for it.
                    # That is known ownership, not a verification failure.
                    for path in packages[package] - result.keys():
                        result[path] = (True, None)
    return result


def rpm(command, files):
    result = {}
    packages = set()
    pending = set()
    for batch in batches(files):
        lines = query(command, [RPM, "-qf", "--qf", "%{NAME}\\n", *batch])
        if lines is None:
            continue
        misses, names = set(), set()
        for line in lines:
            miss = re.fullmatch("file (.*) is not owned by any package", line)
            if miss and miss[1] in batch:
                misses.add(miss[1])
            elif re.fullmatch(r"[a-zA-Z0-9_+][a-zA-Z0-9_.+-]*", line):
                names.add(line)
            else:
                break
        else:
            packages.update(names)
            pending.update(set(batch) - misses)
            result.update(dict.fromkeys(misses, (False, None)))
    # Avoid repeating the same large manifest for every file in a package.
    for batch in batches(sorted(packages)):
        lines = query(command, [RPM, "-q", "--qf",
                        "[%{=FILEDIGESTALGO}\\t%{FILEDIGESTS}\\t%{FILENAMES}\\n]", *batch])
        for line in lines or ():
            fields = line.split("\t", 2)
            if len(fields) != 3:
                continue
            algo, checksum, path = fields
            if path in pending and files[path][0] is None:
                result[path] = (True, None)
            elif path in pending and algo in ("1", "8"):
                expected = files[path][int(algo == "8")]
                if re.fullmatch("[0-9a-f]{%d}" % len(expected), checksum):
                    result[path] = (True, checksum != expected)
    return result


def check(inv):
    files = {path: hashes for path, *hashes in inv.files.values()
             if all(visible(part) == part for part in path.split("/"))}
    if inv.mac:
        # No package filter is attempted on macOS; that is not a failure.
        return {}, False
    if not files:
        return {}, bool(inv.files)
    try:
        results = dpkg(inv.command, files)
    except FileNotFoundError:
        results = rpm(inv.command, files)
    else:
        if inv.merged_lib:
            aliases = {path[4:]: files[path] for path in files
                       if path.startswith("/usr/lib/") and results.get(path) == (False, None)}
            if aliases:
                alternative = dpkg(inv.command, aliases, fallback=False)
                for path in aliases:
                    results["/usr" + path] = alternative.get(path, UNKNOWN)
    for key, target in inv.vendor_links.items():
        path = inv.files[key][0]
        if results.get(path) == (True, None) and (
                target is None or results.get(target) == (True, False)):
            results[path] = (True, False)
    return results, len(results) != len(files) or UNKNOWN in results.values()
