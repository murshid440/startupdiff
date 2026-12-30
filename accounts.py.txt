"""Local account fields only. Never fingerprint whole account databases."""

import os

from .safe import directory, read_at

# Log-read groups (adm, systemd-journal) are deliberately absent:
# membership still surfaces in the group record, just not as access.
PRIVILEGED = {"sudo", "wheel", "admin", "docker", "lxd", "disk", "shadow",
              "root", "libvirt", "kvm", "incus-admin"}


def local(root, groups, skip):
    try:
        with directory(root / "etc") as fd:
            data = read_at(fd, "group" if groups else "passwd")[0]
    except FileNotFoundError:
        return
    for line in os.fsdecode(data).splitlines():
        if not line or line.startswith("#"):
            continue
        try:
            if groups:
                name, _, gid, members = line.split(":")
                yield name, int(gid), members.split(",") if members else []
            else:
                name, _, uid, gid, _, home, shell = line.split(":")
                yield name, int(uid), int(gid), home, shell
        except ValueError:
            skip()


def dscl(command, groups, skip):
    def column(attribute):
        table = {}
        seen = {}
        for line in os.fsdecode(command(["/usr/bin/dscl", ".", "-list",
                                         "/Groups" if groups else "/Users", attribute])).splitlines():
            fields = line.split(None, 1)
            if fields:
                name = fields[0]
                index = seen.get(name, 0)
                seen[name] = index + 1
                table[name, index] = fields[1] if len(fields) == 2 else ""
        return table

    gids = column("PrimaryGroupID")
    if groups:
        members = column("GroupMembership")
        for key, gid in gids.items():
            try:
                yield key[0], int(gid), members.get(key, "").split()
            except ValueError:
                skip()
    else:
        shells = column("UserShell")
        homes = column("NFSHomeDirectory")
        for key, uid in column("UniqueID").items():
            try:
                yield key[0], int(uid), int(gids[key]), homes[key], shells[key]
            except (ValueError, KeyError):
                skip()
