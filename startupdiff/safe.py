"""Bounded reads and private, atomic snapshot storage."""

import hashlib
import json
import os
import secrets
import selectors
import signal
import stat
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

LIMIT = 1024 * 1024
STATE_LIMIT = 16 * LIMIT
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
NAME = "snapshot.json"


def digest(value):
    if isinstance(value, str):
        value = os.fsencode(value)
    return hashlib.sha256(value).hexdigest()


@contextmanager
def directory(path, create=False):
    """Pin each component, including parents of the state directory."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError
    anchor = Path.cwd()
    if not path.is_relative_to(anchor):
        anchor = Path("/")
    fd = os.open("." if anchor != Path("/") else "/", DIR)
    try:
        for part in path.relative_to(anchor).parts:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_at(parent, name, limit=LIMIT):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit or not info.st_mode & 0o444:
        raise ValueError
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                 dir_fd=parent)
    with os.fdopen(fd, "rb", buffering=0) as stream:
        if not os.path.samestat(info, os.fstat(fd)):
            raise ValueError
        data = stream.read(limit + 1)
        after = os.fstat(fd)
        if (len(data) != info.st_size or len(data) > limit or
                info.st_ctime_ns != after.st_ctime_ns):
            raise ValueError
        return data, info.st_mode & 0o7777


def state(path, value=None):
    with directory(path, create=value is not None) as folder:
        info = os.fstat(folder)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError
        if value is None:
            data, mode = read_at(folder, NAME, STATE_LIMIT)
            if mode != 0o600:
                raise ValueError
            return json.loads(data)
        data = json.dumps(value, separators=(",", ":")).encode()
        if len(data) > STATE_LIMIT:
            raise ValueError
        try:
            old = os.stat(NAME, dir_fd=folder, follow_symlinks=False)
            if not stat.S_ISREG(old.st_mode) or old.st_nlink != 1:
                raise ValueError
        except FileNotFoundError:
            pass
        temp = secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as out:
                os.fchmod(fd, 0o600)
                out.write(data)
                out.flush()
                os.fsync(fd)
            os.replace(temp, NAME, src_dir_fd=folder, dst_dir_fd=folder)
        finally:
            try:
                os.unlink(temp, dir_fd=folder)
            except FileNotFoundError:
                pass


def capture(argv, timeout=4, limit=LIMIT, cwd="/"):
    """Only called for fixed system utilities. Never surface diagnostics."""
    end = time.monotonic() + timeout
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, cwd=cwd, env=env,
                          start_new_session=True) as proc, selectors.DefaultSelector() as poll:
        out, err = bytearray(), bytearray()
        try:
            poll.register(proc.stdout, selectors.EVENT_READ, out)
            poll.register(proc.stderr, selectors.EVENT_READ, err)
            while poll.get_map():
                left = end - time.monotonic()
                if left <= 0:
                    raise ValueError
                for key, _ in poll.select(left):
                    chunk = os.read(key.fd, 16384)
                    if not chunk:
                        poll.unregister(key.fd)
                    key.data.extend(chunk)
                    if len(out) + len(err) > limit:
                        raise ValueError
            try:
                status = proc.wait(timeout=max(0, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise ValueError from None
            out, err = bytes(out), bytes(err)
            # Both package tools use nonzero exits for ordinary misses.
            if argv[:2] == ["/usr/bin/dpkg-query", "-S"] and status == 1 and err:
                misses = {b"dpkg-query: no path found matching pattern " + os.fsencode(path)
                          for path in argv[2:]}
                if set(err.splitlines()) <= misses:
                    return out
            if argv[:2] == ["/usr/bin/rpm", "-qf"] and status and not err:
                misses = {b"file " + os.fsencode(path) + b" is not owned by any package"
                          for path in argv[4:]}
                if status == sum(line in misses for line in out.splitlines()):
                    return out
            if argv == ["/usr/bin/crontab", "-l"] and status == 1 and \
                    err.strip().startswith(b"no crontab for "):
                return b""
            if status or err:
                raise ValueError
            return out
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # macOS reports EPERM for a group with only exited processes.
                pass
            raise
