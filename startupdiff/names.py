"""Sanitize identifiers before storing or displaying them."""

import re
import shlex
from pathlib import PurePosixPath

PREFIXED = re.compile(
    r"github_pat_[a-z0-9_]+|gh[pousr]_[a-z0-9]+|"
    r"(?!(?<=a)sk-password\b)sk[-_](?:(?:proj-|ant-|live_|test_|svcacct-)[a-z0-9_-]+|[a-z0-9]{6,})"
    r"|xox[baprs]-[a-z0-9-]+|(?:akia|asia)[a-z0-9]{16}|AIza[a-z0-9_-]{20,}"
    r"|glpat-[a-z0-9_-]+", re.I)
LONG = re.compile(r"[A-Za-z0-9+=/]{24,}")
SEGMENTS = re.compile(r"(?<![A-Za-z0-9+=])[A-Za-z0-9+=]+(?:[_-][A-Za-z0-9+=]+)+")


def mixed(token):
    digits = sum(c.isdigit() for c in token)
    return ((any(c.islower() for c in token) and any(c.isupper() for c in token))
            or (digits >= 2 and not token.isdigit()))


def identifier(value):
    clean = "".join(c for c in value if c.isprintable())
    return PREFIXED.sub("[redacted]", clean)


def visible(value):
    def segments(match):
        parts = re.split("([_-])", match.group())
        start, end = 0, len(parts)
        while start < end and not mixed(parts[start]):
            start += 2
        while end > start and not mixed(parts[end - 1]):
            end -= 2
        if len("".join(parts[start:end])) >= 24:
            parts[start:end] = ["[redacted]"]
        return "".join(parts)

    clean = identifier(value)
    clean = LONG.sub(lambda m: "[redacted]" if mixed(m[0]) else m[0], clean)
    return SEGMENTS.sub(segments, clean)


def filename(value):
    if not value:
        return ""
    parts = map(identifier, value.split("/"))
    return "/".join(part if part not in ("", ".", "..") else "[control]" for part in parts)


def quoted(path, home=False):
    prefix = "~/" if home and path.startswith("~/") else ""
    return prefix + shlex.quote(path[len(prefix):])


def relative(value):
    return (not value or (not value.startswith("/") and ".." not in PurePosixPath(value).parts
                          and str(PurePosixPath(value)) == value and value != "."))
