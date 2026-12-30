"""Identify executable global Git settings without running Git or helpers."""

import os
import re
import shlex

CORE = {"hookspath": "core.hooksPath", "sshcommand": "core.sshCommand", "pager": "core.pager"}


def logical_lines(data):
    quoted = False
    pending = []
    for line in os.fsdecode(data.removeprefix(b"\xef\xbb\xbf")).split("\n"):
        line = line.removesuffix("\r")
        escaped = False
        for char in line:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = not quoted
            elif not quoted and char in "#;":
                break
        if escaped:
            pending.append(line[:-1])
            continue
        yield "".join(pending) + line
        pending.clear()
        quoted = False


def commands(data):
    section = ""
    values = {}
    for line in logical_lines(data):
        line = line.strip()
        if line.startswith("["):
            section = line.partition("]")[0][1:].strip().lower()
            continue
        key, sep, raw = line.partition("=")
        key = key.strip().lower()
        if not sep or not key or key.startswith(("#", ";")):
            continue
        if section == "core" and key in CORE:
            kind = CORE[key]
        elif section == "alias":
            kind = "alias !"
        elif re.match(r'^credential(?:$|\s|\.)', section) and key == "helper":
            kind = "credential.helper"
        else:
            continue
        lexer = shlex.shlex(raw, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = "#;"
        lexer.quotes = '"'
        value = " ".join(lexer)
        slot = section, key, kind
        if kind == "credential.helper" and value:
            values.setdefault(slot, []).append(value)
        else:
            values[slot] = [value]
    for (section, key, kind), entries in values.items():
        value = entries[-1]
        if not value or (kind == "alias !" and not value.startswith("!")):
            continue
        if kind == "core.pager" and value == "cat":
            continue
        if kind == "core.hooksPath" and value == "/dev/null":
            continue
        yield section + "\0" + key, kind, repr(entries)
