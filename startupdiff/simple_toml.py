"""Bounded TOML subset for settings on Python 3.9 and 3.10.

Reject unsupported syntax so the inventory reports a gap.
"""

import json
import re


class Parser:
    def __init__(self, text):
        self.text = text.replace("\r\n", "\n")
        self.pos = 0

    def take(self, token):
        if self.text.startswith(token, self.pos):
            self.pos += len(token)
            return True
        return False

    def expect(self, token):
        if not self.take(token):
            raise ValueError

    def match(self, pattern):
        match = re.compile(pattern).match(self.text, self.pos)
        if not match:
            raise ValueError
        self.pos = match.end()
        return match.group()

    def space(self, lines=False):
        while True:
            self.match(r"[ \t]*")
            if not lines:
                return
            if self.take("#"):
                self.match(r"[^\n]*")
            if not self.take("\n"):
                return

    def string(self, key=False):
        quote = self.match("['\"]")
        multi = not key and self.take(quote * 2)
        if multi:
            self.take("\n")
        start = self.pos
        while self.pos < len(self.text):
            if self.take(quote * (3 if multi else 1)):
                if multi:
                    self.match(quote + "{0,2}")
                value = self.text[start:self.pos - (3 if multi else 1)]
                if quote == "'":
                    return value
                def decode(match):
                    token = match.group()
                    if token.startswith("\\U"):
                        return chr(int(token[2:], 16))
                    if "\n" in token:
                        return ""
                    return json.loads('"' + token + '"')
                return re.sub(r'\\(?:U[0-9a-fA-F]{8}|u[0-9a-fA-F]{4}|[ \t]*\n\s*|.)', decode, value)
            if quote == '"' and self.take("\\"):
                if multi and re.compile(r"[ \t]*\n").match(self.text, self.pos):
                    self.match(r"[ \t]*\n\s*")
                else:
                    self.match(r'["\\btnfr]|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}')
            else:
                self.match(r"[^\x00-\x08\x0b-\x1f\x7f]" if multi else r"[^\x00-\x08\x0a-\x1f\x7f]")
        raise ValueError

    def keys(self):
        keys = []
        while len(keys) < 32:
            self.space()
            keys.append(self.string(True) if self.text[self.pos:self.pos+1] in ("'", '"')
                        else self.match(r"[a-zA-Z0-9_-]+"))
            self.space()
            if not self.take("."):
                return keys
        raise ValueError

    def assignment(self, obj, depth):
        keys = self.keys()
        self.expect("=")
        self.space()
        for key in keys[:-1]:
            obj = obj.setdefault(key, {})
            if not isinstance(obj, dict):
                raise ValueError
        if keys[-1] in obj:
            raise ValueError
        obj[keys[-1]] = self.value(depth)

    def value(self, depth):
        if depth > 32:
            raise ValueError
        if self.take("["):
            values = []
            self.space(True)
            while not self.take("]"):
                values.append(self.value(depth + 1))
                self.space(True)
                if self.take("]"):
                    break
                self.expect(",")
                self.space(True)
            return values
        if self.take("{"):
            obj = {}
            self.space()
            if not self.take("}"):
                while True:
                    self.assignment(obj, depth + 1)
                    self.space()
                    if self.take("}"):
                        break
                    self.expect(",")
            return obj
        if self.text[self.pos:self.pos+1] in ("'", '"'):
            return self.string()
        if self.take("true"):
            return True
        if self.take("false"):
            return False
        return json.loads(self.match(r"[+-]?[0-9](?:_?[0-9])*(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
                          .replace("_", "").lstrip("+"))

    def document(self):
        root = current = {}
        tables = set()
        self.space(True)
        while self.pos < len(self.text):
            if self.take("["):
                keys = self.keys()
                self.expect("]")
                if tuple(keys) in tables:
                    raise ValueError
                tables.add(tuple(keys))
                current = root
                for key in keys:
                    current = current.setdefault(key, {})
                    if not isinstance(current, dict):
                        raise ValueError
            else:
                self.assignment(current, 0)
            self.space()
            if self.take("#"):
                self.match(r"[^\n]*")
            if self.pos < len(self.text):
                self.expect("\n")
            self.space(True)
        return root


def loads(text):
    return Parser(text).document()
