#!/usr/bin/env python3
"""Look for secrets in a file, in whatever way they are written there.

    reveals.py FILE SECRET...

Prints each secret that can be read from the file as it is, with
percent-encoding and the escapes of JSON resolved, or in what the file has in
base64, and exits with 1 if there is one.
"""
import base64
import re
import sys

ESCAPE = re.compile(rb"%([0-9A-Fa-f]{2})|\\u00([0-9A-Fa-f]{2})|\\([^u])")
RUN = re.compile(rb"[A-Za-z0-9+/_-]{8,}")


def unescaped(text):
    while True:
        plain = ESCAPE.sub(lambda m: m[3] or bytes([int(m[1] or m[2], 16)]), text)
        if plain == text:
            return text
        text = plain


def readings(text, depth=2):
    """Yields the text, and what can be read from it."""
    yield text
    text = unescaped(text)
    yield text
    if depth == 0:
        return
    for run in RUN.findall(text):
        run = run.replace(b"-", b"+").replace(b"_", b"/")
        for begin in range(4):
            part = run[begin:]
            part = part[: len(part) - (len(part) % 4 == 1)]
            yield from readings(base64.b64decode(part + b"=" * (-len(part) % 4)), depth - 1)


def main():
    path, *secrets = sys.argv[1:]
    with open(path, "rb") as f:
        lines = f.read().splitlines()
    found = set()
    for line in lines:
        for text in readings(line):
            found.update(s for s in secrets if s.encode() in text)
    for secret in sorted(found):
        print(f"{path} reveals {secret!r}")
    if not lines or not secrets:
        sys.exit("reveals.py: nothing to look for, or in")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
