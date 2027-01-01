#!/usr/bin/env python3
"""Checks a consumer's vendored copy of Tephra (docs/VENDORING.md): every file listed in SHA256SUMS is present and
unchanged, nothing else Tephra ships is there unlisted, VENDORED.txt exists, the library version it names is the
version inside tephra.json, the library checksum it names is the one in SHA256SUMS, and the copy comes from a
release tag. It shows the copy is unchanged since it was vendored; that it is the tag's content is what --tephra
checks. Consumers run it in CI. With --tephra <checkout>, it also checks the copy against
that Tephra checkout's SHA256SUMS (the parity check across consumers).

  python3 check_vendored.py <vendored-dir> [--tephra <tephra-checkout>]
"""
import argparse
import hashlib
import json
import os
import re
import sys

KNOWN = {"tephra.json", "tephra.go", "extract.go", "tephra.py", "Tephra.cs", "Tephra.ps1"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dir")
    ap.add_argument("--tephra", help="a Tephra checkout at the vendored tag, to compare with")
    ap.add_argument("--allow-untagged", action="store_true", help="accept a copy vendored from a commit that is not a release tag (Tephra's own CI)")
    a = ap.parse_args(argv)
    problems = []
    sums_path = os.path.join(a.dir, "SHA256SUMS")
    sums = {}
    if not os.path.exists(sums_path):
        problems.append("SHA256SUMS is missing")
    else:
        with open(sums_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    h, name = line.rstrip("\n").split("  ", 1)
                    sums[name] = h
    for name, h in sorted(sums.items()):
        p = os.path.join(a.dir, name)
        if not os.path.exists(p):
            problems.append("%s is listed in SHA256SUMS but missing" % name)
            continue
        with open(p, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != h:
                problems.append("%s differs from SHA256SUMS (edited after vendoring? vendor again instead)" % name)
    for name in sorted(KNOWN & set(os.listdir(a.dir)) - set(sums)):
        problems.append("%s is here but not in SHA256SUMS" % name)
    if "tephra.json" not in sums:
        problems.append("tephra.json is not vendored")
    vendored = os.path.join(a.dir, "VENDORED.txt")
    if not os.path.exists(vendored):
        problems.append("VENDORED.txt is missing (vendor with Tephra's tools/vendor.sh)")
    elif "tephra.json" in sums and os.path.exists(os.path.join(a.dir, "tephra.json")):
        with open(vendored, encoding="utf-8") as f:
            m = re.search(r"library version (\S+?),", f.read())
        with open(os.path.join(a.dir, "tephra.json"), encoding="utf-8") as f:
            lib = json.load(f)
        if not m or m.group(1) != lib.get("version"):
            problems.append("VENDORED.txt names version %s, tephra.json is %s" % (m.group(1) if m else "?", lib.get("version")))
        with open(vendored, encoding="utf-8") as f:
            text = f.read()
        m = re.search(r"^Library sha256: ([0-9a-f]{64})$", text, re.M)
        if m and m.group(1) != sums.get("tephra.json"):  # older copies have no such line
            problems.append("VENDORED.txt names another library than SHA256SUMS does")
        if "UNTAGGED" in text and not a.allow_untagged:
            problems.append("vendored from a commit that is not a release tag (VENDORED.txt says UNTAGGED)")
    if a.tephra:
        theirs = {}
        with open(os.path.join(a.tephra, "SHA256SUMS"), encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    h, path = line.rstrip("\n").split("  ", 1)
                    theirs[os.path.basename(path)] = h
        for name, h in sums.items():
            if theirs.get(name) != h:
                problems.append("%s does not match %s's SHA256SUMS" % (name, a.tephra))
    for p in problems:
        print("check_vendored: " + p, file=sys.stderr)
    print("check_vendored (%s): %d file(s); %s" % (a.dir, len(sums), "%d problem(s)" % len(problems) if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
