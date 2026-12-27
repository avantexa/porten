#!/usr/bin/env python3
"""Writes THIRD-PARTY-LICENSES: the licences of what is built into the binary.

    tools/third-party-licenses.py            writes the file
    tools/third-party-licenses.py --check    says whether it is as it would be
                                             written, and writes nothing

Most licences ask that their text goes with every copy of the code, and a
binary is a copy of the code of every crate in it. So the file lies beside the
binary in a release's archives and in the image. It is kept in the tree, and
CI checks it: a change to Cargo.lock that brings a crate, or another text,
changes the file in the same commit, where it is seen.

What it holds, for every crate that a release's binary is made from on any of
its targets, the crates of this repository too, and for a few that are not in
it, such as some that only the tests use: cargo's metadata does not tell them
apart:

- every file in the crate that is a licence by its name, or by its directory's,
  wherever it lies: C code that a crate brings along has its own;
- every comment in the crate's sources that gives a licence in full, which is
  how code taken from elsewhere is often marked, and no file says.

The texts are as the crates have them; one that several share is there once.
Where a crate may be used under one licence or another, all that it has are
there. Versions are not: Cargo.lock says them, and an update that changes no
licence changes nothing here.

A crate that has no licence of its own at its top stops it, whatever lies
deeper in it: ELSEWHERE says where its text is. So does an entry of the tables
below that is no longer needed.

The standard library's licences are not here: they are the toolchain's to say,
and a release takes that file from the toolchain that built it
(tools/release-build.sh).

It needs cargo, which fetches the crates, and nothing beyond Python itself.
"""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE = "THIRD-PARTY-LICENSES"

# What a release is built for: the targets in .github/workflows/release.yml.
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "armv7-unknown-linux-gnueabihf",
]

# Crates that come without a licence of their own, and the crate that has it: one of
# the same authors, from the same repository.
ELSEWHERE = {
    "alloc-stdlib": "alloc-no-stdlib",
    "asn1-rs-impl": "asn1-rs",
}

# Texts that are not for what the binary has of the crate, and why.
LEFT_OUT = {
    ("zstd-sys", "zstd/COPYING"): "zstd is under the BSD licence or the GPL, and is used under the first",
    ("petgraph", "assets/LICENSE.md"): "for pictures in its documentation",
}

LICENCE_FILE = re.compile(r"licen[cs]e|copying|copyright|notice|patents", re.I)
LICENCE_DIRECTORY = re.compile(r"licen[cs]es?", re.I)
SOURCE = re.compile(r"\.(rs|c|h|cc|cpp|hpp|inl|inc|s)$", re.I)
# Not part of a build of the crate as a dependency.
NOT_BUILT = {"tests", "test", "benches", "examples", "fuzz", "target", ".git"}
# What a licence says that is given in full, rather than named.
IN_FULL = re.compile(
    r"permission is hereby granted"
    r"|permission to use, copy, modify"
    r"|redistribution and use in source and binary forms"
    r"|this software is provided 'as-is'",
    re.I,
)
# One in /* */, or lines that begin with //, over empty lines between them as
# long as what follows is no documentation.
COMMENT = re.compile(r"/\*.*?\*/|(?:^[ \t]*//[^\n]*\n?(?:(?:[ \t]*\n)+(?=[ \t]*//(?![/!])))?)+", re.S | re.M)
# What stands before the text on a line of a comment, and after it.
MARGIN = re.compile(r"^[ \t]*(?:/\*+!?|\*+/|//[/!]?|\*(?!/))?[ \t]?|[ \t]*\*+/[ \t]*$")


def fail(what):
    sys.exit(f"third-party-licenses: {what}")


def packages(target):
    """The packages that a binary for the target is made from."""
    run = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
        cwd=ROOT,
        stdout=subprocess.PIPE,
    )
    if run.returncode != 0:
        fail(f"cargo metadata failed for {target}")
    data = json.loads(run.stdout)
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    seen, ahead = set(), [data["resolve"]["root"]]
    while ahead:
        this = ahead.pop()
        if this in seen:
            continue
        seen.add(this)
        # None: a dependency of the program, not of its tests or its build.
        ahead += [d["pkg"] for d in nodes[this]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    seen.remove(data["resolve"]["root"])
    return [package for package in data["packages"] if package["id"] in seen]


def read(path):
    with open(path, "rb") as file:
        data = file.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def tidy(text):
    """The text without spaces at the ends of lines and empty lines around it."""
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def texts(package):
    """The licence texts in a package's directory, (path in it, text), and
    whether one of them is the package's own: a file at its top."""
    top = os.path.dirname(package["manifest_path"])
    found, own = [], False
    for where, directories, files in os.walk(top):
        directories[:] = sorted(d for d in directories if d not in NOT_BUILT)
        licences = where != top and LICENCE_DIRECTORY.fullmatch(os.path.basename(where))
        for name in sorted(files):
            path = os.path.join(where, name)
            if SOURCE.search(name):
                text = read(path)
                if not IN_FULL.search(re.sub(r"[\s/*]+", " ", text)):
                    continue
                for comment in COMMENT.findall(text):
                    plain = tidy("\n".join(MARGIN.sub("", line) for line in comment.split("\n")))
                    if IN_FULL.search(" ".join(plain.split())):
                        found.append((os.path.relpath(path, top), plain))
            elif licences or LICENCE_FILE.search(name):
                text = tidy(read(path))
                found.append((os.path.relpath(path, top), text))
                own = own or bool(text) and (where == top or licences and os.path.dirname(where) == top)
    return found, own


def made():
    with ThreadPoolExecutor() as at_once:
        every = {p["id"]: p for some in at_once.map(packages, TARGETS) for p in some}
        every = sorted(every.values(), key=lambda p: (p["name"], p["version"]))
        theirs = dict(zip((p["id"] for p in every), at_once.map(texts, every)))

    unused = set(LEFT_OUT)
    of = {}  # a crate's name: its texts, of every version there is
    for package in every:
        name = package["name"]
        for path, text in theirs[package["id"]][0]:
            if (name, path) in LEFT_OUT:
                unused.discard((name, path))
            elif text:
                of.setdefault(name, []).append(text)
    if unused:
        fail(f"LEFT_OUT has what is not there: {sorted(unused)}")

    names = sorted({p["name"] for p in every})
    without = {p["name"] for p in every if not theirs[p["id"]][1]}
    for name in sorted(without - set(ELSEWHERE)):
        fail(f"{name} comes without a licence of its own: find it, and say in ELSEWHERE where it is")
    for name, other in ELSEWHERE.items():
        if name not in without:
            fail(f"ELSEWHERE names {name}, which needs it no longer")
        if other not in names or other in without:
            fail(f"ELSEWHERE takes the text of {name} from {other}, which has none or is not there")
        of[name] = of.get(name, []) + of[other]

    users = {}  # a text, whatever its line breaks: as first met, and who has it
    for name in names:
        for text in of[name]:
            users.setdefault(" ".join(text.split()), (text, []))[1].append(name)

    line = "=" * 78
    out = [
        "Porten is under the licence in the file LICENSE. Its binary also has in it",
        "the code of other packages, under licences of their own. This file lists",
        "them, and a few that are not in it, each with the licence it names.",
        "Then it has the licence texts that come with them, each under the names of",
        "the packages it came with.",
        "",
        "Written by tools/third-party-licenses.py: do not edit it.",
        "",
        line,
        "",
    ]
    for name in names:
        # One line for a name, unless its versions name different licences.
        for said in sorted({p["license"] or "see its text" for p in every if p["name"] == name}):
            out.append(f"{name}: {said}")
    for text, who in sorted(users.values(), key=lambda entry: (entry[1][0], entry[0])):
        out += ["", line, "", *wrapped(sorted(set(who))), "", "-" * 78, "", text]
    return "\n".join(out) + "\n"


def wrapped(names):
    lines = [""]
    for i, name in enumerate(names):
        word = name + ("," if i + 1 < len(names) else "")
        if lines[-1] and len(lines[-1]) + 1 + len(word) > 78:
            lines.append("")
        lines[-1] += (" " if lines[-1] else "") + word
    return lines


def main():
    if sys.argv[1:] not in ([], ["--check"]):
        fail("usage: tools/third-party-licenses.py [--check]")
    new = made().encode("utf-8")
    path = os.path.join(ROOT, FILE)
    if sys.argv[1:]:
        try:
            with open(path, "rb") as file:
                old = file.read()
        except FileNotFoundError:
            old = b""
        if old != new:
            fail(f"{FILE} is not what the crates in Cargo.lock ask for: run tools/third-party-licenses.py and commit it")
        print(f"{FILE} is current")
        return
    with open(path, "wb") as file:
        file.write(new)
    print(f"{FILE}: {len(new)} bytes")


main()
