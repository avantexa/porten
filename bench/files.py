#!/usr/bin/env python3
"""Writes what the loads send and fetch: a page of text and a JSON body.

usage: files.py <directory>

Both are made the same way every time, so that one run can be held against
another.
"""

import json
import random
import sys

WORDS = """the of and to in is that for it as was with be by on not he this are or his from at which but
have an had they you were their one all we can her has there been if more when will would who so no out
up into than them only its time new some could these two may then do first any my now such like our over
man me even most made after also did many before must through back years where much your way well down
should because each just those people how too little state good very make world still own see men work
long get here between both life being under never day same another know while last might us great old
year off come since against go came right used take three house water garden river morning window letter
market village mountain harbour kitchen library summer winter evening journey bridge station teacher
neighbour weather picture story music season harvest""".split()


def sentence(rng):
    words = [rng.choice(WORDS) for _ in range(rng.randint(8, 18))]
    return " ".join(words).capitalize() + "."


def page(rng, size):
    parts = ["<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>A page of text</title>\n</head>\n<body>\n"]
    while sum(map(len, parts)) < size:
        parts.append(f"<section id=\"s{len(parts)}\">\n<h2>{sentence(rng)}</h2>\n")
        for _ in range(3):
            text = " ".join(sentence(rng) for _ in range(4))
            parts.append(f"<p class=\"text\">{text} <a href=\"/more/{rng.randint(1, 999)}\">More</a></p>\n")
        parts.append("</section>\n")
    return "".join(parts) + "</body>\n</html>\n"


def body(rng, size):
    records = []
    while len(json.dumps(records)) < size:
        records.append({
            "id": rng.randint(1, 10**9),
            "name": f"{rng.choice(WORDS)} {rng.choice(WORDS)}".title(),
            "email": f"{rng.choice(WORDS)}.{rng.choice(WORDS)}@example.com",
            "active": rng.random() < 0.8,
            "tags": [rng.choice(WORDS) for _ in range(3)],
            "note": " ".join(sentence(rng) for _ in range(2)),
        })
    return json.dumps({"records": records})


def main():
    out = sys.argv[1]
    rng = random.Random(1)
    with open(f"{out}/page.html", "w") as file:
        file.write(page(rng, 32 * 1024))
    with open(f"{out}/body.json", "w") as file:
        file.write(body(rng, 16 * 1024))


main()
