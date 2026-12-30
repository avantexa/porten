#!/usr/bin/env python3
"""Writes a night's run into the two READMEs.

usage: readme.py <day>-<commit>.txt

The file is one that the nightly job keeps (.forgejo/benchmark.sh, in
~/porten-bench on the machine that measures), with its `.json` beside it.
Written anew, between the two comments that name this script:

- in README.md, the sentence that says what was measured and the table
  under "Next to nginx, Caddy and HAProxy": CPU µs for a request flat out,
  the median of the rounds, for each kind of traffic that all four proxies
  carry;
- in bench/README.md, the run as it was printed, up to where the night is
  held against the one before. The name of Porten's image is left out: it
  names the registry of whoever measured.

What stands under the table and under the run is written by hand, and says
things of one run: this prints what those sentences rest on, to hold them
against. Nothing renews the READMEs by itself: run this when a release has
changed what a request costs.
"""

import json
import re
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROXIES = ["porten", "nginx", "caddy", "haproxy"]
# The kinds of traffic in the table, as measure.py names them.
ROWS = [
    ("plain", "HTTP/1.1 without TLS"),
    ("h1", "HTTP/1.1 over TLS"),
    ("h2", "HTTP/2"),
    ("h3", "HTTP/3"),
    ("new", "HTTP/2, a new connection and TLS handshake for every request ({rate} a second)"),
    ("page", "HTTP/2, a page of 33 KB compressed with gzip on the way"),
    ("upload", "HTTP/2, an upload of 16 KB"),
    ("ws", "WebSockets over TLS, a message of 128 bytes there and back"),
]
COUNTS = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"]
BEGIN, END = "<!-- bench/readme.py writes from here -->\n", "<!-- to here -->\n"
# The first words of the lines that say what a run measured, without Porten's.
HEAD = ["measured", "porten", "nginx", "caddy", "haproxy", "machine", "processors", "tls"]
# Where the nightly job goes on after the run it printed (.forgejo/benchmark.sh, nightly.py).
TRAILER = r"The benchmark has changed|Porten against the last night|No results of a night before"


def place(path):
    """Where the file has what this script wrote before: what stands before
    it and what stands after."""
    old = path.read_text()
    if old.count(BEGIN) != 1 or old.count(END) != 1 or old.index(END) < old.index(BEGIN):
        sys.exit(f"{path} has no place for this: one line `{BEGIN.strip()}` and one `{END.strip()}` after it")
    return old[: old.index(BEGIN) + len(BEGIN)], old[old.index(END) :]


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        printed = Path(sys.argv[1]).read_text().split("\n")
        results = json.loads(Path(sys.argv[1]).with_suffix(".json").read_text())
    except (OSError, ValueError) as e:
        sys.exit(f"{sys.argv[1]} and its .json are not to be read: {e}")
    if not isinstance(results, list) or not all(isinstance(r, dict) and {"proxy", "kind", "how"} <= r.keys() for r in results):
        sys.exit(f"the .json beside {sys.argv[1]} is not a list of what was measured")

    def line(word):
        found = [l for l in printed if l.startswith(word + " ")]
        if not found:
            sys.exit(f"{sys.argv[1]} has no line that begins with \"{word}\": is it a file the nightly job kept?")
        return found[0][len(word) :].strip()

    commit = printed[0].strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        sys.exit(f"{sys.argv[1]} does not begin with the commit that was measured")
    day = re.match(r"\d{4}-\d\d-\d\d", line("measured"))
    workers = re.search(r", (\d+) workers$", line("porten"))
    versions = [re.search(r"\d+(\.\d+)+", line(proxy)) for proxy in PROXIES[1:]]
    if not day or not workers or not all(versions):
        sys.exit(f"{sys.argv[1]} does not say the day, Porten's workers or a version as a run prints them")
    day, workers, versions = day.group(), int(workers.group(1)), [v.group() for v in versions]

    def middle(proxy, kind, how, what="cpu"):
        rounds = [r[what] for r in results if r["proxy"] == "pb-" + proxy and r["kind"] == kind and r["how"] == how]
        if not rounds:
            sys.exit(f"the results have nothing of {proxy} for {kind}, {how}")
        return statistics.median(rounds)

    # Everything is worked out, and both files are looked at, before either
    # is written: a run that lacks something leaves them as they were.

    # A new connection for every request is measured at a steady rate alone.
    how = lambda kind: "steady" if kind == "new" else "flat"
    # The rate that was asked for stands over its table.
    asked = re.search(r"a new connection for every request.*\n\s+at ([\d,]+) a second", "\n".join(printed))
    if not asked:
        sys.exit(f"{sys.argv[1]} does not say at what rate new connections were made")
    table = ["| Traffic | Porten | nginx | Caddy | HAProxy |", "| --- | ---: | ---: | ---: | ---: |"]
    for kind, title in ROWS:
        title = title.format(rate=asked.group(1))
        table.append(f"| {title} | " + " | ".join(f"{middle(p, kind, how(kind)):,.0f}" for p in PROXIES) + " |")
    count = COUNTS[workers] if workers < len(COUNTS) else str(workers)
    sentence = (
        "Processor time for one request, in microseconds, with each proxy given as many requests as its connections "
        f"carry: on the same machine, under the same load, with {count} workers each and the same work to do. Less is "
        f"better. This is `main` on {day} (`{commit[:7]}`) beside nginx {versions[0]}, Caddy {versions[1]} and "
        f"HAProxy {versions[2]}.\n\n" + "\n".join(table) + "\n\n"
    )

    # The run as printed: from the day it was measured to where the night
    # is held against another, or is said to have none to be held against.
    ends = [i for i, l in enumerate(printed) if re.match(TRAILER, l)]
    run = printed[1 : ends[0] if ends else len(printed)]
    # What was measured stands above the first empty line. Of those lines
    # the ones that a run is known to print are kept, and Porten's is
    # written anew: it names the image, and so the registry of whoever
    # measured, as would a line that this script has not seen yet.
    top = run.index("") if "" in run else len(run)
    ours = f"porten     main at {commit[:7]}, the image CI built of it, {workers} workers"
    head = [ours if l.startswith("porten ") else l for l in run[:top] if l.split(" ")[0] in HEAD]
    run = head + run[top:]
    whole = (
        f"## The run of {day}\n\nOne night's run, as it was printed, for `main` at `{commit[:7]}`. The image is the one "
        "CI built of that commit, so its name is left out.\n\n```\n" + "\n".join(run).strip("\n") + "\n```\n"
    )

    said = [f"written: the run of {day}, {commit[:7]}. What the sentences written by hand rest on:\n"]
    for kind, title in ROWS:
        ours = middle("porten", kind, how(kind))
        others = ", ".join(f"{p} {ours / middle(p, kind, how(kind)) - 1:+.0%}" for p in PROXIES[1:])
        said.append(f"  {kind:7} Porten {ours:7.1f}, against {others}")
    said.append(
        f"  guarded {middle('porten', 'guarded', 'flat'):.1f} flat out, where upload is {middle('porten', 'upload', 'flat'):.1f}"
    )
    said.append("  page    bytes/answer " + ", ".join(f"{p} {middle(p, 'page', 'steady', 'bytes'):,.0f}" for p in PROXIES))
    said.append("  ws      KiB/open " + ", ".join(f"{p} {middle(p, 'ws', 'held', 'kib'):.1f}" for p in PROXIES))
    said.append(f"  tls     {line('tls')}")
    said += [f"  {l}" for l in run if " dropped " in l]
    said.append("\nNow read what stands under the table in README.md and under the run in bench/README.md.")

    main_readme, bench_readme = HERE.parent / "README.md", HERE / "README.md"
    (before, after), (bench_before, bench_after) = place(main_readme), place(bench_readme)
    # What in README.md points at the run does so by its day.
    link = lambda text: re.sub(r"(bench/README\.md#the-run-of-)\d{4}-\d\d-\d\d", rf"\g<1>{day}", text)
    main_readme.write_text(link(before) + sentence + link(after))
    bench_readme.write_text(bench_before + whole + bench_after)
    print("\n".join(said))


if __name__ == "__main__":
    main()
