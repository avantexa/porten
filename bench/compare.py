#!/usr/bin/env python3
"""Says how two proxies of one benchmark run stand to each other.

Usage: compare.py <results.json> <the one before> <the one now> [percent]

For every kind of traffic, the CPU time a request cost each of the two, and
how much more or less it costs now. The two were started again for every
round and loaded in turn in it, so each round is a comparison of its own,
of one start of each: the change is the median of the rounds' changes,
which whatever else the machine did in a round does not move.

A kind of traffic that costs over `percent` more (5 unless given), and more
in every single round, is marked, and the program then ends with status 1.
One start of the same proxy differs from the next by a few percent, so
less than that says nothing with three rounds: take ten to see a small
change.
"""
import collections
import json
import statistics
import sys

HOWS = {"steady": "steady", "flat": "flat out"}


def main():
    path, before, now = sys.argv[1:4]
    limit = float(sys.argv[4]) if len(sys.argv) > 4 else 5.0
    runs = collections.defaultdict(list)
    titles = {}
    for run in json.load(open(path)):
        runs[run["kind"], run["how"], run["proxy"]].append(run)
        titles.setdefault((run["kind"], run["how"]), None)
    rounds = max(len(r) for r in runs.values())
    print(f"\nCPU µs for a request, before and now, the median of {rounds} rounds")
    print(f"{'':28} {'before':>8} {'now':>8} {'change':>8}   rounds it cost more")
    marked = []
    for kind, how in titles:
        old, new = runs.get((kind, how, before)), runs.get((kind, how, now))
        if not old or not new or len(old) != len(new):
            continue
        changes = [100 * (n["cpu"] / o["cpu"] - 1) for o, n in zip(old, new)]
        change = statistics.median(changes)
        more = sum(c > 0 for c in changes)
        worse = change > limit and more == len(changes)
        middle = lambda runs: statistics.median(r["cpu"] for r in runs)
        name = f"{kind}, {HOWS.get(how, how)}"
        print(f"{name:28} {middle(old):8.1f} {middle(new):8.1f} {change:+7.1f}%   {more} of {len(changes)}"
              + ("   <-- costs more" if worse else ""))
        if worse:
            marked.append(name)
    if marked:
        print(f"\nOver {limit:g}% more CPU for a request, in every round: {'; '.join(marked)}")
        sys.exit(1)
    print(f"\nNothing costs over {limit:g}% more in every round.")


main()
