#!/usr/bin/env python3
"""Says how tonight's Porten stands to the last one measured.

usage: nightly.py <results.json before> <results.json now> [percent]

Both are whole runs of bench/run.sh, nginx in them. For every kind of
traffic: what a request cost Porten before and now, and the same as a share
of what it cost nginx in the same run. nginx does not change from one night
to the next, so the share takes out most of what the machine itself does:
in a week of nights, a request flat out over HTTP/2 cost both of them 8%
more at the end than at the start, and the share stayed within 5%.

What a request cost is the lowest of the night's rounds, not their median,
which is what the tables of the run show. Every round starts the proxies
again (measure.py), so it is also the lowest of as many starts, which
differs less from night to night than one start does: by 2% with five
rounds, where one start differs from the next by 4 to 5%. The machine has
stretches of a
few seconds in which it gives a proxy less: a round that meets one costs a
tenth or a fifth more with nothing else changed, in user time mostly, and
no round ever costs less for it. With three rounds, two that met one made
the median a round that the machine had made dearer, and a night was
marked for a Porten that ran the same instructions as the night before.
The lowest round is one that met none, unless every round did. It does not
see a Porten that is slow in some rounds and not in others. For that, a
line under the comparison counts the rounds flat out that cost over
`percent` more than the lowest of their kind, Porten's beside nginx's:
the machine and the starts make some every night, for both, 15 to 40%
of the rounds in three runs of one Porten, and a Porten that is slow now
and then would have many more of them than nginx, night after night. It
marks nothing.

A kind is marked when Porten costs over `percent` more (8 unless given),
both by itself and as a share of nginx, flat out: at a steady rate a run
differs from the next by as much as that with nothing changed, so those
numbers are shown and not marked. The program then ends with status 1.
A kind that costs as much less is marked too, without that.
"""
import collections
import json
import statistics
import sys

HOWS = {"steady": "steady", "flat": "flat out", "held": "held"}
PORTEN, NGINX = "pb-porten", "pb-nginx"


def rounds(path):
    """The rounds of a run, by kind, way and proxy, in the order measured."""
    runs = collections.defaultdict(list)
    for run in json.load(open(path)):
        runs[run["kind"], run["how"], run["proxy"]].append(run)
    return runs


def measures(runs):
    """Of each kind, way and proxy: the CPU time of the round that cost least,
    and the median of the memory held, which the machine does not move."""
    held = lambda r: statistics.median(x["kib"] for x in r) if "kib" in r[0] else None
    return {key: {"cpu": min(x["cpu"] for x in r), "kib": held(r)} for key, r in runs.items()}


def change(before, now):
    return 100 * (now / before - 1)


def dearer(runs, proxy, limit):
    """How many of a proxy's rounds flat out cost over `limit` percent more
    than the lowest round of their kind, as `3 of 40`."""
    costs = [[r["cpu"] for r in rs] for (_, how, p), rs in runs.items() if how == "flat" and p == proxy]
    return f"{sum(change(min(c), cost) > limit for c in costs for cost in c)} of {sum(map(len, costs))}"


def main():
    before_path, now_path = sys.argv[1:3]
    limit = float(sys.argv[3]) if len(sys.argv) > 3 else 8.0
    tonight_rounds = rounds(now_path)
    before, now = measures(rounds(before_path)), measures(tonight_rounds)
    kinds = list(dict.fromkeys((kind, how) for kind, how, _ in now))
    print(f"\nPorten against the last night measured ({before_path.rsplit('/', 1)[-1]}):"
          " CPU µs for a request in the round that cost least, and that as a share of nginx's in the same run")
    print(f"{'':20} {'before':>8} {'now':>8} {'change':>8} {'share before':>13} {'now':>6} {'change':>8}")
    worse, better, new = [], [], []
    for kind, how in kinds:
        name = f"{kind}, {HOWS.get(how, how)}"
        then, tonight = before.get((kind, how, PORTEN)), now.get((kind, how, PORTEN))
        if tonight is None:
            continue
        if then is None:
            new.append(name)
            continue
        own = change(then["cpu"], tonight["cpu"])
        row = f"{name:20} {then['cpu']:8.1f} {tonight['cpu']:8.1f} {own:+7.1f}%"
        nginx_then, nginx_now = before.get((kind, how, NGINX)), now.get((kind, how, NGINX))
        share = None
        if nginx_then and nginx_now:
            share_then, share_now = then["cpu"] / nginx_then["cpu"], tonight["cpu"] / nginx_now["cpu"]
            share = change(share_then, share_now)
            row += f" {share_then:13.2f} {share_now:6.2f} {share:+7.1f}%"
        if how == "flat" and share is not None:
            if own > limit and share > limit:
                worse.append(name)
                row += "   <-- costs more"
            elif own < -limit and share < -limit:
                better.append(name)
                row += "   <-- costs less"
        print(row)
        if then.get("kib") is not None and tonight.get("kib") is not None:
            print(f"{kind + ', KiB held':20} {then['kib']:8.1f} {tonight['kib']:8.1f}"
                  f" {change(then['kib'], tonight['kib']):+7.1f}%")
    if new:
        print(f"\nNot measured before: {'; '.join(new)}")
    print(f"\nRounds flat out that cost over {limit:g}% more than the lowest of their kind tonight:"
          f" Porten {dearer(tonight_rounds, PORTEN, limit)}, nginx {dearer(tonight_rounds, NGINX, limit)}")
    if better:
        print(f"\nOver {limit:g}% less, by itself and against nginx: {'; '.join(better)}")
    if worse:
        print(f"\nOver {limit:g}% more, by itself and against nginx: {'; '.join(worse)}")
        sys.exit(1)
    print(f"\nNothing flat out costs over {limit:g}% more, by itself and against nginx.")


main()
