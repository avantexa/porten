#!/bin/sh
# What the job of workflows/benchmark.yml does, on the machine that
# measures: bench/run.sh with the image CI built for this commit, unless
# that was done for this very commit already, and then how this Porten
# stands to the last one measured (bench/nightly.py), which is measured
# again after it if the benchmark has changed since. The job fails when a
# kind of traffic costs clearly more than it did.
#
# On Sundays it also measures the image against itself, started twice: what
# a Porten that did not change differs by from one start to the next, which
# is the least a step in the nightly numbers has to exceed to say anything.
#
# What is printed is also kept on the machine, in ~/porten-bench, a file a
# run, and every run's results.json next to it, for the next night to be
# held against.
#
#   BENCH_AGAIN=true  measure even if this commit was measured last
#   BENCH_TWICE=true  measure the image against itself, also on another day
#   BENCH_IMAGE=name  the image without its tag, where it is not the forge's
#                     own for this repository (set on the runner)
set -eu

# The image CI pushed, in the registry of the forge that the job runs for,
# named as the repository is (.forgejo/crane.sh).
# BENCH_IMAGE names another.
IMAGE=${GITHUB_SERVER_URL#*://}
IMAGE=${BENCH_IMAGE:-${IMAGE%/}/$GITHUB_REPOSITORY}
repo=$(cd "$(dirname "$0")/.." && pwd)
kept=${BENCH_KEPT:-$HOME/porten-bench}
now=$GITHUB_SHA
short=$(echo "$now" | cut -c1-7)
mkdir -p "$kept"

# named <what>: where a run of today's for this commit is kept, without
# the ending: <day>-<commit><what>, or with the time if that is taken.
named() {
    named=$kept/$(date -u +%Y-%m-%d)-$short$1
    if [ -e "$named.txt" ]; then
        named=$kept/$(date -u +%Y-%m-%dT%H%MZ)-$short$1
    fi
    echo "$named"
}

# What the benchmark itself is made of: its files, and the settings of
# the workflow that it reads. A change of it moves the numbers without
# Porten having changed.
made_of() {
    {
        cat "$repo"/bench/run.sh "$repo"/bench/measure.py "$repo"/bench/files.py "$repo"/bench/conf/* \
            "$repo"/bench/ws/Cargo.toml "$repo"/bench/ws/Cargo.lock "$repo"/bench/ws/Dockerfile \
            "$repo"/bench/ws/src/*.rs
        echo "${PROXY_CPUS-} ${BACKEND_CPUS-} ${LOAD_CPUS-} ${ROUNDS-} ${SECS-}"
    } | sha256sum | cut -c1-16
}

measure=yes
last=$kept/last
if [ "$(cat "$last" 2>/dev/null)" = "$now" ] && [ "${BENCH_AGAIN:-}" != true ]; then
    echo "$now was measured already, and nothing has been merged since"
    measure=
fi
twice=
if [ "$(date -u +%u)" = 7 ] || [ "${BENCH_TWICE:-}" = true ]; then
    twice=yes
fi
if [ -z "$measure$twice" ]; then
    exit 0
fi
if ! docker pull -q "$IMAGE:$now" >/dev/null 2>&1; then
    echo "there is no image of this commit, $IMAGE:$now: CI builds one for main, if the tests pass"
    exit 1
fi

status=0
if [ -n "$measure" ]; then
    # The last night's results, before tonight's are among them.
    before=$(ls -t "$kept"/*.json 2>/dev/null | grep -v -e '-twice\.json$' -e '-before\.json$' | head -1 || true)
    file=$(named "")
    echo "$now" >"$file.txt"
    IMAGE=$IMAGE:$now "$repo/bench/run.sh" >>"$file.txt"
    cp "$repo/bench/out/results.json" "$file.json"
    made_of >"$file.bench"
    echo "$now" >"$last"
    if [ -n "$before" ] && [ "$(cat "${before%.json}.bench" 2>/dev/null)" != "$(cat "$file.bench")" ]; then
        # The benchmark has changed since that night. Its Porten is
        # measured again, the way tonight's was, and tonight's is held
        # against that: what was merged in between is still looked at.
        was=$(head -1 "${before%.json}.txt" 2>/dev/null || true)
        again=$(named -before)
        before=
        echo "$was, the night before's, measured again: the benchmark has changed since" >"$again.txt"
        if ! docker pull -q "$IMAGE:$was" >/dev/null 2>&1; then
            echo "there is no image of it to be had" >>"$again.txt"
        elif IMAGE=$IMAGE:$was "$repo/bench/run.sh" >>"$again.txt" 2>&1; then
            cp "$repo/bench/out/results.json" "$again.json"
            before=$again.json
        fi
        if [ -n "$before" ]; then
            printf "\nThe benchmark has changed since the night before: that night's Porten, %s, was measured again with it, and is what this one is held against.\n" "$was" >>"$file.txt"
        else
            {
                # Enough for what measure.py gives up with: the line that
                # names the proxy and the kind, then up to 600 characters
                # of what the load generator said.
                printf "\nThe benchmark has changed since the night before, and that night's Porten, %s, could not be measured again: nothing to compare with. The end of %s:\n" "$was" "$again.txt"
                tail -n 25 "$again.txt"
            } >>"$file.txt"
        fi
    elif [ -z "$before" ]; then
        printf '\nNo results of a night before are kept: nothing to compare with.\n' >>"$file.txt"
    fi
    if [ -n "$before" ]; then
        python3 "$repo/bench/nightly.py" "$before" "$file.json" >>"$file.txt" || status=$?
    fi
    cat "$file.txt"
fi

if [ -n "$twice" ]; then
    file=$(named -twice)
    {
        echo "$now, against itself: the same image started twice and measured in turns"
        # Ends as failed when the two differ by over 5% in every round,
        # which is a finding here and not a fault of the commit.
        BASE=$IMAGE:$now IMAGE=$IMAGE:$now "$repo/bench/run.sh" || true
    } >"$file.txt"
    cp "$repo/bench/out/results.json" "$file.json"
    cat "$file.txt"
fi
exit $status
