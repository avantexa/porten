#!/bin/sh
# cache-keep.sh : leaves in target/ only what the next job can use, for the
# cache step to keep when the job ends. Run last in a job.
#
# What is built of the crates whose sources are in this repository (Porten,
# and those in crates/ and vendor/) is of no use to the next job: a checkout gives their
# files new times, and cargo builds them again. Each job left its build of
# them beside the others', and the cache carried them all on: 421 builds,
# 19 GB of the 22 that took twenty minutes to save (December 2026). What is
# built of the crates from the registry is kept.
set -eu
cd "$(dirname "$0")/.."

# The crates without a source in Cargo.lock: those built from here.
crates=$(awk '
    /^\[\[package\]\]/ { if (name != "" && !source) print name; name = ""; source = 0 }
    /^name = / { name = $3 }
    /^source = / { source = 1 }
    END { if (name != "" && !source) print name }
' Cargo.lock | tr -d '"')

for crate in $crates; do
    # Where cargo builds a crate, target/<profile>/build/<crate>/<hash>/,
    # for each profile and target directory...
    find target -type d -path "*/build/$crate" -prune -exec rm -rf {} +
    # ... and what it copies out of there, next to the build directory.
    find target -type f \( -name "$crate" -o -name "$crate.d" \) -delete
done
# The examples, each a build of Porten (examples/), copied out likewise.
find target -type d -name examples ! -path "*/build/*" -prune -exec rm -rf {} +

kept=$(du -sm target | cut -f1)
echo "kept for the next job: $kept MB of build output, without $(echo $crates)"
# The registry's crates take one to two GB. More, and something of no use
# is kept again: a cargo that builds elsewhere, which the lines above do not
# know of.
if [ "$kept" -gt 4000 ]; then
    echo "::warning::the cache keeps $kept MB of build output: see .forgejo/cache-keep.sh"
fi
