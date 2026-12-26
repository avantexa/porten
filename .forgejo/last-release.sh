#!/bin/sh
# last-release.sh <dir> : the binary of the last release into <dir>/porten,
# for tests/versions.rs: main's image as it is now (`latest`), which is what
# users run and what this build has to take over from and hand back to. For
# a run on main itself it is the one before, as its image is made after the
# tests.
set -eu
dir=$1

. .forgejo/crane.sh

mkdir -p "$dir"
# --insecure because the registry's certificate is from the lab CA.
crane export --insecure "$IMAGE:latest" - | tar -xf - -C "$dir" usr/local/bin/porten
mv "$dir/usr/local/bin/porten" "$dir/porten"
rm -r "$dir/usr"
# Which commit it is, where the image says (since images name their commit).
revision=$(crane config --insecure "$IMAGE:latest" |
    grep -o '"org.opencontainers.image.revision":"[0-9a-f]*"' | cut -d'"' -f4 || true)
echo "== the last release: ${revision:-an image from before images named their commit}, $(crane digest --insecure "$IMAGE:latest")"
"$dir/porten" --version
