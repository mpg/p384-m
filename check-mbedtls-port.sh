#!/bin/sh

# Check that commits upstreamed from Mbed TLS are identical to the original.
#
# Usage: ./check-mbedtls-port.sh <path-to-mbedtls-checkout> [<range>]
#
# For each commit in <range> (default: all commits reachable from HEAD) that
# has an "Upstreamed-from: Mbed-TLS/mbedtls commit <sha>" trailer, check:
#
# 1. Same patch: the diff of the upstream commit is identical to the diff of
#    the Mbed TLS commit (restricted to the p256-m directory, with the path
#    prefix removed), ignoring line numbers in hunk headers.
#
# 2. Same delta: the differences between the Mbed TLS copy and this repo
#    (Mbed TLS's local modifications) are the same before and after the
#    commit, ignoring line numbers. That is, the port adds nothing and drops
#    nothing.
#
# This allows someone who trusts the commits in Mbed TLS to transfer that
# trust to their upstream versions, without re-reviewing them.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

MBEDTLS=${1:?usage: $0 <path-to-mbedtls-checkout> [<range>]}
RANGE=${2:-HEAD}
DIR=3rdparty/p256-m/p256-m
FILES="p256-m.c p256-m.h README.md"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Normalize a diff: drop index lines, path prefixes and hunk headers (which
# contain line numbers and a context line that depends on the rest of the file).
normalize() {
    sed -e '/^index /d' \
        -e "s#[ab]/$DIR/#X/#g" \
        -e 's#[ab]/#X/#g' \
        -e 's/^@@ .*/@@/'
}

# Print the difference between two copies of all files, without line numbers.
delta() { # mbedtls-rev upstream-rev
    for f in $FILES; do
        git -C "$MBEDTLS" show "$1:$DIR/$f" > "$TMP/mb"
        git show "$2:$f" > "$TMP/up"
        echo "== $f"
        diff "$TMP/mb" "$TMP/up" | sed 's/^[0-9][0-9,]*[acd][0-9,]*$/@@/' || true
    done
}

FAIL=0
N=0
for c in $(git rev-list --reverse "$RANGE"); do
    MB=$(git log -1 --format=%B "$c" |
         sed -n 's/^Upstreamed-from: Mbed-TLS\/mbedtls commit \([0-9a-f]*\).*/\1/p')
    [ -n "$MB" ] || continue
    N=$((N + 1))
    SUBJ=$(git log -1 --format=%s "$c")

    git -C "$MBEDTLS" diff "$MB~1" "$MB" -- "$DIR" | normalize > "$TMP/mb.patch"
    git diff "$c~1" "$c" | normalize > "$TMP/up.patch"
    if cmp -s "$TMP/mb.patch" "$TMP/up.patch"; then
        echo "PASS same patch: $SUBJ"
    else
        echo "FAIL same patch: $SUBJ"
        diff "$TMP/mb.patch" "$TMP/up.patch" || true
        FAIL=1
    fi

    delta "$MB~1" "$c~1" > "$TMP/before"
    delta "$MB" "$c" > "$TMP/after"
    if cmp -s "$TMP/before" "$TMP/after"; then
        echo "PASS same delta: $SUBJ"
    else
        echo "FAIL same delta: $SUBJ"
        diff "$TMP/before" "$TMP/after" || true
        FAIL=1
    fi
done

echo "Checked $N upstreamed commit(s)."
[ "$N" -gt 0 ] || { echo "FAIL no upstreamed commit found"; exit 1; }
exit $FAIL
