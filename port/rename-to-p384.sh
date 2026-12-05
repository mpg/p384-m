#!/bin/sh

# Rename the library from p256-m to p384-m: files, identifiers, macros.
#
# Run from the top of the repository, on a clean tree, at the commit before
# "Rename p256-m to p384-m"; the result is that commit (minus this script).
# Check that the result compiles to the same code with:
#     ./check-same-code.sh HEAD^ HEAD
#
# What changes:
# - files: p256-m.{c,h} -> p384-m.{c,h}, and the symlinks to them in the
#   on-target projects;
# - text: p256-m -> p384-m, P256_ -> P384_, P256M_ -> P384M_, p256_ -> p384_
#   (the public API, the curve's constants, the RNG callback);
# - the first line of the library's and the tests' files: P-256 -> P-384.
#
# What doesn't change:
# - ecc.py and gen-test-data.py's references to it (the p256 curve and its
#   P-256 vectors are still there, by design);
# - README.md and CLAUDE.md, rewritten separately;
# - check-same-code.sh, which accepts both names, and check-mbedtls-port.sh,
#   which compares this repository's history with Mbed TLS's p256-m;
# - this directory (historical scripts).
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

die() { echo "$0: $*" >&2; exit 1; }

[ -f p256-m.c ] && [ -f p256-m.h ] || die "run from the top, before the rename"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "tree not clean"

git mv p256-m.c p384-m.c
git mv p256-m.h p384-m.h
for d in on-target-benchmark on-target-closedbox; do
    for e in c h; do
        [ -L "$d/p256-m.$e" ] || die "$d/p256-m.$e: not a symlink"
        git rm -q "$d/p256-m.$e"
        ln -s "../p384-m.$e" "$d/p384-m.$e"
        git add "$d/p384-m.$e"
    done
done

# Text files to change: everything tracked, except as listed above.
FILES=$(git ls-files | grep -v -x -E \
    'ecc\.py|README\.md|CLAUDE\.md|check-same-code\.sh|check-mbedtls-port\.sh|port/.*|LICENSE|apache-2\.0\.txt|gpl-2\.0\.txt|.*/mbed-os\.lib|.*p384-m\.[ch]')
FILES="$FILES p384-m.c p384-m.h"

# gen-test-data.py imports the p256 curve and p256_tvs from ecc.py: keep
# those (the negative lookahead), and everything else follows the pattern.
perl -pi -e '
    s/p256-m/p384-m/g;
    s/p256-native/p384-native/g;
    s/\bP256_/P384_/g;
    s/P256M_/P384M_/g;          # also in -DP256M_...
    s/\bp256_(?!tvs\b)/p384_/g;
    s/\|p256\)_/|p384)_/g;     # deps.sh: symbol prefixes
' $FILES

# First line of the library's and the tests' files: what they implement.
for f in p384-m.c p384-m.h test-closedbox.c test-openbox.c; do
    perl -pi -e 's/ curve P-256 / curve P-384 / if $. == 2' "$f"
done

# Nothing left to rename.
LEFT=$(grep -n -i -E 'p-?256' $FILES |
       grep -v -E '^gen-test-data\.py:[0-9]+:.*(\bp256, p256_tvs\b|'"'"'P-256'"'"')' ||
       true)
[ -z "$LEFT" ] || die "left to rename:
$LEFT"
