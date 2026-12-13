#!/bin/sh

# Measure code coverage of the path-covering suite (test-paths.c) using
# gcov/lcov, and fail unless it's complete: every function, line and branch,
# except those marked LCOV_EXCL in p384-m.c, as they can't be reached in
# testing.
#
# consttime.sh only runs this suite: this check is what ensures it reaches
# everything. The other suites test correctness with more values, but don't
# reach more code.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

make clean
make CC=gcc CFLAGS='-Werror -Wall -Wextra -O1 -g3 --coverage' test-paths

LCOV_FLAGS="--directory . --rc branch_coverage=1 --no-external"

./test-paths
lcov $LCOV_FLAGS --exclude $PWD/'test-*.c' --capture --output-file paths.info

genhtml --branch-coverage paths.info -o cov-paths

# Leaving outputs for inspection. They're removed by 'make clean'.

# Totals for functions (FN), lines (L) and branches (BR): found (F), hit (H).
awk -F: '
    /^(FN|L|BR)[FH]:/ { n[$1] += $2 }
    END {
        ok = 1
        split("FN L BR", kinds, " ")
        for (i = 1; i <= 3; i++) {
            k = kinds[i]
            printf "%s: %d/%d\n", k, n[k "H"], n[k "F"]
            if (n[k "H"] != n[k "F"]) ok = 0
        }
        if (!ok) {
            print "FAIL: incomplete coverage, see cov-paths/index.html"
            exit 1
        }
        print "PASS: complete coverage"
    }
' paths.info
