#!/bin/sh

# Compute maximum stack usage on selected cores with GCC.
# Exit with a non-zero status if stack usage could not be bounded.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

UNBOUNDED=0
for CPU in m0 m4 a7; do
    echo "*** $CPU ***"
    # Prevent GCC from turning loops into calls to memset() and friends,
    # see "Code size" in README.md
    arm-none-eabi-gcc -c -fdump-rtl-dfinish -fstack-usage \
        -Os -fno-tree-loop-distribute-patterns \
        -fomit-frame-pointer -mthumb -mcpu=cortex-$CPU \
        p256-m.c
    python3 wcs.py | sed -n 's/^..p256-m.c *p256_/p256_/p' > stack.out
    cat stack.out
    if grep -q unbounded stack.out; then
        UNBOUNDED=1
    fi
done

rm stack.out

if [ $UNBOUNDED -ne 0 ]; then
    echo "FAIL: unbounded stack usage (unknown functions called)" >&2
    exit 1
fi
