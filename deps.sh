#!/bin/sh

# Print dependencies on libc / compiler's runtime, with sizes.
# Exit with a non-zero status if there are any.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

P256_SYM_RE='(u256|u288|m256|point|scalar|ecdsa|p256)_'

FOUND=0
for CPU in m0 m4 a7; do
    printf "\n*** %s ***\n" $CPU
    # Prevent GCC from turning loops into calls to memset() and friends,
    # see "Code size" in README.md
    arm-none-eabi-gcc -Os -fno-tree-loop-distribute-patterns \
        -mthumb -mcpu=cortex-$CPU p256-m.c entry.c \
        --entry=p256_entry -nostartfiles -o linked.elf
    arm-none-eabi-nm --print-size --radix=d linked.elf |
        awk "/^[0-9]{8} [0-9]{8} . / && !/ . $P256_SYM_RE/ \
            "'{print $2, $4; tot += $2} END {print "total: " tot + 0}' |
        tee deps.out
    if [ "$(tail -n1 deps.out)" != "total: 0" ]; then
        FOUND=1
    fi
done

rm linked.elf deps.out

if [ $FOUND -ne 0 ]; then
    echo "FAIL: found dependencies on libc or the compiler's runtime" >&2
    exit 1
fi
