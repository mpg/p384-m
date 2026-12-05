#!/bin/sh

# Check constant-time behaviour using MemSan and Valgrind.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

# Run each check with the default 64-bit add/sub, and with the 16-bit fallback
# (used on 32-bit platforms without add-with-carry, never by default here).
for ADDSUB in '' '-DP384M_TEST_NO_UINT64_ADDSUB'; do

make clean

# Since Clang 16, MemSan also reports passing poisoned values to functions,
# which is not a problem for constant-time code: only check actual uses.
make CFLAGS_SAN="-DCT_MEMSAN -fsanitize=memory -fno-sanitize-memory-param-retval -g3 -O2 $ADDSUB"
make clean

# valgrind is slow, save some time by using the CPU's mul64
# (this also ensures the trivial definition of u32_mul64 is tested as well)
make CFLAGS_SAN="-D CT_VALGRIND -g3 -O2 -D MUL64_IS_CONSTANT_TIME $ADDSUB" test-closedbox test-openbox
valgrind --track-origins=yes --error-exitcode=1 ./test-closedbox
valgrind --track-origins=yes --error-exitcode=1 ./test-openbox
make clean

done
