#!/bin/sh

# Check constant-time behaviour using MemSan and Valgrind.
#
# Only the path-covering suite (test-paths.c) is run: these tools check each
# instruction reached with secret data, whatever its value, and in
# constant-time code which instructions are reached depends only on public
# data. So reaching every path once is enough, and coverage.sh checks that
# this suite does.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

# Run each check with the default 64-bit add/sub, and with the 16-bit fallback
# (used on 32-bit platforms without add-with-carry, never by default here).
for ADDSUB in '' '-DP384M_TEST_NO_UINT64_ADDSUB'; do

# The host uses 64-bit multiplication by default. Along with the 16-bit
# add/sub fallback, also check the 16x16-bit multiplications with MemSan
# (but not valgrind, which is very slow with them).
MUL16=''
if [ -n "$ADDSUB" ]; then MUL16='-DP384M_TEST_NO_MUL64'; fi

make clean

# Since Clang 16, MemSan also reports passing poisoned values to functions,
# which is not a problem for constant-time code: only check actual uses.
make CFLAGS_SAN="-DCT_MEMSAN -fsanitize=memory -fno-sanitize-memory-param-retval -g3 -O2 $ADDSUB $MUL16" test-paths
./test-paths
make clean

# valgrind is slow: only check the default 64-bit multiplication
make CFLAGS_SAN="-D CT_VALGRIND -g3 -O2 $ADDSUB" test-paths
valgrind --track-origins=yes --error-exitcode=1 ./test-paths
make clean

done
