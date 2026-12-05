#!/bin/sh

# Rename p256-m's size-specific internal names to size-neutral ones:
#   u256 -> uN   (BITS-bit integers)
#   u288 -> uNx  (BITS+32-bit integers, Montgomery multiplication helpers)
#   U288 -> UNX
#   m256 -> mN   (BITS-bit modular integers)
# in identifiers and in prose, in every tracked file except this directory.
#
# This is a record of how the commit that added it was made, so that it can
# be checked mechanically: from that commit's parent, running this script
# reproduces the commit (apart from this script itself).
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

cd "$(git rev-parse --show-toplevel)"

# Underscore is a word character, so \b doesn't match inside ecdsa_m256_*.
git grep -lzE '(u256|u288|U288|m256)' -- . ':!port/' |
    xargs -0 sed -i -E \
        -e 's/\becdsa_m256_/ecdsa_mN_/g' \
        -e 's/\bu256(_|\b)/uN\1/g' \
        -e 's/\bu288(_|\b)/uNx\1/g' \
        -e 's/\bU288_/UNX_/g' \
        -e 's/\bm256(_|\b)/mN\1/g'
