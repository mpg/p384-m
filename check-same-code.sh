#!/bin/sh

# Check that two revisions compile to identical machine code.
#
# Usage: ./check-same-code.sh <base-rev> [<rev>]
#
# Builds <base-rev> and <rev> (default: the working tree) in a range of
# configurations, links each one with entry.c (no libc, no startup files), and
# compares the loaded image: the bytes of every allocated section, as well as
# the name, size and address of each section. Symbol names don't appear in the
# image, so renaming functions, variables or macros doesn't affect the result;
# any change to instructions, constants or layout does.
#
# Configurations: the sizes.sh builds (arm-none-eabi-gcc -Os and clang -Oz,
# Cortex-M0/M4/A7, Thumb), which cover both Arm asm versions of
# u32_muladd64(), plus host builds with gcc and clang covering the pure C
# versions, the 16-bit add/sub fallback and the constant-time testing macros.
#
# Exits non-zero if any configuration differs; then prints a diff of the
# disassembly (without addresses or symbol names) as a starting point, and
# keeps the build directory for inspection.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "Usage: $0 <base-rev> [<rev>]" >&2
    exit 2
fi

TOP=$(git rev-parse --show-toplevel)
TMP=$(mktemp -d)

# Extract the library and entry.c from a revision ("" for the working tree)
# into a directory, and record the library's name there. The library was
# renamed from p256-m to p384-m: accept either, so that the rename itself can
# be checked.
extract() {
    mkdir "$2"
    for LIB in p384-m p256-m; do
        if [ -z "$1" ]; then
            [ -e "$TOP/$LIB.c" ] || continue
            (cd "$TOP" && cp $LIB.c $LIB.h entry.c "$2")
        else
            git -C "$TOP" cat-file -e "$1:$LIB.c" 2>/dev/null || continue
            git -C "$TOP" archive --format=tar "$1" -- $LIB.c $LIB.h entry.c |
                tar -x -C "$2"
        fi
        echo $LIB > "$2/LIB"
        return
    done
    echo "$0: no p384-m.c or p256-m.c in ${1:-the working tree}" >&2
    exit 1
}

BASE=$(git -C "$TOP" rev-parse --verify "$1^{commit}")
extract "$BASE" "$TMP/a"
if [ $# -eq 2 ]; then
    NEW=$(git -C "$TOP" rev-parse --verify "$2^{commit}")
    extract "$NEW" "$TMP/b"
else
    NEW='working tree'
    extract '' "$TMP/b"
fi
echo "Comparing $BASE with $NEW"

# Same code generation options as sizes.sh, minus the warnings.
# Prevent GCC from turning loops into calls to memset() and friends,
# see "Code size" in README.md
ARM_COMMON='--std=c99 -fomit-frame-pointer -mthumb -nostdlib'
NO_LDP='-fno-tree-loop-distribute-patterns'
ARM_GCC="arm-none-eabi-gcc -Os $NO_LDP $ARM_COMMON"
ARM_CLANG="clang --target=arm-none-eabi -Oz $ARM_COMMON -fuse-ld=lld"
# clang turns some loops into memcpy()/memset() calls on x86-64 (not on Arm):
# leave them unresolved, this image only needs comparing, not running.
HOST_LD='-static -nostdlib -Wl,--build-id=none -Wl,--unresolved-symbols=ignore-all'
HOST_COMMON="--std=c99 -Os $HOST_LD"
# The test-only macro forcing the 16-bit add/sub fallback has the library's
# prefix: define both spellings, so that the rename can be checked.
NO_ADDSUB64='-DP256M_TEST_NO_UINT64_ADDSUB -DP384M_TEST_NO_UINT64_ADDSUB'
# Revisions from before 64-bit multiplication was the default on the host
# ignore this macro, and use 16x16-bit multiplications anyway.
NO_MUL64='-DP384M_TEST_NO_MUL64'

# name|compiler and flags|tool prefix
CONFIGS="
gcc-m0|$ARM_GCC -mcpu=cortex-m0|arm-none-eabi-
gcc-m4|$ARM_GCC -mcpu=cortex-m4|arm-none-eabi-
gcc-a7|$ARM_GCC -mcpu=cortex-a7|arm-none-eabi-
clang-m0|$ARM_CLANG -mcpu=cortex-m0|arm-none-eabi-
clang-m4|$ARM_CLANG -mcpu=cortex-m4|arm-none-eabi-
clang-a7|$ARM_CLANG -mcpu=cortex-a7|arm-none-eabi-
host-gcc|gcc $NO_LDP $HOST_COMMON|
host-gcc-mul16|gcc $NO_LDP $HOST_COMMON $NO_MUL64|
host-gcc-addsub16|gcc $NO_LDP $HOST_COMMON $NO_ADDSUB64|
host-clang|clang $HOST_COMMON|
host-clang-mul16|clang $HOST_COMMON $NO_MUL64|
host-clang-addsub16|clang $HOST_COMMON $NO_ADDSUB64|
host-clang-ctvalgrind|clang $HOST_COMMON -DCT_VALGRIND|
"

# Build the given tree, write NAME.img (raw image) and NAME.sec (sections).
build() {
    (
        cd "$1"
        LIB=$(cat LIB)  # entry.c defines p256_entry() or p384_entry()
        $CC $LIB.c entry.c -Wl,--entry=${LIB%-m}_entry -o "$NAME.elf"
        "${PFX}objcopy" -O binary "$NAME.elf" "$NAME.img"
        # name, size, VMA, LMA and flags of each section, without file name
        "${PFX}objdump" -h "$NAME.elf" | sed '1,/^Sections:/d' > "$NAME.sec"
    )
}

# Disassembly without addresses, raw bytes or symbol names, for diffs.
disas() {
    "${PFX}objdump" -d --no-addresses --no-show-raw-insn "$1" |
        sed -e 's/<[^>]*>//g' -e 's/\b[0-9a-f]\{4,\}\b/ADDR/g' |
        grep -v 'file format'
}

FAILED=''
NL='
'
OLDIFS=$IFS
IFS=$NL
for LINE in $CONFIGS; do
    IFS='|' read -r NAME CC PFX <<EOF
$LINE
EOF
    IFS=$OLDIFS
    build "$TMP/a"
    build "$TMP/b"
    if cmp -s "$TMP/a/$NAME.img" "$TMP/b/$NAME.img" &&
       cmp -s "$TMP/a/$NAME.sec" "$TMP/b/$NAME.sec"
    then
        echo "PASS: $NAME"
    else
        echo "FAIL: $NAME"
        disas "$TMP/a/$NAME.elf" > "$TMP/a/$NAME.dis"
        disas "$TMP/b/$NAME.elf" > "$TMP/b/$NAME.dis"
        diff -u "$TMP/a/$NAME.sec" "$TMP/b/$NAME.sec" | head -n 40 || true
        diff -u "$TMP/a/$NAME.dis" "$TMP/b/$NAME.dis" | head -n 40 || true
        FAILED="$FAILED $NAME"
    fi
    IFS=$NL
done
IFS=$OLDIFS

if [ -n "$FAILED" ]; then
    echo "FAIL: different code for:$FAILED" >&2
    echo "Build directory kept: $TMP" >&2
    exit 1
fi

rm -rf "$TMP"
echo "PASS: identical code in all configurations"
