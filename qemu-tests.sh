#!/bin/sh

# Run the test suites on emulated Arm cores, to test the assembly versions of
# u32_muladd64() (and the unrolled uNx_muladd() that comes with UMAAL), which
# the host can't run:
#
# - Cortex-M0 (microbit), M3 (mps2-an385): the asm without DSP;
# - Cortex-M4 (mps2-an386): the asm with UMAAL, bare-metal, Thumb-2;
# - Cortex-A7 (Linux user mode), in Arm and Thumb state: the asm with UMAAL;
#
# each with GCC and Clang, at -Os. The Wycheproof suite is slow under QEMU
# (several minutes per configuration), so it only runs in one configuration
# per asm version (it doesn't fit in the micro:bit's flash anyway). The
# M-profile builds are bare-metal, with newlib's semihosting (rdimon) for
# stdio and the exit status, and qemu-startup.c; the A-profile builds are
# static Linux executables.
#
# Needs: qemu-system-arm and qemu-arm, arm-none-eabi-gcc with newlib,
# arm-linux-gnueabi-gcc, and clang.
#
# Usage: ./qemu-tests.sh [<name-regex>]
# Runs the configurations whose name matches (default: all). Exits non-zero
# if any build or test fails.
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

# Lists of flags in variables are split into words on purpose.
# shellcheck disable=SC2086,SC2046

set -eu

FILTER=${1:-.}
TIMEOUT=900

TOP=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cd "$TOP"
make -s test-data.h test-wycheproof.h

GCC_WARN='-Wall -Wextra -pedantic -Werror'
CLANG_WARN='-Weverything -Werror -Wno-declaration-after-statement -Wno-unsafe-buffer-usage'
COMMON='--std=c99 -Os'

# For bare-metal clang builds: use the GCC toolchain's newlib headers, and its
# ABI (arm-none-eabi-gcc defaults to short enums, clang doesn't).
NEWLIB_INC=$(arm-none-eabi-gcc -print-sysroot 2>/dev/null)/include
[ -d "$NEWLIB_INC" ] || NEWLIB_INC=/usr/lib/arm-none-eabi/include
LINUX_INC=/usr/arm-linux-gnueabi/include

# Linker script for a board: flash (or code RAM) and RAM, origin and length.
ldscript() { # flash-origin flash-length ram-origin ram-length
    cat <<EOF
MEMORY
{
    FLASH (rx)  : ORIGIN = $1, LENGTH = $2
    RAM   (rwx) : ORIGIN = $3, LENGTH = $4
}
SECTIONS
{
    .text : {
        KEEP(*(.vectors))
        *(.text*) *(.rodata*)
        *(.glue_7*) *(.v4_bx) *(.vfp11_veneer)
        KEEP(*(.init)) KEEP(*(.fini))
        *(.eh_frame*)
    } > FLASH
    .ARM.extab : { *(.ARM.extab*) } > FLASH
    .ARM.exidx : { *(.ARM.exidx*) } > FLASH
    .init_array : { KEEP(*(.init_array*)) } > FLASH
    .fini_array : { KEEP(*(.fini_array*)) } > FLASH
    _sidata = LOADADDR(.data);
    .data : ALIGN(4) {
        _sdata = .;
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH
    .bss (NOLOAD) : ALIGN(4) {
        _sbss = .;
        *(.bss*) *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM
    end = .;
    __end__ = .;
    _estack = ORIGIN(RAM) + LENGTH(RAM);
}
EOF
}

# name|compiler|flags|runner
#
# Runners: "user <cpu>" for qemu-arm (Linux user mode), "<machine>
# <flash-origin> <flash-length> <ram-origin> <ram-length>" for
# qemu-system-arm. The micro:bit only has 16 KiB of RAM, which is enough for
# p384-m (less than 1 KiB) and the test programs.
M0='-mcpu=cortex-m0 -mthumb'
M3='-mcpu=cortex-m3 -mthumb'
M4='-mcpu=cortex-m4 -mthumb -mfloat-abi=soft'
A7='-mcpu=cortex-a7 -mfloat-abi=soft'
MICROBIT='microbit 0x00000000 256K 0x20000000 16K'
AN385='mps2-an385 0x00000000 4M 0x20000000 4M'
AN386='mps2-an386 0x00000000 4M 0x20000000 4M'
CONFIGS="
gcc-m0|gcc|$M0|$MICROBIT
clang-m0|clang|$M0|$MICROBIT
gcc-m3|gcc|$M3|$AN385
clang-m3|clang|$M3|$AN385
gcc-m4|gcc|$M4|$AN386
clang-m4|clang|$M4|$AN386
gcc-a7-arm|gcc|$A7 -marm|user cortex-a7
clang-a7-arm|clang|$A7 -marm|user cortex-a7
gcc-a7-thumb|gcc|$A7 -mthumb|user cortex-a7
clang-a7-thumb|clang|$A7 -mthumb|user cortex-a7
"

# Compile one C file to an object: name compiler flags runner src obj
compile() {
    case "$2/$4" in
        gcc/user*)   arm-linux-gnueabi-gcc $COMMON $GCC_WARN $3 -c "$5" -o "$6" ;;
        gcc/*)       arm-none-eabi-gcc $COMMON $GCC_WARN $3 -c "$5" -o "$6" ;;
        clang/user*) clang --target=arm-linux-gnueabi -isystem "$LINUX_INC" \
                         $COMMON $CLANG_WARN $3 -c "$5" -o "$6" ;;
        clang/*)     clang --target=arm-none-eabi -isystem "$NEWLIB_INC" \
                         -fshort-enums $COMMON $CLANG_WARN $3 -c "$5" -o "$6" ;;
    esac
}

# Link objects into an executable (always with GCC, for its C library):
# flags runner output objects...
link() {
    FLAGS=$1 RUNNER=$2 OUT=$3
    shift 3
    case "$RUNNER" in
        user*)
            arm-linux-gnueabi-gcc -static $FLAGS "$@" -o "$OUT" ;;
        *)
            set -- "$@" "$TMP/startup.o"
            ldscript $(echo "$RUNNER" | cut -d' ' -f2-) > "$TMP/board.ld"
            # (librdimon lacks a .note.GNU-stack, which doesn't matter here)
            arm-none-eabi-gcc $FLAGS --specs=rdimon.specs -nostartfiles \
                -Wl,-z,noexecstack -T "$TMP/board.ld" "$@" -o "$OUT" ;;
    esac
}

run() { # runner executable log
    case "$1" in
        user*)
            timeout $TIMEOUT qemu-arm -cpu "${1#user }" "$2" > "$3" 2>&1 ;;
        *)
            timeout $TIMEOUT qemu-system-arm -M "${1%% *}" -nographic \
                -monitor none -serial none \
                -semihosting-config enable=on,target=native \
                -kernel "$2" > "$3" 2>&1 ;;
    esac
}

FAILED=
NB=0
echo "$CONFIGS" | grep . | grep -E "^($FILTER)" > "$TMP/configs" ||
    { echo "no configuration matches '$FILTER'" >&2; exit 1; }
while IFS='|' read -r NAME CC FLAGS RUNNER; do
    NB=$((NB + 1))
    D="$TMP/$NAME"
    mkdir "$D"
    OK=1
    case "$RUNNER" in
        user*) ;;
        *) compile "$NAME" gcc "$FLAGS" "$RUNNER" qemu-startup.c "$TMP/startup.o" ;;
    esac
    compile "$NAME" "$CC" "$FLAGS" "$RUNNER" p384-m.c "$D/lib.o"
    compile "$NAME" "$CC" "$FLAGS" "$RUNNER" test-closedbox.c "$D/closed.o"
    compile "$NAME" "$CC" "$FLAGS" "$RUNNER" test-openbox.c "$D/open.o"
    link "$FLAGS" "$RUNNER" "$D/closed" "$D/closed.o" "$D/lib.o"
    link "$FLAGS" "$RUNNER" "$D/open" "$D/open.o"
    TESTS="closed open"
    case "$NAME" in
        gcc-m3|clang-m4)
            compile "$NAME" "$CC" "$FLAGS" "$RUNNER" test-wycheproof.c "$D/wp.o"
            link "$FLAGS" "$RUNNER" "$D/wp" "$D/wp.o" "$D/lib.o"
            TESTS="$TESTS wp" ;;
    esac
    for T in $TESTS; do
        if run "$RUNNER" "$D/$T" "$D/$T.log"; then
            echo "PASS: $NAME $T"
        else
            echo "FAIL: $NAME $T (exit $?)"
            sed 's/^/    /' "$D/$T.log" | tail -5
            OK=0
        fi
    done
    [ $OK = 1 ] || FAILED="$FAILED $NAME"
done < "$TMP/configs"

if [ -n "$FAILED" ]; then
    echo "FAIL:$FAILED"
    exit 1
fi
echo "PASS: all tests in $NB configurations"
