# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

p384-m: minimal ECDH/ECDSA on NIST P-384 for constrained 32-bit targets, in one C99 file (`p384-m.c` + `p384-m.h`). It's a port of p256-m (P-256), from p256-m's commit tagged `p256-m-base`; the history before that is p256-m's, and the README's "Lineage" section says how the port was done. Priorities, in order: **correctness & security, then code size & RAM, then speed**. A change that adds code size or stack for a small speedup usually goes against the project's goals; check `sizes.sh`/`stack.sh` before and after a change. The README quotes code size, stack and LOC figures (LOC: `cloc p384-m.c p384-m.h`); keep them in sync when they change.

## Commands

- `make`: builds and runs both test suites on the host (clang, `-Weverything -Werror`, ASan+UBSan). Regenerates `test-data.h` from `gen-test-data.py` + `ecc.py` when needed, after checking that the curve's constants in `p384-m.c` are the ones the generator produces.
- `make all`: tests, then `sizes.sh` (code size, arm-none-eabi-gcc and clang for M0/M4/A7) and `stack.sh` (worst-case stack via `wcs.py`; fails if any function's stack is unbounded). This is the main development target. Needs the arm-none-eabi toolchain. The GCC builds in `sizes.sh`, `stack.sh` and `deps.sh` use `-fno-tree-loop-distribute-patterns`, because recent GCC otherwise turns simple loops into `memset`/`memcpy`/`memmove` calls (this is documented in the README for users).
- `make clean`: removes generated files.
- `./consttime.sh`: constant-time checks at -O2 (MemSan with `-DCT_MEMSAN -fno-sanitize-memory-param-retval`; valgrind with `-DCT_VALGRIND`), each run both with the default 64-bit add/sub and with the 16-bit fallback (`-DP384M_TEST_NO_UINT64_ADDSUB`). The MemSan run with the fallback also forces the 16x16 multiplications (`-DP384M_TEST_NO_MUL64`); valgrind only checks the 64-bit multiplication, the host's default, as it's very slow with 16x16. This also covers the fallbacks, which plain `make` doesn't test.
- `./qemu-tests.sh [<name-regex>]`: both test suites on emulated Arm cores, the only runtime test of the asm variants of `u32_muladd64()` (and of the unrolled `uNx_muladd()` with UMAAL): Cortex-M0 (microbit) and M3 (mps2-an385) for the asm without DSP, M4 (mps2-an386) and A7 (Linux user mode, Arm and Thumb state) for UMAAL; GCC and Clang, -Os; about 2 minutes. The M-profile builds are bare-metal with newlib semihosting and `qemu-startup.c`. Needs qemu-system-arm, qemu-arm, arm-none-eabi-gcc with newlib, arm-linux-gnueabi-gcc and clang. Run it after any change to the asm or to `uNx_muladd()`.
- `./coverage.sh`: gcov/lcov branch coverage, written to `cov-closed/` and `cov-open/`.
- `./check-same-code.sh <base-rev> [<rev>]`: checks that `<rev>` (default: the working tree) compiles to exactly the same linked image as `<base-rev>`, ignoring symbol names, in 13 configurations: the `sizes.sh` Arm builds, plus host gcc/clang builds of the pure-C `u32_muladd64()` variants, the 16-bit add/sub fallback and `CT_VALGRIND`. Use it to prove that a refactoring or rename commit doesn't change the code: compare with the commit's parent (`./check-same-code.sh HEAD^ HEAD`), not with `p256-m-base`, as the port changed the code. It accepts revisions from before and after the p256-m → p384-m rename. Needs the arm-none-eabi toolchain and lld.
- `./deps.sh`: checks for dependencies on libc or the toolchain runtime; there should be none, and it exits non-zero otherwise.
- `./bench.sh`, `prof-{g,gpt,vg}.sh`: on-host benchmark and profiling.
- `python3 ecc.py`: self-test of the Python reference implementation (P-256 and P-384) against RFC/NIST vectors.
- `python3 gen-test-data.py --check-code p384-m.c` / `--update-code p384-m.c`: check or regenerate the curve's constants in `p384-m.c` (p, n and their Montgomery constants, b, G), after checking the curve against the assumptions documented in `p384-m.c`. The curve is selected by one line near the top of `gen-test-data.py`.
- `.github/workflows/ci.yml`: GitHub Actions CI, 4 parallel jobs on `ubuntu-24.04` (the same Ubuntu release as the README's figures): `make all` + `deps.sh` + gcc `-pedantic` + `python3 ecc.py`; `consttime.sh`; `qemu-tests.sh`; `coverage.sh` (uploaded as an artifact). Each job installs its packages with `--no-install-recommends`: when a script needs a new tool, add its package there. Actions are pinned by commit SHA. To dry-run a job, run its `run:` steps (without `sudo`) in a clean `ubuntu:24.04` container.
- No single-test selector: each suite is one binary whose `main()` calls the `RUN(...)` assertions in order. To narrow it down, comment out calls in `main()`, or run `make clean && make CFLAGS_SAN='-fsanitize=address -fsanitize=undefined -DTEST_VERBOSE'` to print each test name.

## Architecture

- `p384-m.c` is layered, bottom to top: uN/uNx multi-precision (`LIMBS` = 12 x `uint32_t` limbs; `BITS`, `LIMBS`, `BYTES` near the top set all sizes) → mN modular arithmetic (always in the Montgomery domain, with `p` and `n` constants precomputed) → point ops (affine with (0,0) as infinity, plus Jacobian; formulas aren't complete, so preconditions are documented per function and must be respected) → scalar ops (signed binary ladder, which needs an odd scalar) → 4 public functions taking byte arrays. Most things are `static`, by design.
- `u32_muladd64()` is the hot primitive, with 4 variants chosen by the preprocessor: Arm asm with UMAAL (`__ARM_FEATURE_DSP`), Arm asm without DSP (M0/M3/M23), pure C 16x16 multiplications (default), and pure C 64-bit `*` (`MUL64_IS_CONSTANT_TIME`, defined by default on an allow-list of 64-bit architectures, x86-64 and aarch64, so the host takes that path; `-DP384M_TEST_NO_MUL64` forces 16x16 for testing). `MULADD64_SMALL` controls whether `uNx_muladd()` is unrolled (the unrolled version handles 8 or 12 limbs).
- All carry propagation goes through `u32_addc()`/`u32_subc()`. They use 64-bit add/sub only where it's known to compile to branch-free code (`P384M_USE_UINT64_ADDSUB`: native 64-bit, or an allow-list of architectures with add-with-carry or set-less-than), and 16-bit operations otherwise. The host always takes the 64-bit path; `-DP384M_TEST_NO_UINT64_ADDSUB` forces the fallback for testing.
- Commits ported from the Mbed TLS copy of p256-m carry an `Upstreamed-from: Mbed-TLS/mbedtls commit <sha>` trailer and must stay identical to the original; `./check-mbedtls-port.sh ../mbedtls` checks that. They're all in the history inherited from p256-m (the script still uses p256-m's file names).
- `port/`: the scripts that did or checked the port (`rename-size-neutral.sh`, `rename-to-p384.sh`, and the fetching and extraction of the P-384 test vectors). Each one documents which commit it reproduces; they're kept as evidence, not meant to be run again.
- Tests:
  - `test-closedbox.c` uses only the public API (links `p384-native.o`).
  - `test-openbox.c` does `#include "p384-m.c"` so it can unit-test static functions, and uses a rigged RNG to reach error paths.
  - Both use `test-data.h`, generated by `gen-test-data.py` from `ecc.py` (the pure-Python reference). Edit the generator, not the header. `ecc.py` also keeps P-256 and its vectors, used to check the P-384 extraction scripts.
- `on-target-*/`: Mbed OS projects for boards. Their `p384-m.c`/`.h` are symlinks to the top-level files. Legacy: Mbed OS is end-of-life, so they're kept for reference only and can't be built here; they were never run with p384-m (`qemu-tests.sh` covers the same cores, emulated). p256-m's on-target figures (2020) are in p256-m's README, not here.

## Invariants to preserve

- No branches and no memory accesses that depend on secret data, even indirectly. No division, and no variable-time multiplication: by default only 16x16→32, unless asm or `MUL64_IS_CONSTANT_TIME` is in use (the latter by default only on the allow-list). Mark secrets with the CT macros near the top of `p384-m.c` so `consttime.sh` checks them.
- Every public function fully validates its inputs, and every point that gets deserialized is checked to be on the curve.
- Secrets are zeroized on the stack before returning. No heap, no libc or runtime-library calls.
- The code must build warning-free with `clang -Weverything` (minus `-Wno-declaration-after-statement -Wno-unsafe-buffer-usage`) and `gcc -Wall -Wextra -pedantic`, as C99.
- Comments are dense, and internal functions document their in/out ranges and preconditions. Keep that style.
