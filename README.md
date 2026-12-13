p384-m is a minimalistic implementation of ECDH and ECDSA on NIST P-384,
especially suited to 32-bit (and 64-bit) constrained environments. It's
written in standard C, with optional bits of assembly for Arm Cortex-M and
Cortex-A CPUs.

It is a port of [p256-m](https://github.com/mpg/p256-m), which does the same
for P-256: see [Lineage](#lineage).

Its design is guided by the following goals in this order:

1. correctness & security;
2. low code size & RAM usage;
3. runtime performance.

Most cryptographic implementations care more about speed than footprint, and
some might even risk weakening security for more speed. p256-m was written
because I wanted to see what happened when reversing the usual emphasis, and
p384-m keeps the same priorities.

The result is a full implementation of ECDH and ECDSA in **about 3KiB of
code**, using **less than 1KiB of RAM** - in less than 800 LOC.

_Contents of this Readme:_

- [Correctness](#correctness)
- [Security](#security)
- [Code size](#code-size)
- [RAM usage](#ram-usage)
- [Runtime performance](#runtime-performance)
- [Design overview](#design-overview)
- [Lineage](#lineage)
- [Notes about other curves](#notes-about-other-curves)
- [Notes about other platforms](#notes-about-other-platforms)

## Correctness

**API design:**

- The API is minimal: only 4 public functions.
- Each public function fully validates its inputs and returns specific errors.
- The API uses arrays of octets for all input and output.

**Testing:**

- p384-m is validated against multiple test vectors from various RFCs and
  NIST, and against Project Wycheproof's ECDSA and ECDH vectors for P-384.
- In addition, crafted inputs are used for negative testing and to reach
  corner cases.
- Three test suites check correctness: two for closed-box testing (using only
  the public API; one of them runs the Wycheproof vectors), one for open-box
testing (for unit-testing internal functions, and reaching more error cases by
exploiting knowledge of how the RNG is used).
- A fourth one, `test-paths.c`, is a minimal path-covering suite for the
  constant-time checks (see Security below): it uses only the public API, with
a rigged RNG.
- The path-covering suite reaches every function, line and branch, except one
  branch that could only be reached by computing a discrete log on P-384...
`coverage.sh` checks this.
- Testing also uses dynamic analysis: valgrind, ASan, MemSan, UBSan.

**Code quality:**

- The code is standard C99; it builds without warnings with `clang
  -Weverything` and `gcc -Wall -Wextra -pedantic -Wconversion`.
- The code is small and well documented, including internal APIs: with the
  header file, it's less than 800 lines of code, and more lines of comments
than of code.
- However it _has not been reviewed_ independently so far, as this is a
  personal project.

**Short Weierstrass pitfalls:**

Its has been [pointed out](https://safecurves.cr.yp.to/) that the NIST curves,
and indeed all Short Weierstrass curves, have a number of pitfalls including
risk for the implementation to:

- "produce incorrect results for some rare curve points" - this is avoided by
  carefully checking the validity domain of formulas used throughout the code;
- "leak secret data when the input isn't a curve point" - this is avoided by
  validating that points lie on the curve every time a point is deserialized.

## Security

In addition to the above correctness claims, p384-m has the following
properties:

- it has no branch depending (even indirectly) on secret data;
- it has no memory access depending (even indirectly) on secret data.

These properties are checked using valgrind and MemSan with the ideas
behind [ctgrind](https://github.com/agl/ctgrind), see `consttime.sh`. As these
tools check every instruction that is reached with secret data, whatever its
value, they only need to reach every path, which the path-covering suite does.

In addition to avoiding branches and memory accesses depending on secret data,
p384-m also avoids instructions (or library functions) whose execution time
depends on the value of operands on cores of interest. Namely, it never uses
integer division, and for multiplication by default it only uses 16x16->32 bit
and 32x32->32 bit (keeping only the low 32 bits of the product) unsigned
multiplication, except where 32x32->64 bit multiplication is known to be
constant-time: on x86-64 and aarch64 (64-bit Arm), it uses 64-bit
multiplication and addition. (On x86-64, VIA's Nano 2000 series is the one
known exception, according to [BearSSL's
notes](https://www.bearssl.org/ctmul.html).)

On other platforms, if the CPU has a constant-time 32x32->64 bit unsigned
multiplication instruction and the compiler generates constant-time 64-bit
addition (or fuses it into constant-time multiply-and-accumulate), the symbol
`MUL64_IS_CONSTANT_TIME` can be defined by the user at compile-time to take
advantage of these operations in order to improve performance and code size.
Check the generated code for `u32_muladd64()` and any helper it calls before
defining the symbol: there must be no secret-dependent branches or memory
accesses, and the instructions must have operand-independent timing. (On
Cortex-M and Cortex-A cores with GCC or Clang this is not necessary, since
inline assembly is used instead.)

As a result, p384-m should be secure against the following classes of attackers:

1. attackers who can only manipulate the input and observe the output;
2. attackers who can also measure the total computation time of the operation;
3. attackers who can also observe and manipulate micro-architectural features
   such as the cache or branch predictor with arbitrary precision.

However, p384-m makes no attempt to protect against:

4. passive physical attackers who can record traces of physical emissions
   (power, EM, sound) of the CPU while it manipulates secrets;
5. active physical attackers who can also inject faults in the computation.

(Note: p384-m should actually be secure against SPA, by virtue of being fully
constant-flow, but is not expected to resist any other physical attack.)

**Warning:** p384-m requires an externally-provided RNG function. If that
function is not cryptographically secure, then neither is p384-m's key
generation or ECDSA signature generation.

_Note:_ p384-m also follows best practices such as securely erasing secret
data on the stack before returning.

## Code size

Compiled with
[Arm GNU Toolchain 13.2](https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads),
with `-mthumb -Os -fno-tree-loop-distribute-patterns`, here are samples of
code sizes reached on selected cores:

- Cortex-M0: 3228 bytes
- Cortex-M4: 3248 bytes
- Cortex-A7: 3252 bytes

Clang was also tried but tends to generate larger code (by about 12% with
Clang 18). For details, see `sizes.sh`.

**What's included:**

- Full input validation and (de)serialisation of input/outputs to/from bytes.
- Cleaning up secret values from the stack before returning from a function.
- The code has no dependency on libc functions or the toolchain's runtime
  library (such as helpers for long multiply); this can be checked for the
Arm-GCC toolchain with the `deps.sh` script. Note: recent versions of GCC turn
some loops into calls to `memset()`, `memcpy()` or `memmove()`, even with
`-Os`; to avoid that, compile with `-fno-tree-loop-distribute-patterns` (which
the figures above use). Otherwise, those functions need to be provided (as
GCC requires anyway of freestanding environments). Clang does the same at
`-Os`, `-O2` and `-O3` (on Arm, it calls `__aeabi_memcpy()` and similar), but
not at `-Oz` (which `sizes.sh` uses); to avoid it, compile with
`-ffreestanding` or `-fno-builtin`.

**What's excluded:**

- A secure RNG function needs to be provided externally, see
  `p384_generate_random()` in `p384-m.h`.

## RAM usage

p384-m doesn't use any dynamic memory (on the heap), only the stack. Here's
how much stack is used by each of its 4 public functions on selected cores:

| Function                  | Cortex-M0 | Cortex-M4 | Cortex-A7 |
| ------------------------- | --------: | --------: | --------: |
| `p384_gen_keypair`        |       768 |       728 |       728 |
| `p384_ecdh_shared_secret` |       832 |       792 |       792 |
| `p384_ecdsa_sign`         |       832 |       784 |       784 |
| `p384_ecdsa_verify`       |       992 |       944 |       944 |

These figures were obtained with the same toolchain and options as the code
size figures above. For details, see `stack.sh`, `wcs.py` and `libc.msu` (the
above figures assume that the externally-provided RNG function uses at most
384 bytes of stack).

## Runtime performance

p384-m hasn't been benchmarked on embedded targets yet. Here are the timings
of each public function in microseconds, on a 64-bit Intel laptop (i7-6500U at
2.50GHz) running Ubuntu 24.04, compared with p256-m (at the commit p384-m is
based on, with the same benchmark program):

| Operation          | p384-m | p256-m |
| ------------------ | -----: | -----: |
| Key generation     |   2909 |   1086 |
| ECDH shared secret |   2876 |   1101 |
| ECDSA sign         |   3024 |   1168 |
| ECDSA verify       |   6022 |   2387 |
| Sum of those 4     |  14831 |   5742 |

That is, P-384 takes about 2.6 times as long as P-256. These figures are the
median of three runs of `bench.sh`, which uses GCC with `-Os -march=native
-DMUL64_IS_CONSTANT_TIME`.

The sum of these operations corresponds to a TLS handshake using ECDHE-ECDSA
with mutual authentication based on raw public keys or directly-trusted
certificates (otherwise, add one 'verify' for each link in the peer's
certificate chain).

For p256-m's figures on Cortex-M0, Cortex-M4 and Cortex-A7 boards, measured in
2020, and its comparison with [TinyCrypt](https://github.com/intel/tinycrypt),
see [p256-m's README](https://github.com/mpg/p256-m#readme). On those boards,
the optional inline assembly made p256-m roughly 2 times faster on Cortex-M
cores.

For details, see `bench.sh`, `benchmark.c` and `on-target-benchmark/` (the
latter relies on Mbed OS, which has reached end-of-life; it's kept for
reference only).

## Design overview

The implementation is contained in a single file to keep most functions static
and allow for more optimisations. It is organized in multiple layers:

- Fixed-width multi-precision arithmetic
- Fixed-width modular arithmetic
- Operations on curve points
- Operations with scalars
- The public API

**Multi-precision arithmetic.**

Large integers are represented as arrays of `uint32_t` limbs (12 of them;
the size is set by `BITS` near the top of `p384-m.c`). Addition and
subtraction use `uint64_t` intermediates where 64-bit arithmetic is native or
on selected 32-bit architectures with add-with-carry or set-less-than
instructions. On other platforms, they split each limb into 16-bit halves to
avoid variable-time compiler-generated 64-bit arithmetic. When overflow may
occur, functions return a carry flag.

This layer contains optional assembly for Cortex-M and Cortex-A cores, for the
internal `u32_muladd64()` function, as well as two pure C versions of this
function, depending on whether `MUL64_IS_CONSTANT_TIME`.

This layer's API consists of:

- addition, subtraction;
- multiply-and-add, shift by one limb (for Montgomery multiplication);
- conditional assignment, assignment of a small value;
- comparison of two values for equality, comparison to 0 for equality;
- (de)serialization as big-endian arrays of bytes.

**Modular arithmetic.**

All modular operations are done in the Montgomery domain, that is x is
represented by `x * 2^384 mod m`; integers need to be converted to that domain
before computations, and back from it afterwards. Montgomery constants
associated to the curve's p and n are pre-computed and stored in static
structures.

Modular inversion is computed using Fermat's little theorem to get
constant-time behaviour with respect to the value being inverted.

This layer's API consists of:

- the curve's constants p and n (and associated Montgomery constants);
- modular addition, subtraction, multiplication, and inversion;
- assignment of a small value;
- conversion to/from Montgomery domain;
- (de)serialization to/from bytes with integrated range checking and
  Montgomery domain conversion.

**Operations on curve points.**

Curve points are represented using either affine or Jacobian coordinates;
affine coordinates are extended to represent 0 as (0,0). Individual
coordinates are always in the Montgomery domain.

Not all formulas associated with affine or Jacobian coordinates are complete;
great care is taken to document and satisfy each function's pre-conditions.

This layer's API consists of:

- curve constants: b from the equation, the base point's coordinates;
- point validity check (on the curve and not 0);
- Jacobian to affine coordinate conversion;
- point doubling in Jacobian coordinates (complete formulas);
- point addition in mixed affine-Jacobian coordinates (P not in {0, Q, -Q});
- point addition-or-doubling in affine coordinates (leaky version, only used
  for ECDSA verify where all data is public);
- (de)serialization to/from bytes with integrated validity checking

**Scalar operations.**

The crucial function here is scalar multiplication. It uses a signed binary
ladder, which is a variant of the good old double-and-add algorithm where an
addition/subtraction is performed at each step. Again, care is taken to make
sure the pre-conditions for the addition formulas are always satisfied. The
signed binary ladder only works if the scalar is odd; this is ensured by
negating both the scalar (mod n) and the input point if necessary.

This layer's API consists of:

- scalar multiplication
- de-serialization from bytes with integrated range checking
- generation of a scalar and its associated public key

**Public API.**

This layer builds on the others, but unlike them, all inputs and outputs are
byte arrays. Key generation and ECDH shared secret computation are thin
wrappers around internal functions, just taking care of format conversions and
errors. The ECDSA functions have more non-trivial logic.

This layer's API consists of:

- key-pair generation
- ECDH shared secret computation
- ECDSA signature creation
- ECDSA signature verification

**Testing.**

A self-contained, straightforward, pure-Python implementation of P-256 and
P-384, `ecc.py`, helps check intermediate values. Test vectors from various
sources are embedded and used to validate it.

A second Python script, `gen-test-data.py`, uses it to generate additional data
for both positive and negative testing, available from a C header file, that
is then used by the closed-box and open-box test programs. It also checks that
the curve satisfies the assumptions listed in `p384-m.c`, and generates the
curve's constants in `p384-m.c` (`make` checks that they're up to date).

A third one, `gen-wycheproof.py`, converts the
[Wycheproof](https://github.com/C2SP/wycheproof) test vectors for P-384 in
`wycheproof/` (ECDSA with various hashes, ECDH) into a C header for
`test-wycheproof.c`. It hashes the messages, decodes DER signatures and skips
what the API can't express (such as non-DER encodings and compressed points).
`gen-wycheproof.py --check` checks every vector it keeps against `ecc.py`; it
takes a few minutes, so `make` doesn't run it.

p384-m can be compiled with extra instrumentation to mark secret data and
allow either valgrind or MemSan to check that no branch or memory access
depends on it (even indirectly). Macros are defined for this purpose near the
top of the file.

**Tested platforms.**

There are 4 versions of the internal function `u32_muladd64`: two assembly
versions, for Cortex-M/A cores with or without the DSP extension, and two
pure-C versions, depending on whether `MUL64_IS_CONSTANT_TIME`.

Tests are run on the following platforms:

- `make` on x64 tests the pure-C version with `MUL64_IS_CONSTANT_TIME`, the
  default there (with Clang).
- `make fallbacks` on x64 runs the correctness suites with the version without
  `MUL64_IS_CONSTANT_TIME` and with the 16-bit fallback for additions and
subtractions, and `./consttime.sh` checks both pure-C versions (with Clang).
- `./qemu-tests.sh` tests both assembly versions on emulated cores (with GCC
  and Clang): the version without DSP on Cortex-M0 and M3, and the version
with DSP on Cortex-M4 (bare-metal, with QEMU's semihosting) and Cortex-A7 (in
Arm and Thumb state, in Linux user mode). As the Wycheproof suite is slow
under emulation, it only runs on Cortex-M3 (with GCC) and M4 (with Clang).

p256-m also ran its tests on real hardware: with `make` on Arm v7-A (Raspberry
Pi 2), and with `on-target-*box` on boards based on Cortex-M0 and M4 cores.
That hasn't been done with p384-m (and the `on-target-*` projects rely on Mbed
OS, which has reached end-of-life).

In addition:

- `sizes.sh` builds the code for three Arm cores with GCC and Clang.
- `deps.sh` checks for external dependencies with GCC.
- `check-same-code.sh` checks that a change doesn't change the compiled code,
  in 13 configurations covering all 4 versions of `u32_muladd64()` (see
"Lineage" below).

## Lineage

p384-m was ported from [p256-m](https://github.com/mpg/p256-m), starting from
commit e1666b82853b (tagged `p256-m-base` here). Later changes to p256-m are not
included. The port was done in steps that can each be checked with tools,
rather than by re-reviewing the whole code:

1. Express all sizes with `BITS`, `LIMBS` and `BYTES`, and rename u256, u288
   and m256 to uN, uNx and mN. `check-same-code.sh` shows that each of these
commits compiles to the same code as p256-m, and
`port/rename-size-neutral.sh` reproduces the renaming.
2. Document the assumptions the code makes about the curve, have
   `gen-test-data.py` check them, and fix `scalar_mult()` for a case that
can't happen on P-256 but can on P-384 (see "Notes about other curves"
below). This is the only change to the logic of the C code, and it was tested
on P-256 first.
3. Generate the curve's constants from `ecc.py`, add P-384 and its test
   vectors to `ecc.py` (extracted from RFC 5903, RFC 4754, RFC 6979 and NIST
CAVP by the scripts in `port/`), then switch to P-384: that commit only
changes `BITS`, the generated constants, and the buffer sizes in the API.
4. Rename p256-m to p384-m: `port/rename-to-p384.sh` reproduces it, and
   `check-same-code.sh` shows it compiles to the same code.

The history before the port is p256-m's; that's also what
`check-mbedtls-port.sh` checks, for commits ported from Mbed TLS's copy of
p256-m.

## Notes about other curves

It should be clear that minimal code size can only be reached by specializing
the implementation to the curve at hand. Here's a list of things in the
implementation that are specific to the NIST P-384 curve, and how the
implementation could be changed to expand to other curves, layer by layer (see
"Design Overview" above). The assumptions the code makes about the curve are
listed in "Assumptions on the curve" in `p384-m.c`, and `gen-test-data.py`
checks them.

**Fixed-width multi-precision arithmetic:**

- The number of limbs is set at compile time, from `BITS`. For other 384-bit
  curves, nothing to change. For a curve of another size (a multiple of 32
bits), change `BITS`, and extend the unrolled loop in `uNx_muladd()` (which
handles 8 and 12 limbs). For multiple curves of various sizes, add a parameter
to each function specifying the number of limbs; when declaring arrays, always
use the maximum number of limbs.

**Fixed-width modular arithmetic:**

- The values of the curve's constant p and n, and their associated Montgomery
  constants, are hard-coded. For another curve, select it in
`gen-test-data.py` and regenerate them with `python3 gen-test-data.py
--update-code p384-m.c`.
For multiple other curves, define all the constants, and from this layer's API
only keep the functions that already accept a `mod` parameter (that is, remove
convenience functions `mN_xxx_p()`).
- The number of limbs is again set at compile time. See above, but in order to
  support multiple sizes there is no need to add a new parameter to functions
in this layer: the existing `mod` parameter can include the number of limbs as
well.

**Operations on curve points:**

- The values of the curve's constants b (constant term from the equation) and
  gx, gy (coordinates of the base point) are hard-coded. For another curve,
  regenerate them, as above. For multiple curves, define each curve's value and
add a "curve id" parameter to all functions in this layer.
- The value of the curve's constant a is implicitly hard-coded to `-3` by using
  a standard optimisation to save one multiplication in the first step of
`point_double()`. For curves that don't have a == -3, replace that with the
normal computation.
- The fact that b != 0 in the curve equation is used indirectly, to ensure
  that (0, 0) is not a point on the curve and re-use that value to represent
the point 0. As far as I know, all Short Weierstrass curves standardized so
far have b != 0.
- The shape of the curve is assumed to be Short Weierstrass. For other curve
  shapes (Montgomery, (twisted) Edwards), this layer would probably look very
different (both implementation and API).

**Scalar operations:**

- If multiple curves are to be supported, all function in this layer need to
  gain a new "curve id" parameter.
- This layer assumes that the bit size of the curve's order n is the same as
  that of the modulus p. This is true of most curves standardized so far, the
only exception being secp224k1. If that curve were to be supported, the
representation of `n` and scalars would need adapting to allow for an extra
limb.
- The bit size of the curve's order is assumed to be `BITS` in `scalar_mult()`.
  For multiple curves, this should be deduced from the "curve id" parameter.
- The `scalar_mult()` function handles multiplication by +-2 as a special
  case (it always computes it and conditionally assigns it to the result), as
for some values of the curve's order n (those where the second least
significant bit of n - 2 is not set, which is the case of P-384 but not of
P-256) the general case would feed equal points to the addition formulas.
- The shape of the curve is again assumed to be Short Weierstrass. For other curve
  shapes (Montgomery, (twisted) Edwards), this layer would probably have a
very different implementation.

**Public API:**

- For multiple curves, all functions in this layer would need to gain a "curve
  id" parameter and handle variable-sized input/output.
- The shape of the curve is again assumed to be Short Weierstrass. For other curve
  shapes (Montgomery, (twisted) Edwards), the ECDH API would probably look
quite similar (with differences in the size of public keys), but the ECDSA API
wouldn't apply and an EdDSA API would look pretty different.

## Notes about other platforms

While p384-m is standard C99, it is written primarily with constrained 32-bit
(or 64-bit) platforms in mind and makes a few assumptions about the platform:

- The types `uint8_t`, `uint16_t`, `uint32_t` and `uint64_t` exist.
- `int` is at least 32 bits wide (`p384-m.c` checks it at compile time).
- 32-bit unsigned addition and subtraction with carry are constant time.
- 16x16->32-bit and 32x32->32-bit (low half) unsigned multiplications are
  available and constant time (also 32x32->64-bit on x86-64 and aarch64, see
  above).

Constrained 64-bit platforms are part of the target audience too, but p384-m
doesn't take full advantage of them: it works with 32-bit limbs, so where
64-bit addition and subtraction with carry, or even 64x64->128-bit
multiplication, are available, p384-m makes no use of them, though they could
significantly improve performance.

This could be improved by replacing uses of arrays of `uint32_t` with a
defined type throughout the internal APIs, and then on 64-bit platforms define
that type to be an array of `uint64_t` instead, and making the obvious
adaptations in the multi-precision arithmetic layer.

Finally, the optional assembly code (which boosts performance by a factor 2 on
tested Cortex-M CPUs, while slightly reducing code size and stack usage) is
currently only available with compilers that support GCC's extended asm
syntax (which includes GCC and Clang).
