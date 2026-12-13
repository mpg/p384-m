/*
 * Implementation of curve P-384 (ECDH and ECDSA)
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "p384-m.h"

#include <limits.h>

/*
 * p384-m is written for platforms where int is at least 32 bits wide, and
 * hasn't been reviewed for narrower ones: there, integer promotions and
 * conversions to int behave differently (a uint32_t converted to int loses
 * its upper bits, for example). Refuse to build rather than risk it.
 */
#if INT_MAX < 0x7fffffff
#error "p384-m requires int to be at least 32 bits wide"
#endif

/*
 * Zeroize memory - this should not be optimized away
 */
static void zeroize(void *d, size_t n)
{
    volatile char *p = d;
    while( n-- )
        *p++ = 0;
}

/*
 * Helpers to test constant-time behaviour with valgrind or MemSan.
 *
 * CT_POISON() is used for secret data. It marks the memory area as
 * uninitialised, so that any branch or pointer dereference that depends on it
 * (even indirectly) triggers a warning.
 * CT_UNPOISON() is used for public data; it marks the area as initialised.
 *
 * These are macros in order to avoid interfering with origin tracking.
 */
#if defined(CT_MEMSAN)

#include <sanitizer/msan_interface.h>
#define CT_POISON   __msan_allocated_memory
// void __msan_allocated_memory(const volatile void* data, size_t size);
#define CT_UNPOISON __msan_unpoison
// void __msan_unpoison(const volatile void *a, size_t size);

#elif defined(CT_VALGRIND)

#include <valgrind/memcheck.h>
#define CT_POISON   VALGRIND_MAKE_MEM_UNDEFINED
// VALGRIND_MAKE_MEM_UNDEFINED(_qzz_addr,_qzz_len)
#define CT_UNPOISON VALGRIND_MAKE_MEM_DEFINED
// VALGRIND_MAKE_MEM_DEFINED(_qzz_addr,_qzz_len)

#else
#define CT_POISON(p, sz)
#define CT_UNPOISON(p, sz)
#endif

/**********************************************************************
 *
 * Operations on fixed-width unsigned integers
 *
 * Represented using 32-bit limbs, least significant limb first.
 * That is: x = x[0] + 2^32 x[1] + ... + 2^(BITS-32) x[LIMBS-1].
 *
 **********************************************************************/

/*
 * Size of the integers: the bit length of the curve's p and n, as a number of
 * bits, bytes and 32-bit limbs. It must be a multiple of 32.
 * LIMBS_EXT is one more limb, for intermediate values in Montgomery
 * multiplication.
 */
#define BITS        384
#define BYTES       (BITS / 8)
#define LIMBS       (BITS / 32)
#define LIMBS_EXT   (LIMBS + 1)

/*
 * BITS-bit set to 32-bit value
 *
 * in: x in [0, 2^32)
 * out: z = x
 */
static void uN_set32(uint32_t z[LIMBS], uint32_t x)
{
    z[0] = x;
    for (unsigned i = 1; i < LIMBS; i++) {
        z[i] = 0;
    }
}

/* Use 64-bit add/sub where it is native.
 *
 * Native add/sub is constant-time on all current architectures.
 *
 * The SIZE_MAX check is generic but misses 64-bit architectures with ILP32
 * ABIs, so complement it with a list of known 64-bit architectures.
 */
#if SIZE_MAX > UINT32_MAX || \
    defined(__x86_64__) || defined(_M_X64) || \
    defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC) || \
    defined(__powerpc64__) || defined(__ppc64__) || \
    defined(__mips64) || \
    (defined(__riscv_xlen) && __riscv_xlen == 64)
#define P384M_USE_UINT64_ADDSUB
#endif

/* Use 64-bit add/sub when the CPU has an add-with-carry instruction.
 *
 * Using this instruction is the obvious and efficient way for the compiler to
 * implement 64-bit add/sub on top of 32-bit operations, and results in
 * constant-time code.
 *
 * Use an allow-list of architectures known to have such instructions.
 */
#if defined(__arm__) || defined(_M_ARM) || \
    defined(__i386__) || defined(_M_IX86) || \
    defined(__powerpc__) || \
    defined(__ppc__) || defined(__PPC__) || defined(_ARCH_PPC) || \
    defined(__m68k__) || defined(__mc68000__) || \
    defined(__RX__) || defined(__RX) || defined(__sh__) || \
    defined(__arc__) || defined(__tricore__) || defined(__CTC__) || \
    defined(__MICROBLAZE__)
#define P384M_USE_UINT64_ADDSUB
#endif

/* Use 64-bit add/sub when the CPU has a "set less than" instruction.
 *
 * Using this instruction is more performant than a branch, so the compiler is
 * likely to use it to implement 64-bit add/sub on top of 32-bit operations,
 * resulting in constant-time code.
 *
 * Use an allow-list of architectures known to have such instructions.
 */
#if defined(__riscv) || defined(__mips__)
#define P384M_USE_UINT64_ADDSUB
#endif

/* For testing only: force the 16-bit fallback in u32_addc() and u32_subc(),
 * so that it can be tested on hosts that would otherwise use 64-bit add/sub. */
#if defined(P384M_TEST_NO_UINT64_ADDSUB) && defined(P384M_USE_UINT64_ADDSUB)
#undef P384M_USE_UINT64_ADDSUB
#endif

/*
 * 32-bit addition with carry
 *
 * in: x, y in [0, 2^32)
 *     carry in [0, 1]
 * out: z = (x + y + carry) mod 2^32
 * ret: c = (x + y + carry) div 2^32
 * That is, z + c * 2^32 = x + y + carry (and c is either 0 or 1)
 */
static uint32_t u32_addc(uint32_t x, uint32_t y, uint32_t *z, uint32_t carry)
{
#if defined(P384M_USE_UINT64_ADDSUB)
    uint64_t sum = (uint64_t) carry + x + y;
    *z = (uint32_t) sum;
    return (uint32_t) (sum >> 32);
#else
    /* 32-bit platform where the compiler is unlikely to generate constant-time
     * code for 64-bit addition: use 16-bit operations instead. */
    uint32_t lo = (x & 0xffff) + (y & 0xffff) + carry;
    uint32_t hi = (x >> 16) + (y >> 16) + (lo >> 16);
    *z = (lo & 0xffff) | ((hi & 0xffff) << 16);
    return (hi >> 16);
#endif
}

/*
 * BITS-bit addition
 *
 * in: x, y in [0, 2^BITS)
 * out: z = (x + y) mod 2^BITS
 * ret: c = (x + y) div 2^BITS
 * That is, z + c * 2^BITS = x + y (and c is either 0 or 1)
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static uint32_t uN_add(uint32_t z[LIMBS],
                       const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    uint32_t carry = 0;

    for (unsigned i = 0; i < LIMBS; i++) {
        carry = u32_addc(x[i], y[i], &z[i], carry);
    }

    return carry;
}

/*
 * 32-bit subtraction with borrow
 *
 * in: x, y in [0, 2^32)
 *     borrow in [0, 1]
 * out: z = (x - y - borrow) mod 2^32
 * ret: c = 0 if x >= y + borrow, 1 otherwise
 * That is, z = c * 2^32 + x - y - borrow
 */
static uint32_t u32_subc(uint32_t x, uint32_t y, uint32_t *z, uint32_t borrow)
{
#if defined(P384M_USE_UINT64_ADDSUB)
    uint64_t diff = (uint64_t) x - y - borrow;
    *z = (uint32_t) diff;
    return -(uint32_t) (diff >> 32);
#else
    /* 32-bit platform where the compiler is unlikely to generate constant-time
     * code for 64-bit subtraction: use 16-bit operations instead. */
    uint32_t lo = (x & 0xffff) - (y & 0xffff) - borrow;
    uint32_t hi = (x >> 16) - (y >> 16) - (lo >> 31);
    *z = (lo & 0xffff) | ((hi & 0xffff) << 16);
    return hi >> 31;
#endif
}

/*
 * BITS-bit subtraction
 *
 * in: x, y in [0, 2^BITS)
 * out: z = (x - y) mod 2^BITS
 * ret: c = 0 if x >= y, 1 otherwise
 * That is, z = c * 2^BITS + x - y
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static uint32_t uN_sub(uint32_t z[LIMBS],
                       const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    uint32_t borrow = 0;

    for (unsigned i = 0; i < LIMBS; i++) {
        borrow = u32_subc(x[i], y[i], &z[i], borrow);
    }

    return borrow;
}

/*
 * BITS-bit conditional assignment
 *
 * in: x in [0, 2^BITS)
 *     c in [0, 1]
 * out: z = x if c == 1, z unchanged otherwise
 *
 * Note: as a memory area, z must either be equal to x, or not overlap.
 */
static void uN_cmov(uint32_t z[LIMBS], const uint32_t x[LIMBS], uint32_t c)
{
    const uint32_t x_mask = -c;
    for (unsigned i = 0; i < LIMBS; i++) {
        z[i] = (z[i] & ~x_mask) | (x[i] & x_mask);
    }
}

/*
 * BITS-bit compare for equality
 *
 * in: x in [0, 2^BITS)
 *     y in [0, 2^BITS)
 * ret: 0 if x == y, unspecified non-zero otherwise
 */
static uint32_t uN_diff(const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    uint32_t diff = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        diff |= x[i] ^ y[i];
    }
    return diff;
}

/*
 * BITS-bit compare to zero
 *
 * in: x in [0, 2^BITS)
 * ret: 0 if x == 0, unspecified non-zero otherwise
 */
static uint32_t uN_diff0(const uint32_t x[LIMBS])
{
    uint32_t diff = 0;
    for (unsigned i = 0; i < LIMBS; i++) {
        diff |= x[i];
    }
    return diff;
}

/*
 * Use 64-bit multiplication where it is known to be constant-time.
 *
 * Users can define MUL64_IS_CONSTANT_TIME themselves (see the README).
 * Otherwise, define it on 64-bit architectures where 64-bit addition is native
 * and 32 x 32 -> 64-bit multiplication is known to be constant-time:
 * - x86-64: on all Intel and AMD cores, but not on VIA's Nano 2000 series,
 *   according to https://www.bearssl.org/ctmul.html (2017);
 * - aarch64: no known exception (Armv8.4's DIT, when enabled, guarantees it).
 */
#if !defined(MUL64_IS_CONSTANT_TIME) && \
    (defined(__x86_64__) || defined(_M_X64) || \
     defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC))
#define MUL64_IS_CONSTANT_TIME
#endif

/* For testing only: force the 16 x 16 -> 32-bit multiplications in
 * u32_muladd64(), so that they can be tested on hosts that would otherwise use
 * 64-bit multiplication. */
#if defined(P384M_TEST_NO_MUL64) && defined(MUL64_IS_CONSTANT_TIME)
#undef MUL64_IS_CONSTANT_TIME
#endif

/*
 * 32 x 32 -> 64-bit multiply-and-accumulate
 *
 * in: x, y, z, t in [0, 2^32)
 * ret: x * y + z + t in [0, 2^64)
 *
 * Note: this computation cannot overflow.
 *
 * Note: this function has two pure-C implementations (depending on whether
 * MUL64_IS_CONSTANT_TIME), and possibly optimised asm implementations.
 * Start with the potential asm definitions, and use the C definition only if
 * we have no asm for the current toolchain & CPU.
 */
static uint64_t u32_muladd64(uint32_t x, uint32_t y, uint32_t z, uint32_t t);

/* This macro is used to mark whether an asm implementation is found */
#undef MULADD64_ASM
/* This macro is used to mark whether the implementation has a small
 * code size (ie, it can be inlined even in an unrolled loop) */
#undef MULADD64_SMALL

/*
 * Currently assembly optimisations are only supported with GCC/Clang for
 * Arm's Cortex-A and Cortex-M lines of CPUs, which start with the v6-M and
 * v7-M architectures. __ARM_ARCH_PROFILE is not defined for v6 and earlier.
 * Thumb and 32-bit assembly is supported; aarch64 is not supported.
 */
#if defined(__GNUC__) &&\
    defined(__ARM_ARCH) && __ARM_ARCH >= 6 && defined(__ARM_ARCH_PROFILE) && \
    ( __ARM_ARCH_PROFILE == 77 || __ARM_ARCH_PROFILE == 65 ) /* 'M' or 'A' */ && \
    !defined(__aarch64__)

/*
 * This set of CPUs is conveniently partitioned as follows:
 *
 * 1. Cores that have the DSP extension, which includes a 1-cycle UMAAL
 *    instruction: M4, M7, M33, all A-class cores.
 * 2. Cores that don't have the DSP extension, and also lack a constant-time
 *    64-bit multiplication instruction:
 *    - M0, M0+, M23: 32-bit multiplication only;
 *    - M3: 64-bit multiplication is not constant-time.
 */
#if defined(__ARM_FEATURE_DSP)

static uint64_t u32_muladd64(uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    __asm__(
        /* UMAAL <RdLo>, <RdHi>, <Rn>, <Rm> */
        "umaal   %[z], %[t], %[x], %[y]"
        : [z] "+l" (z), [t] "+l" (t)
        : [x] "l" (x), [y] "l" (y)
    );
    return ((uint64_t) t << 32) | z;
}
#define MULADD64_ASM
#define MULADD64_SMALL

#else /* __ARM_FEATURE_DSP */

/*
 * This implementation only uses 16x16->32 bit multiplication.
 *
 * It decomposes the multiplicands as:
 *      x = xh:xl = 2^16 * xh + xl
 *      y = yh:yl = 2^16 * yh + yl
 * and computes their product as:
 *      x*y = xl*yl + 2**16 (xh*yl + xl*yh) + 2**32 xh*yh
 * then adds z and t to the result.
 */
static uint64_t u32_muladd64(uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    /* First compute x*y, using 3 temporary registers */
    uint32_t tmp1, tmp2, tmp3;
    __asm__(
        ".syntax unified\n\t"
        /* start by splitting the inputs into halves */
        "lsrs    %[u], %[x], #16\n\t"
        "lsrs    %[v], %[y], #16\n\t"
        "uxth    %[x], %[x]\n\t"
        "uxth    %[y], %[y]\n\t"
        /* now we have %[x], %[y], %[u], %[v] = xl, yl, xh, yh */
        /* let's compute the 4 products we can form with those */
        "movs    %[w], %[v]\n\t"
        "muls    %[w], %[u]\n\t"
        "muls    %[v], %[x]\n\t"
        "muls    %[x], %[y]\n\t"
        "muls    %[y], %[u]\n\t"
        /* now we have %[x], %[y], %[v], %[w] = xl*yl, xh*yl, xl*yh, xh*yh */
        /* let's split and add the first middle product */
        "lsls    %[u], %[y], #16\n\t"
        "lsrs    %[y], %[y], #16\n\t"
        "adds    %[x], %[u]\n\t"
        "adcs    %[y], %[w]\n\t"
        /* let's finish with the second middle product */
        "lsls    %[u], %[v], #16\n\t"
        "lsrs    %[v], %[v], #16\n\t"
        "adds    %[x], %[u]\n\t"
        "adcs    %[y], %[v]\n\t"
        : [x] "+l" (x), [y] "+l" (y),
          [u] "=&l" (tmp1), [v] "=&l" (tmp2), [w] "=&l" (tmp3)
        : /* no read-only inputs */
        : "cc"
    );
    (void) tmp1;
    (void) tmp2;
    (void) tmp3;

    /* Add z and t, using one temporary register */
    __asm__(
        ".syntax unified\n\t"
        "movs    %[u], #0\n\t"
        "adds    %[x], %[z]\n\t"
        "adcs    %[y], %[u]\n\t"
        "adds    %[x], %[t]\n\t"
        "adcs    %[y], %[u]\n\t"
        : [x] "+l" (x), [y] "+l" (y), [u] "=&l" (tmp1)
        : [z] "l" (z), [t] "l" (t)
        : "cc"
    );
    (void) tmp1;

    return ((uint64_t) y << 32) | x;
}
#define MULADD64_ASM

#endif /* __ARM_FEATURE_DSP */

#endif /* GCC/Clang with Cortex-M/A CPU */

#if !defined(MULADD64_ASM)
#if defined(MUL64_IS_CONSTANT_TIME)
/* This path requires constant-time generated code for the full expression,
 * including any compiler-generated helper functions. The additions may be
 * fused into a constant-time multiply-and-accumulate instruction. */
static uint64_t u32_muladd64(uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    return (uint64_t) x * y + z + t;
}
#define MULADD64_SMALL
#else
static uint64_t u32_muladd64(uint32_t x, uint32_t y, uint32_t z, uint32_t t)
{
    /* x = xl + 2**16 xh, y = yl + 2**16 yh */
    const uint16_t xl = (uint16_t) x;
    const uint16_t yl = (uint16_t) y;
    const uint16_t xh = (uint16_t)(x >> 16);
    const uint16_t yh = (uint16_t)(y >> 16);

    /* x*y = xl*yl + 2**16 (xh*yl + xl*yh) + 2**32 xh*yh
     *     = lo    + 2**16 (m1    + m2   ) + 2**32 hi    */
    const uint32_t lo = (uint32_t) xl * yl;
    const uint32_t m1 = (uint32_t) xh * yl;
    const uint32_t m2 = (uint32_t) xl * yh;
    const uint32_t hi = (uint32_t) xh * yh;

    /* Use an accumulator starting with lo + 2**32 hi,
     * and gradually add the two middle products, then z and t.
     * x*y+z+t < 2^64, so the high word cannot overflow. */
    uint32_t acc_lo = lo, acc_hi = hi;

    /* acc += m1 << 16; */
    uint32_t carry = u32_addc(acc_lo, m1 << 16, &acc_lo, 0);
    acc_hi += (m1 >> 16) + carry;

    /* acc += m2 << 16; */
    carry = u32_addc(acc_lo, m2 << 16, &acc_lo, 0);
    acc_hi += (m2 >> 16) + carry;

    /* acc += z; acc += t; */
    acc_hi += u32_addc(acc_lo, z, &acc_lo, 0);
    acc_hi += u32_addc(acc_lo, t, &acc_lo, 0);

    return ((uint64_t) acc_hi << 32) | acc_lo;
}
#endif /* MUL64_IS_CONSTANT_TIME */
#endif /* MULADD64_ASM */

/*
 * (BITS+32) + 32 x BITS -> (BITS+32)-bit multiply and add
 *
 * in: x in [0, 2^32)
 *     y in [0, 2^BITS)
 *     z in [0, 2^(BITS+32))
 * out: z_out = (z_in + x * y) mod 2^(BITS+32)
 * ret: c     = (z_in + x * y) div 2^(BITS+32)
 * That is, z_out + c * 2^(BITS+32) = z_in + x * y
 *
 * Note: as a memory area, z must either be equal to y, or not overlap.
 *
 * This is a helper for Montgomery multiplication.
 */
static uint32_t uNx_muladd(uint32_t z[LIMBS_EXT], uint32_t x,
                           const uint32_t y[LIMBS])
{
    uint32_t carry = 0;

#define UNX_MULADD_STEP(i) \
    do { \
        uint64_t prod = u32_muladd64(x, y[i], z[i], carry); \
        z[i] = (uint32_t) prod; \
        carry = (uint32_t) (prod >> 32); \
    } while( 0 )

#if defined(MULADD64_SMALL)
#if LIMBS != 8 && LIMBS != 12
#error "unrolled loop needs updating for this number of limbs"
#endif
    UNX_MULADD_STEP(0);
    UNX_MULADD_STEP(1);
    UNX_MULADD_STEP(2);
    UNX_MULADD_STEP(3);
    UNX_MULADD_STEP(4);
    UNX_MULADD_STEP(5);
    UNX_MULADD_STEP(6);
    UNX_MULADD_STEP(7);
#if LIMBS == 12
    UNX_MULADD_STEP(8);
    UNX_MULADD_STEP(9);
    UNX_MULADD_STEP(10);
    UNX_MULADD_STEP(11);
#endif
#else
    for (unsigned i = 0; i < LIMBS; i++) {
        UNX_MULADD_STEP(i);
    }
#endif

    carry = u32_addc(z[LIMBS], carry, &z[LIMBS], 0);

    return carry;
}

/*
 * (BITS+32)-bit in-place right shift by 32 bits
 *
 * in: z in [0, 2^(BITS+32))
 *     c in [0, 2^32)
 * out: z_out = z_in div 2^32 + c * 2^BITS
 *            = (z_in + c * 2^(BITS+32)) div 2^32
 *
 * This is a helper for Montgomery multiplication.
 */
static void uNx_rshift32(uint32_t z[LIMBS_EXT], uint32_t c)
{
    for (unsigned i = 0; i < LIMBS; i++) {
        z[i] = z[i + 1];
    }
    z[LIMBS] = c;
}

/*
 * BITS-bit import from big-endian bytes
 *
 * in: p = p0, ..., p(BYTES-1)
 * out: z = p0 * 2^(BITS-8) + p1 * 2^(BITS-16) + ... + p(BYTES-1)
 */
static void uN_from_bytes(uint32_t z[LIMBS], const uint8_t p[BYTES])
{
    for (unsigned i = 0; i < LIMBS; i++) {
        unsigned j = 4 * (LIMBS - 1 - i);
        z[i] = ((uint32_t) p[j + 0] << 24) |
               ((uint32_t) p[j + 1] << 16) |
               ((uint32_t) p[j + 2] <<  8) |
               ((uint32_t) p[j + 3] <<  0);
    }
}

/*
 * BITS-bit export to big-endian bytes
 *
 * in: z in [0, 2^BITS)
 * out: p = p0, ..., p(BYTES-1) such that
 *      z = p0 * 2^(BITS-8) + p1 * 2^(BITS-16) + ... + p(BYTES-1)
 */
static void uN_to_bytes(uint8_t p[BYTES], const uint32_t z[LIMBS])
{
    for (unsigned i = 0; i < LIMBS; i++) {
        unsigned j = 4 * (LIMBS - 1 - i);
        p[j + 0] = (uint8_t) (z[i] >> 24);
        p[j + 1] = (uint8_t) (z[i] >> 16);
        p[j + 2] = (uint8_t) (z[i] >>  8);
        p[j + 3] = (uint8_t) (z[i] >>  0);
    }
}

/**********************************************************************
 *
 * Operations modulo a BITS-bit prime m
 *
 * These are done in the Montgomery domain, that is x is represented by
 *  x * 2^BITS mod m
 * Numbers need to be converted to that domain before computations,
 * and back from it afterwards.
 *
 * Inversion is computed using Fermat's little theorem.
 *
 * Assumptions on m:
 * - Montgomery operations require that m is odd.
 * - Fermat's little theorem require it to be a prime.
 * - mN_inv() further requires that m % 2^32 >= 2.
 * - mN_inv() also assumes that the value of m is not a secret.
 *
 * In practice operations are done modulo the curve's p and n,
 * both of which satisfy those assumptions.
 *
 **********************************************************************/

/*
 * Data associated to a modulus for Montgomery operations.
 *
 * m in [0, 2^BITS) - the modulus itself, must be odd
 * R2 = 2^(2*BITS) mod m
 * ni = -m^-1 mod 2^32
 */
typedef struct {
    uint32_t m[LIMBS];
    uint32_t R2[LIMBS];
    uint32_t ni;
}
mN_mod;

/*
 * Assumptions on the curve
 *
 * The curve's constants are p and n below, and b and G in the points section.
 * The code relies on the following properties of the curve, which
 * check_curve() in gen-test-data.py checks for each item:
 *
 * - p and n are odd primes, with p % 2^32 >= 2 and n % 2^32 >= 2:
 *   see the assumptions on m above.
 * - p and n are both exactly BITS bits long, and BITS is a multiple of 32.
 *   So they fit in LIMBS limbs, and n's byte length is that of the scalars
 *   and of the truncated hash in ecdsa_mN_from_hash(). Also, 2^BITS < 2n, so
 *   one conditional subtraction of n reduces any BITS-bit integer, which
 *   ecdsa_mN_mod_n() relies on; and n > 2^(BITS-1) + 1, which the proof in
 *   scalar_mult() relies on.
 * - The curve is a short Weierstrass curve y^2 = x^3 + a x + b over GF(p),
 *   with a = -3, which point_double() relies on, and b != 0, so that (0, 0)
 *   is not on the curve and can represent 0 (see the points section).
 * - The cofactor is 1: n is the number of points on the curve, so every
 *   point other than 0 has order n. So checking that a point is on the curve
 *   (point_from_bytes()) is all the validation it needs, and multiples of a
 *   point repeat only modulo n, which scalar_mult() relies on.
 */

/*
 * Data for Montgomery operations modulo the curve's p: the order of the field
 * GF(p) over which the curve is defined
 */
static const mN_mod p384_p = {
    {   /* the curve's p */
        0xFFFFFFFF, 0x00000000, 0x00000000, 0xFFFFFFFF,
        0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
        0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    },
    {   /* 2^(2*BITS) mod p */
        0x00000001, 0xfffffffe, 0x00000000, 0x00000002,
        0x00000000, 0xfffffffe, 0x00000000, 0x00000002,
        0x00000001, 0x00000000, 0x00000000, 0x00000000,
    },
    0x00000001, /* -p^-1 mod 2^32 */
};

/*
 * Data for Montgomery operations modulo the curve's n: the order of the base
 * point G, and of the curve itself (see the assumptions above)
 */
static const mN_mod p384_n = {
    {   /* the curve's n */
        0xCCC52973, 0xECEC196A, 0x48B0A77A, 0x581A0DB2,
        0xF4372DDF, 0xC7634D81, 0xFFFFFFFF, 0xFFFFFFFF,
        0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    },
    {   /* 2^(2*BITS) mod n */
        0x19b409a9, 0x2d319b24, 0xdf1aa419, 0xff3d81e5,
        0xfcb82947, 0xbc3e483a, 0x4aab1cc5, 0xd40d4917,
        0x28266895, 0x3fb05b7a, 0x2b39bf21, 0x0c84ee01,
    },
    0xe88fdc45, /* -n^-1 mod 2^32 */
};

/*
 * Modular addition
 *
 * in: x, y in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: z = (x + y) mod m, in [0, m)
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static void mN_add(uint32_t z[LIMBS],
                   const uint32_t x[LIMBS], const uint32_t y[LIMBS],
                   const mN_mod *mod)
{
    uint32_t r[LIMBS];
    uint32_t carry_add = uN_add(z, x, y);
    uint32_t borrow = uN_sub(r, z, mod->m);
    /* Need to subtract m if:
     *      x+y >= 2^BITS > m (that is, carry_add == 1)
     *   OR z >= m (that is, borrow == 0) */
    uint32_t use_sub = carry_add | (1 - borrow);
    uN_cmov(z, r, use_sub);
}

/*
 * Modular addition mod p
 *
 * in: x, y in [0, p)
 * out: z = (x + y) mod p, in [0, p)
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static void mN_add_p(uint32_t z[LIMBS],
                     const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    mN_add(z, x, y, &p384_p);
}

/*
 * Modular subtraction
 *
 * in: x, y in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: z = (x - y) mod m, in [0, m)
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static void mN_sub(uint32_t z[LIMBS],
                   const uint32_t x[LIMBS], const uint32_t y[LIMBS],
                   const mN_mod *mod)
{
    uint32_t r[LIMBS];
    uint32_t borrow = uN_sub(z, x, y);
    (void) uN_add(r, z, mod->m);
    /* Need to add m if and only if x < y, that is borrow == 1.
     * In that case z is in [2^BITS - m + 1, 2^BITS - 1], so the
     * addition will have a carry as well, which cancels out. */
    uN_cmov(z, r, borrow);
}

/*
 * Modular subtraction mod p
 *
 * in: x, y in [0, p)
 * out: z = (x - y) mod p, in [0, p)
 *
 * Note: as a memory area, z must either be equal to x or y, or not overlap.
 */
static void mN_sub_p(uint32_t z[LIMBS],
                     const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    mN_sub(z, x, y, &p384_p);
}

/*
 * Montgomery modular multiplication
 *
 * in: x, y in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: z = (x * y) / 2^BITS mod m, in [0, m)
 *
 * Note: as a memory area, z may overlap with x or y.
 */
static void mN_mul(uint32_t z[LIMBS],
                   const uint32_t x[LIMBS], const uint32_t y[LIMBS],
                   const mN_mod *mod)
{
    /*
     * Algorithm 14.36 in Handbook of Applied Cryptography with:
     * b = 2^32, n = LIMBS, R = 2^BITS
     */
    uint32_t m_prime = mod->ni;
    uint32_t a[LIMBS_EXT];

    for (unsigned i = 0; i < LIMBS_EXT; i++) {
        a[i] = 0;
    }

    for (unsigned i = 0; i < LIMBS; i++) {
        /* the "mod 2^32" is implicit from the type; 32x32->32-bit
         * multiplications (low half only), constant-time on cores of interest */
        uint32_t u = (a[0] + x[i] * y[0]) * m_prime;

        /* a = (a + x[i] * y + u * m) div b */
        uint32_t c = uNx_muladd(a, x[i], y);
        c += uNx_muladd(a, u, mod->m);
        uNx_rshift32(a, c);
    }

    /* a = a > m ? a - m : a */
    uint32_t carry_add = a[LIMBS];  // 0 or 1 since a < 2m, see HAC Note 14.37
    uint32_t borrow = uN_sub(z, a, mod->m);
    uint32_t use_sub = carry_add | (1 - borrow);        // see mN_add()
    uN_cmov(z, a, 1 - use_sub);
}

/*
 * Montgomery modular multiplication modulo p.
 *
 * in: x, y in [0, p)
 * out: z = (x * y) / 2^BITS mod p, in [0, p)
 *
 * Note: as a memory area, z may overlap with x or y.
 */
static void mN_mul_p(uint32_t z[LIMBS],
                     const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    mN_mul(z, x, y, &p384_p);
}

/*
 * In-place conversion to Montgomery form
 *
 * in: z in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: z_out = z_in * 2^BITS mod m, in [0, m)
 */
static void mN_prep(uint32_t z[LIMBS], const mN_mod *mod)
{
    mN_mul(z, z, mod->R2, mod);
}

/*
 * In-place conversion from Montgomery form
 *
 * in: z in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: z_out = z_in / 2^BITS mod m, in [0, m)
 * That is, z_in was z_actual * 2^BITS mod m, and z_out is z_actual
 */
static void mN_done(uint32_t z[LIMBS], const mN_mod *mod)
{
    uint32_t one[LIMBS];
    uN_set32(one, 1);
    mN_mul(z, z, one, mod);
}

/*
 * Set to 32-bit value
 *
 * in: x in [0, 2^32)
 *     mod must point to a valid mN_mod structure
 * out: z = x * 2^BITS mod m, in [0, m)
 * That is, z is set to the image of x in the Montgomery domain.
 */
static void mN_set32(uint32_t z[LIMBS], uint32_t x, const mN_mod *mod)
{
    uN_set32(z, x);
    mN_prep(z, mod);
}

/*
 * Modular inversion in Montgomery form
 *
 * in: x in [0, m)
 *     mod must point to a valid mN_mod structure
 *     such that mod->m % 2^32 >= 2, assumed to be public.
 * out: z = x^-1 * 2^(2*BITS) mod m if x != 0,
 *      z = 0 if x == 0
 * That is, if x = x_actual    * 2^BITS mod m, then
 *             z = x_actual^-1 * 2^BITS mod m
 *
 * Note: as a memory area, z may overlap with x.
 */
static void mN_inv(uint32_t z[LIMBS], const uint32_t x[LIMBS],
                   const mN_mod *mod)
{
    /*
     * Use Fermat's little theorem to compute x^-1 as x^(m-2).
     *
     * Take advantage of the fact that both p's and n's least significant limb
     * is at least 2 to perform the subtraction on the fly (no borrow).
     *
     * Use plain right-to-left binary exponentiation;
     * branches are OK as the exponent is not a secret.
     */
    uint32_t bitval[LIMBS];
    uN_cmov(bitval, x, 1);    /* copy x before writing to z */

    mN_set32(z, 1, mod);

    for (unsigned i = 0; i < LIMBS; i++) {
        uint32_t limb = mod->m[i];
        if (i == 0)
            limb -= 2;

        for (unsigned j = 0; j < 32; j++) {
            if ((limb & 1) != 0) {
                mN_mul(z, z, bitval, mod);
            }
            mN_mul(bitval, bitval, bitval, mod);
            limb >>= 1;
        }
    }

    /* bitval = x^(2^BITS): for m = n that gives the ECDSA nonce up to sign */
    zeroize(bitval, sizeof bitval);
}

/*
 * Import modular integer from bytes to Montgomery domain
 *
 * in: p = p0, ..., p(BYTES-1)
 *     mod must point to a valid mN_mod structure
 * out: z = (p0 * 2^(BITS-8) + ... + p(BYTES-1)) * 2^BITS mod m, in [0, m)
 *      z may be incorrect and must be discarded when -1 is returned.
 * ret: 0 if the number was already in [0, m), or -1.
 */
static int mN_from_bytes(uint32_t z[LIMBS],
                         const uint8_t p[BYTES], const mN_mod *mod)
{
    uN_from_bytes(z, p);

    uint32_t t[LIMBS];
    uint32_t lt_m = uN_sub(t, z, mod->m);
    if (lt_m != 1)
        return -1;

    mN_prep(z, mod);
    return 0;
}

/*
 * Export modular integer from Montgomery domain to bytes
 *
 * in: z in [0, m)
 *     mod must point to a valid mN_mod structure
 * out: p = p0, ..., p(BYTES-1) such that
 *      z = (p0 * 2^(BITS-8) + ... + p(BYTES-1)) * 2^BITS mod m
 */
static void mN_to_bytes(uint8_t p[BYTES],
                        const uint32_t z[LIMBS], const mN_mod *mod)
{
    uint32_t zi[LIMBS];
    uN_cmov(zi, z, 1);
    mN_done(zi, mod);

    uN_to_bytes(p, zi);
}

/**********************************************************************
 *
 * Operations on curve points
 *
 * Points are represented in two coordinates system:
 *  - affine (x, y) - extended to represent 0 (see below)
 *  - jacobian (x:y:z)
 * In either case, coordinates are integers modulo p384_p and
 * are always represented in the Montgomery domain.
 *
 * For background on jacobian coordinates, see for example [GECC] 3.2.2:
 * - conversions go (x, y) -> (x:y:1) and (x:y:z) -> (x/z^2, y/z^3)
 * - the curve equation becomes y^2 = x^3 - 3 x z^4 + b z^6
 * - 0 (aka the origin aka point at infinity) is (x:y:0) with y^2 = x^3.
 * - point negation goes -(x:y:z) = (x:-y:z)
 *
 * Normally 0 (the point at infinity) can't be represented in affine
 * coordinates. However we extend affine coordinates with the convention that
 * (0, 0) (which is normally not a point on the curve) is interpreted as 0.
 *
 * In the comments of the functions that compute coordinates, names such as
 * x or x1 refer to values: the coordinates of the input point, as they were
 * on entry, or intermediate values from the formulas, as they define them.
 * A comment "v := expr" next to an operation says that after it, the variable
 * v holds the value expr. Variables are reused to save memory, so the
 * variable x may hold something other than the value x.
 *
 * References:
 * - [GECC]: Guide to Elliptic Curve Cryptography; Hankerson, Menezes,
 *   Vanstone; Springer, 2004.
 * - [CMO98]: Efficient Elliptic Curve Exponentiation Using Mixed Coordinates;
 *   Cohen, Miyaji, Ono; Springer, ASIACRYPT 1998.
 *   https://link.springer.com/content/pdf/10.1007/3-540-49649-1_6.pdf
 * - [RCB15]: Complete addition formulas for prime order elliptic curves;
 *   Renes, Costello, Batina; IACR e-print 2015-1060.
 *   https://eprint.iacr.org/2015/1060.pdf
 *
 **********************************************************************/

/*
 * The curve's b parameter in the Short Weierstrass equation
 *  y^2 = x^3 - 3*x + b
 * Compared to the standard, this is converted to the Montgomery domain.
 */
static const uint32_t p384_b[LIMBS] = { /* b * 2^BITS mod p */
    0x9d412dcc, 0x08118871, 0x7a4c32ec, 0xf729add8,
    0x1920022e, 0x77f2209b, 0x94938ae2, 0xe3374bee,
    0x1f022094, 0xb62b21f4, 0x604fbff9, 0xcd08114b,
};

/*
 * The curve's conventional base point G.
 * Compared to the standard, coordinates converted to the Montgomery domain.
 */
static const uint32_t p384_gx[LIMBS] = { /* G_x * 2^BITS mod p */
    0x49c0b528, 0x3dd07566, 0xa0d6ce38, 0x20e378e2,
    0x541b4d6e, 0x879c3afc, 0x59a30eff, 0x64548684,
    0x614ede2b, 0x812ff723, 0x299e1513, 0x4d3aadc2,
};
static const uint32_t p384_gy[LIMBS] = { /* G_y * 2^BITS mod p */
    0x4b03a4fe, 0x23043dad, 0x7bb4a9ac, 0xa1bfa8bf,
    0x2e83b050, 0x8bade756, 0x68f4ffd9, 0xc6c35219,
    0x3969a840, 0xdd800226, 0x5a15c5e9, 0x2b78abc2,
};

/*
 * Point-on-curve check - do the coordinates satisfy the curve's equation?
 *
 * in: x, y in [0, p)   (Montgomery domain)
 * ret: 0 if the point lies on the curve and is not 0,
 *      unspecified non-zero otherwise
 */
static uint32_t point_check(const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    uint32_t lhs[LIMBS], rhs[LIMBS];

    /* lhs = y^2 */
    mN_mul_p(lhs, y, y);

    /* rhs = x^3 - 3x + b */
    mN_mul_p(rhs, x,   x);      /* x^2 */
    mN_mul_p(rhs, rhs, x);      /* x^3 */
    for (unsigned i = 0; i < 3; i++)
        mN_sub_p(rhs, rhs, x);  /* x^3 - 3x */
    mN_add_p(rhs, rhs, p384_b); /* x^3 - 3x + b */

    return uN_diff(lhs, rhs);
}

/*
 * In-place jacobian to affine coordinate conversion
 *
 * in: (x:y:z) must be on the curve (coordinates in Montgomery domain)
 * out: x_out = x_in / z_in^2   (Montgomery domain)
 *      y_out = y_in / z_in^3   (Montgomery domain)
 *      z_out unspecified, must be disregarded
 *
 * Note: if z is 0 (that is, the input point is 0), x_out = y_out = 0.
 */
static void point_to_affine(uint32_t x[LIMBS], uint32_t y[LIMBS],
                            uint32_t z[LIMBS])
{
    uint32_t t[LIMBS];

    mN_inv(z, z, &p384_p);    /* z := z^-1 */

    mN_mul_p(t, z, z);        /* t := z^-2 */
    mN_mul_p(x, x, t);        /* x := x * z^-2 */

    mN_mul_p(t, t, z);        /* t := z^-3 */
    mN_mul_p(y, y, t);        /* y := y * z^-3 */

    zeroize(t, sizeof t);
}

/*
 * In-place point doubling in jacobian coordinates (Montgomery domain)
 *
 * in: P_in = (x:y:z), must be on the curve
 * out: (x:y:z) = P_out = 2 * P_in
 */
static void point_double(uint32_t x[LIMBS], uint32_t y[LIMBS],
                         uint32_t z[LIMBS])
{
    /*
     * This is formula 6 from [CMO98], cited as complete in [RCB15] (table 1).
     * Notations as in the paper, except u added and t written x3 (they're
     * equal).
     */
    uint32_t m[LIMBS], s[LIMBS], u[LIMBS];

    /* m = 3 * x^2 + a * z^4 = 3 * (x + z^2) * (x - z^2) */
    mN_mul_p(s, z, z);          /* s := z^2 */
    mN_add_p(m, x, s);          /* m := x + z^2 */
    mN_sub_p(u, x, s);          /* u := x - z^2 */
    mN_mul_p(s, m, u);          /* s := (x + z^2) * (x - z^2) */
    mN_add_p(m, s, s);          /* m := 2 * (x + z^2) * (x - z^2) */
    mN_add_p(m, m, s);          /* m := 3 * (x + z^2) * (x - z^2) */

    /* s = 4 * x * y^2 */
    mN_mul_p(u, y, y);          /* u := y^2 */
    mN_add_p(u, u, u);          /* u := 2 * y^2, shared by s and u */
    mN_mul_p(s, x, u);          /* s := 2 * x * y^2 */
    mN_add_p(s, s, s);          /* s := 4 * x * y^2 */

    /* x3 = m^2 - 2 * s */
    mN_mul_p(x, m, m);          /* x := m^2 */
    mN_sub_p(x, x, s);          /* x := m^2 - s */
    mN_sub_p(x, x, s);          /* x := x3 */

    /* z3 = 2 * y * z */
    mN_mul_p(z, y, z);          /* z := y * z */
    mN_add_p(z, z, z);          /* z := z3 */

    /* y3 = m * (s - x3) - u, with u = 8 * y^4 (not named in the paper) */
    mN_sub_p(y, s, x);          /* y := s - x3 */
    mN_mul_p(y, y, m);          /* y := m * (s - x3) */
    mN_mul_p(u, u, u);          /* u := (2 * y^2)^2 */
    mN_add_p(u, u, u);          /* u := 8 * y^4 */
    mN_sub_p(y, y, u);          /* y := y3 */
}

/*
 * In-place point addition in jacobian-affine coordinates (Montgomery domain)
 *
 * in: P_in = (x1:y1:z1), must be on the curve and not 0
 *     Q = (x2, y2), must be on the curve and not P_in or -P_in or 0
 * out: P_out = (x1:y1:z1) = P_in + Q
 */
static void point_add(uint32_t x1[LIMBS], uint32_t y1[LIMBS],
                      uint32_t z1[LIMBS],
                      const uint32_t x2[LIMBS], const uint32_t y2[LIMBS])
{
    /*
     * This is formula 5 from [CMO98], with z2 == 1 substituted. We use
     * intermediates with neutral names, and names from the paper in comments.
     */
    uint32_t t1[LIMBS], t2[LIMBS], t3[LIMBS];

    /* u1 = x1 and s1 = y1 (no computations) */

    /* u2 = x2 z1^2 */
    mN_mul_p(t1, z1, z1);       /* t1 := z1^2 */
    mN_mul_p(t2, t1, z1);       /* t2 := z1^3 */
    mN_mul_p(t1, t1, x2);       /* t1 := u2 */

    /* s2 = y2 z1^3 */
    mN_mul_p(t2, t2, y2);       /* t2 := s2 */

    /* h = u2 - u1 */
    mN_sub_p(t1, t1, x1);       /* t1 := h */

    /* r = s2 - s1 */
    mN_sub_p(t2, t2, y1);       /* t2 := r */

    /* z3 = z1 * h */
    mN_mul_p(z1, z1, t1);       /* z1 := z3 */

    mN_mul_p(t3, t1, t1);       /* t3 := h^2 */
    mN_mul_p(t1, t3, t1);       /* t1 := h^3 */
    mN_mul_p(t3, t3, x1);       /* t3 := x1 * h^2 */

    /* x3 = r^2 - 2 * x1 * h^2 - h^3 */
    mN_mul_p(x1, t2, t2);       /* x1 := r^2 */
    mN_sub_p(x1, x1, t3);       /* x1 := r^2 - x1 * h^2 */
    mN_sub_p(x1, x1, t3);       /* x1 := r^2 - 2 * x1 * h^2 */
    mN_sub_p(x1, x1, t1);       /* x1 := x3 */

    /* y3 = r * (x1 * h^2 - x3) - y1 h^3 */
    mN_sub_p(t3, t3, x1);       /* t3 := x1 * h^2 - x3 */
    mN_mul_p(t3, t3, t2);       /* t3 := r * (x1 * h^2 - x3) */
    mN_mul_p(t1, t1, y1);       /* t1 := y1 h^3 */
    mN_sub_p(y1, t3, t1);       /* y1 := y3 */
}

/*
 * Point addition or doubling (affine to jacobian, Montgomery domain)
 *
 * in: P = (x1, y1) - must be on the curve and not 0
 *     Q = (x2, y2) - must be on the curve and not 0
 * out: (x3, y3) = R = P + Q
 *
 * Note: unlike point_add(), this function works if P = +- Q;
 * however it leaks information on its input through timing,
 * branches taken and memory access patterns (if observable).
 */
static void point_add_or_double_leaky(
                        uint32_t x3[LIMBS], uint32_t y3[LIMBS],
                        const uint32_t x1[LIMBS], const uint32_t y1[LIMBS],
                        const uint32_t x2[LIMBS], const uint32_t y2[LIMBS])
{

    uint32_t z3[LIMBS];
    uN_cmov(x3, x1, 1);
    uN_cmov(y3, y1, 1);
    mN_set32(z3, 1, &p384_p);

    if (uN_diff(x1, x2) != 0) {
        // P != +- Q -> generic addition
        point_add(x3, y3, z3, x2, y2);
        point_to_affine(x3, y3, z3);
    }
    else if (uN_diff(y1, y2) == 0) {
        // P == Q -> double
        point_double(x3, y3, z3);
        point_to_affine(x3, y3, z3);
    } else {
        // P == -Q -> zero
        mN_set32(x3, 0, &p384_p);
        mN_set32(y3, 0, &p384_p);
    }
}

/*
 * Import curve point from bytes
 *
 * in: p = (x, y) concatenated, fixed-width BITS-bit big-endian integers
 * out: x, y in Montgomery domain
 *      x and y are unspecified and must be discarded if returning non-zero.
 * ret: 0 if x and y are both in [0, p)
 *      and (x, y) is on the curve and not 0,
 *      unspecified non-zero otherwise.
 */
static int point_from_bytes(uint32_t x[LIMBS], uint32_t y[LIMBS],
                            const uint8_t p[2 * BYTES])
{
    int ret;

    ret = mN_from_bytes(x, p, &p384_p);
    if (ret != 0)
        return ret;

    ret = mN_from_bytes(y, p + BYTES, &p384_p);
    if (ret != 0)
        return ret;

    /* return 0 or 1: converting a uint32_t above INT_MAX to int is
     * implementation-defined */
    return point_check(x, y) != 0;
}

/*
 * Export curve point to bytes
 *
 * in: x, y affine coordinates of a point (Montgomery domain)
 *     must be on the curve and not 0
 * out: p = (x, y) concatenated, fixed-width BITS-bit big-endian integers
 */
static void point_to_bytes(uint8_t p[2 * BYTES],
                           const uint32_t x[LIMBS], const uint32_t y[LIMBS])
{
    mN_to_bytes(p,         x, &p384_p);
    mN_to_bytes(p + BYTES, y, &p384_p);
}

/**********************************************************************
 *
 * Scalar multiplication and other scalar-related operations
 *
 **********************************************************************/

/*
 * Scalar multiplication
 *
 * in: P = (px, py), affine (Montgomery), must be on the curve and not 0
 *     s in [1, n-1]
 * out: R = s * P = (rx, ry), affine coordinates (Montgomery).
 *
 * Note: as memory areas, none of the parameters may overlap.
 */
static void scalar_mult(uint32_t rx[LIMBS], uint32_t ry[LIMBS],
                        const uint32_t px[LIMBS], const uint32_t py[LIMBS],
                        const uint32_t s[LIMBS])
{
    /*
     * We use a signed binary ladder, see for example slides 10-14 of
     * Mike Hamburg's talk at ECC 2015 (original URL no longer available):
     * https://web.archive.org/web/20250903022038/http://ecc2015.math.u-bordeaux1.fr/documents/hamburg.pdf
     * but with implicit recoding, and a different loop initialisation to
     * avoid feeding 0 to our addition formulas, as they don't support it,
     * plus a special case at the end for the same reason.
     *
     * R is computed in jacobian coordinates (rx:ry:rz), see the points
     * section, and converted to affine coordinates at the end. In the
     * comments, (x:y:z) is a point in jacobian coordinates, whatever
     * expressions x, y and z are.
     */
    uint32_t s_odd[LIMBS], py_neg[LIMBS], py_use[LIMBS], rz[LIMBS];

    /*
     * Make s odd by replacing it with n - s if necessary.
     *
     * If s was odd, we'll have s_odd = s, and define P' = P.
     * Otherwise, we'll have s_odd = n - s and define P' = -P.
     *
     * Either way, we can compute s * P as s_odd * P'.
     */
    uN_sub(s_odd, p384_n.m, s); /* no borrow, result still in [1, n-1] */
    uint32_t negate = ~s[0] & 1;
    uN_cmov(s_odd, s, 1 - negate);

    /* Compute py_neg = - py mod p (that's the y coordinate of -P) */
    uN_set32(py_use, 0);
    mN_sub_p(py_neg, py_use, py);

    /* Initialize R = P' = (px : (-1)^negate * py : 1) */
    uN_cmov(rx, px, 1);
    uN_cmov(ry, py, 1);
    mN_set32(rz, 1, &p384_p);
    uN_cmov(ry, py_neg, negate);

    /*
     * Let k = BITS - 1. For any odd number s_odd = bk ... b1 1, we have
     *      s_odd = 2^k + 2^(k-1) sbit(bk) + ... + 2 sbit(b2) + sbit(b1)
     * writing
     *      sbit(b) = 2 * b - 1 = (b ? 1 : -1)
     *
     * Use that to compute s_odd * P' by repeating R = 2 * R +- P':
     *      s_odd * P' = 2 * ( ... (2 * P' + sbit(bk) P') ... ) + sbit(b1) P'
     *
     * The loop invariant is that when beginning an iteration we have
     *      R = s_i P'
     * with
     *      s_i = 2^(k-i) + 2^(k-1-i) sbit(bk) + ...
     * where the sum has k + 1 - i terms.
     *
     * When updating R we need to make sure the input to point_add() is
     * neither 0 nor +-P'. Since that input is 2 s_i P', it is sufficient to
     * see that 1 < 2 s_i < n-1. The lower bound is obvious since s_i is a
     * positive integer, and for the upper bound we distinguish three cases.
     *
     * If i > 1, then s_i < 2^(k-1), so 2 s_i < 2^k < n-1 (see the
     * assumptions on the curve).
     * Otherwise, i == 1 and we have 2 s_i = s_odd - sbit(b1).
     *      If s_odd <= n-4, then 2 s_1 <= n-3.
     *      Otherwise, s_odd = n-2 (as n-1 is even), and it depends on n:
     *      - if b1 == 1, then sbit(b1) = 1 and 2 s_1 = n-3;
     *      - if b1 == 0, then 2 s_1 = n-1, so the last point_add() gets
     *        -P' as both inputs and its result is wrong.
     * So, after the loop, compute the result for s_odd = n-2 separately,
     * and use it instead of the loop's in that case (whatever b1 is).
     */
    for (unsigned i = BITS - 1; i > 0; i--) {
        uint32_t bit = (s_odd[i / 32] >> i % 32) & 1;

        /* set (px, py_use) = sbit(bit) P' = sbit(bit) * (-1)^negate P */
        uN_cmov(py_use, py, bit ^ negate);
        uN_cmov(py_use, py_neg, (1 - bit) ^ negate);

        /* Update R = 2 * R +- P' */
        point_double(rx, ry, rz);
        point_add(rx, ry, rz, px, py_use);
    }

    /*
     * If s_odd == n-2 (that is, s is 2 or n-2), the result is
     *      (n-2) P' = -2 P' = 2 (-P')
     * Compute it in (s_odd, py_use, py_neg), which are no longer needed
     * once we know whether s_odd == n-2, and use it instead of R then.
     */
    uN_set32(py_use, 2);
    uN_sub(py_use, p384_n.m, py_use);   /* n - 2, no borrow */
    uint32_t diff = uN_diff(s_odd, py_use);
    uint32_t is_nm2 = 1 - ((diff | -diff) >> 31);

    /* (s_odd:py_use:py_neg) = -P' = (px : (-1)^(1-negate) * py : 1) */
    uN_cmov(s_odd, px, 1);
    uN_cmov(py_use, py_neg, 1);
    uN_cmov(py_use, py, negate);
    mN_set32(py_neg, 1, &p384_p);
    point_double(s_odd, py_use, py_neg);

    uN_cmov(rx, s_odd, is_nm2);
    uN_cmov(ry, py_use, is_nm2);
    uN_cmov(rz, py_neg, is_nm2);

    point_to_affine(rx, ry, rz);

    /* py_use reveals negate (the parity of s), the others are secret too */
    zeroize(s_odd, sizeof s_odd);
    zeroize(py_neg, sizeof py_neg);
    zeroize(py_use, sizeof py_use);
    zeroize(rz, sizeof rz);
}

/*
 * Scalar import from big-endian bytes
 *
 * in: p = p0, ..., p(BYTES-1)
 * out: s = p0 * 2^(BITS-8) + p1 * 2^(BITS-16) + ... + p(BYTES-1)
 * ret: 0 if s in [1, n-1],
 *            -1 otherwise.
 */
static int scalar_from_bytes(uint32_t s[LIMBS], const uint8_t p[BYTES])
{
    uN_from_bytes(s, p);

    uint32_t r[LIMBS];
    uint32_t lt_n = uN_sub(r, s, p384_n.m);

    uN_set32(r, 1);
    uint32_t lt_1 = uN_sub(r, s, r);

    if (lt_n && !lt_1)
        return 0;

    return -1;
}

/*
 * Scalar generation, with public key
 *
 * out: sbytes the big-endian bytes representation of the scalar
 *      s its uN representation
 *      x, y the affine coordinates of s * G (Montgomery domain)
 *      sbytes, s, x, y must be discarded when returning non-zero.
 * ret: 0 if OK, -1 on failure
 */
static int scalar_gen_with_pub(uint8_t sbytes[BYTES], uint32_t s[LIMBS],
                               uint32_t x[LIMBS], uint32_t y[LIMBS])
{
    /* generate a random valid scalar */
    int ret;
    unsigned nb_tried = 0;
    do {
        if (nb_tried++ >= 4)
            return -1;

        ret = p384_generate_random(sbytes, BYTES);
        CT_POISON(sbytes, BYTES);
        if (ret != 0)
            return -1;

        ret = scalar_from_bytes(s, sbytes);
        CT_UNPOISON(&ret, sizeof ret);
    }
    while (ret != 0);

    /* compute and output the associated public key */
    scalar_mult(x, y, p384_gx, p384_gy, s);

    /* the associated public key is not a secret */
    CT_UNPOISON(x, BYTES);
    CT_UNPOISON(y, BYTES);

    return 0;
}

/*
 * ECDH/ECDSA generate pair
 */
int p384_gen_keypair(uint8_t priv[BYTES], uint8_t pub[2 * BYTES])
{
    uint32_t s[LIMBS], x[LIMBS], y[LIMBS];
    int ret = scalar_gen_with_pub(priv, s, x, y);
    zeroize(s, sizeof s);
    if (ret != 0)
        return P384_RANDOM_FAILED;

    point_to_bytes(pub, x, y);
    return 0;
}

/**********************************************************************
 *
 * ECDH
 *
 **********************************************************************/

/*
 * ECDH compute shared secret
 */
int p384_ecdh_shared_secret(uint8_t secret[BYTES],
                            const uint8_t priv[BYTES],
                            const uint8_t peer[2 * BYTES])
{
    CT_POISON(priv, BYTES);

    uint32_t s[LIMBS], px[LIMBS], py[LIMBS], x[LIMBS], y[LIMBS];
    int ret;

    ret = scalar_from_bytes(s, priv);
    CT_UNPOISON(&ret, sizeof ret);
    if (ret != 0) {
        ret = P384_INVALID_PRIVKEY;
        goto cleanup;
    }

    ret = point_from_bytes(px, py, peer);
    if (ret != 0) {
        ret = P384_INVALID_PUBKEY;
        goto cleanup;
    }

    scalar_mult(x, y, px, py, s);

    mN_to_bytes(secret, x, &p384_p);
    CT_UNPOISON(secret, BYTES);

cleanup:
    zeroize(s, sizeof s);
    zeroize(x, sizeof x);   /* x and y: the shared point */
    zeroize(y, sizeof y);
    return ret;
}

/**********************************************************************
 *
 * ECDSA
 *
 * Reference:
 * [SEC1] SEC 1: Elliptic Curve Cryptography, Certicom research, 2009.
 *        http://www.secg.org/sec1-v2.pdf
 **********************************************************************/

/*
 * Reduction mod n of a small number
 *
 * in: x in [0, 2^BITS)
 * out: x_out = x_in mod n in [0, n)
 */
static void ecdsa_mN_mod_n(uint32_t x[LIMBS])
{
    uint32_t t[LIMBS];
    uint32_t c = uN_sub(t, x, p384_n.m);
    uN_cmov(x, t, 1 - c);
}

/*
 * Import integer mod n (Montgomery domain) from hash
 *
 * in: h = h0, ..., h(hlen-1)
 *     hlen the length of h in bytes
 * out: z = (h0 * 2^(8l-8) + ... + h(l-1)) * 2^BITS mod n
 *      with l = min(BYTES, hlen)
 *
 * Note: in [SEC1] this is step 5 of 4.1.3 (sign) or step 3 of 4.1.4 (verify),
 * followed in either case by a reduction modulo n, with obvious
 * simplifications since n's bit-length is a multiple of 8.
 */
static void ecdsa_mN_from_hash(uint32_t z[LIMBS],
                               const uint8_t *h, size_t hlen)
{
    /* convert from h (big-endian) */
    /* hlen is public data so it's OK to branch on it */
    if (hlen < BYTES) {
        uint8_t p[BYTES];
        for (unsigned i = 0; i < BYTES; i++)
            p[i] = 0;
        for (unsigned i = 0; i < hlen; i++)
            p[BYTES - hlen + i] = h[i];
        uN_from_bytes(z, p);
    } else {
        uN_from_bytes(z, h);
    }

    /* ensure the result is in [0, n) */
    ecdsa_mN_mod_n(z);

    /* map to Montgomery domain */
    mN_prep(z, &p384_n);
}

/*
 * ECDSA sign
 */
int p384_ecdsa_sign(uint8_t sig[2 * BYTES], const uint8_t priv[BYTES],
                    const uint8_t *hash, size_t hlen)
{
    CT_POISON(priv, BYTES);

    /*
     * Steps and notations from [SEC1] 4.1.3
     *
     * Instead of retrying on r == 0 or s == 0, just abort,
     * as those events have negligible probability.
     */
    int ret;

    /* Temporary buffers - the first two are mostly stable, so have names */
    uint32_t xr[LIMBS], k[LIMBS], t3[LIMBS], t4[LIMBS];

    /* 1. Set ephemeral keypair */
    /* scalar_gen_with_pub() also outputs k as bytes, which we don't use:
     * write them to t4, which is erased with k when returning */
    uint8_t *kb_unused = (uint8_t *) t4;
    ret = scalar_gen_with_pub(kb_unused, k, xr, t3); /* xr = x_coord(k * G) */
    if (ret != 0) {
        ret = P384_RANDOM_FAILED;
        goto cleanup;
    }
    mN_prep(k, &p384_n);

    /* 2. Convert xr to an integer */
    mN_done(xr, &p384_p);

    /* 3. Reduce xr mod n (extra: output it while at it) */
    ecdsa_mN_mod_n(xr);    /* xr = int(xr) mod n */

    /* xr is public data so it's OK to use a branch.
     * xr == 0 can't be tested: that would take finding k with x(kG) = 0 mod n,
     * hence the exclusion from coverage.sh's check. LCOV_EXCL_START */
    if (uN_diff0(xr) == 0) {
        ret = P384_RANDOM_FAILED;
        goto cleanup;
    }
    /* LCOV_EXCL_STOP */

    uN_to_bytes(sig, xr);

    mN_prep(xr, &p384_n);

    /* 4. Skipped - we take the hash as an input, not the message */

    /* 5. Derive an integer from the hash */
    ecdsa_mN_from_hash(t3, hash, hlen);   /* t3 = e */

    /* 6. Compute s = k^-1 * (e + r * dU) */

    ret = scalar_from_bytes(t4, priv);   /* t4 = dU (integer domain) */
    CT_UNPOISON(&ret, sizeof ret); /* Result of input validation */
    if (ret != 0) {
        ret = P384_INVALID_PRIVKEY;
        goto cleanup;
    }
    mN_prep(t4, &p384_n);         /* t4 = dU (Montgomery domain) */

    mN_inv(k, k, &p384_n);        /* k^-1 */
    mN_mul(t4, xr, t4, &p384_n);  /* t4 = r * dU */
    mN_add(t4, t3, t4, &p384_n);  /* t4 = e + r * dU */
    mN_mul(t4, k, t4, &p384_n);   /* t4 = s = k^-1 * (e + r * dU) */

    /* 7. Output s (r already output at step 3) */
    CT_UNPOISON(t4, BYTES);
    if (uN_diff0(t4) == 0) {
        ret = P384_RANDOM_FAILED;
        goto cleanup;
    }
    mN_to_bytes(sig + BYTES, t4, &p384_n);
    ret = P384_SUCCESS;

cleanup:
    /* on error, don't leave r (written at step 3) in sig */
    if (ret != P384_SUCCESS)
        zeroize(sig, BYTES);
    zeroize(k, sizeof k);
    zeroize(t4, sizeof t4);
    return ret;
}

/*
 * ECDSA verify
 */
int p384_ecdsa_verify(const uint8_t sig[2 * BYTES],
                      const uint8_t pub[2 * BYTES],
                      const uint8_t *hash, size_t hlen)
{
    /*
     * Steps and notations from [SEC1] 4.1.4
     *
     * Note: we're using public data only, so branches are OK
     */
    int ret;

    /* 1. Validate range of r and s : [1, n-1] */
    uint32_t r[LIMBS], s[LIMBS];
    ret = scalar_from_bytes(r, sig);
    if (ret != 0)
        return P384_INVALID_SIGNATURE;
    ret = scalar_from_bytes(s, sig + BYTES);
    if (ret != 0)
        return P384_INVALID_SIGNATURE;

    /* 2. Skipped - we take the hash as an input, not the message */

    /* 3. Derive an integer from the hash */
    uint32_t e[LIMBS];
    ecdsa_mN_from_hash(e, hash, hlen);

    /* 4. Compute u1 = e * s^-1 and u2 = r * s^-1 */
    uint32_t u1[LIMBS], u2[LIMBS];
    mN_prep(s, &p384_n);           /* s in Montgomery domain */
    mN_inv(s, s, &p384_n);         /* s = s^-1 mod n */
    mN_mul(u1, e, s, &p384_n);     /* u1 = e * s^-1 mod n */
    mN_done(u1, &p384_n);          /* u1 out of Montgomery domain */

    uN_cmov(u2, r, 1);
    mN_prep(u2, &p384_n);          /* r in Montgomery domain */
    mN_mul(u2, u2, s, &p384_n);    /* u2 = r * s^-1 mod n */
    mN_done(u2, &p384_n);          /* u2 out of Montgomery domain */

    /* 5. Compute R (and re-use (u1, u2) to store its coordinates) */
    uint32_t qx[LIMBS], qy[LIMBS];
    ret = point_from_bytes(qx, qy, pub);
    if (ret != 0)
        return P384_INVALID_PUBKEY;

    /* e and s are no longer needed: re-use them to store R2 */
    scalar_mult(e, s, qx, qy, u2);      /* (e, s) = R2 = u2 * Qu */

    if (uN_diff0(u1) == 0) {
        /* u1 out of range for scalar_mult() - just skip it */
        uN_cmov(u1, e, 1);
        /* we don't care about the y coordinate */
    } else {
        /* Qu is no longer needed: re-use (qx, qy) to store R1 */
        scalar_mult(qx, qy, p384_gx, p384_gy, u1); /* (qx, qy) = R1 = u1 * G */

        /* (u1, u2) = R = R1 + R2 */
        point_add_or_double_leaky(u1, u2, qx, qy, e, s);
        /* No need to check if R == 0 here: if that's the case, it will be
         * caught when comparing rx (which will be 0) to r (which isn't). */
    }

    /* 6. Convert xR to an integer */
    mN_done(u1, &p384_p);

    /* 7. Reduce xR mod n */
    ecdsa_mN_mod_n(u1);

    /* 8. Compare xR mod n to r */
    uint32_t diff = uN_diff(u1, r);
    if (diff == 0)
        return P384_SUCCESS;

    return P384_INVALID_SIGNATURE;
}
