/*
 * Open-box testing of curve P-384 (ECDH and ECDSA)
 *
 * - unit-tests for static functions (by including the C file)
 * - tests using a fixed RNG (and knowledge of how it's used)
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "p384-m.c"
#include "test-data.h"
#include "test-common.h"

#if CURVE_BYTES != BYTES
#error "test-data.h was generated for another curve"
#endif

#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <stdlib.h>

static void assert_add(const uint32_t x[LIMBS], const uint32_t y[LIMBS],
                       const uint32_t z[LIMBS], uint32_t c)
{
    uint32_t myz[LIMBS];
    uint32_t myc = uN_add(myz, x, y);
    assert(memcmp(myz, z, sizeof myz) == 0);
    assert(myc == c);
}

static void assert_sub(const uint32_t x[LIMBS], const uint32_t y[LIMBS],
                       const uint32_t z[LIMBS], uint32_t c)
{
    uint32_t myz[LIMBS];
    uint32_t myc = uN_sub(myz, x, y);
    assert(memcmp(myz, z, sizeof myz) == 0);
    assert(myc == c);
}

/* Boundary values for 32-bit add/sub, including the 16-bit halves */
static const uint32_t addsub_vals[] = {
    0x00000000, 0x00000001, 0x00007fff, 0x00008000, 0x0000fffe, 0x0000ffff,
    0x00010000, 0x00010001, 0x7fffffff, 0x80000000, 0x8000ffff, 0xffff0000,
    0xfffeffff, 0xffff7fff, 0xfffffffe, 0xffffffff,
};

static void assert_addc_subc(void)
{
    const unsigned n = sizeof addsub_vals / sizeof addsub_vals[0];

    for (unsigned i = 0; i < n; i++) {
        for (unsigned j = 0; j < n; j++) {
            for (uint32_t c = 0; c <= 1; c++) {
                const uint32_t x = addsub_vals[i], y = addsub_vals[j];
                uint32_t z, ret;

                const uint64_t sum = (uint64_t) x + y + c;
                ret = u32_addc(x, y, &z, c);
                assert(z == (uint32_t) sum);
                assert(ret == (uint32_t) (sum >> 32));

                const uint64_t diff = (uint64_t) x - y - c;
                ret = u32_subc(x, y, &z, c);
                assert(z == (uint32_t) diff);
                assert(ret == ((uint64_t) x < (uint64_t) y + c ? 1u : 0u));
            }
        }
    }
}

static void assert_cmov(void)
{
    uint32_t z[LIMBS];
    memcpy(z, r, sizeof z);
    uN_cmov(z, s, 0u);
    assert(memcmp(z, r, sizeof z) == 0);
    uN_cmov(z, s, 1u);
    assert(memcmp(z, s, sizeof z) == 0);
}

static void assert_ubytes(void)
{
    uint32_t z[LIMBS];
    uN_from_bytes(z, rbytes);
    assert(memcmp(z, r, sizeof z) == 0);

    uint8_t p[BYTES];
    uN_to_bytes(p, r);
    assert(memcmp(p, rbytes, sizeof p) == 0);
}

static const uint16_t ma64_half[] = {
    0x0000,
    0x0001,
    0xfffe,
    0xffff,
};

static const uint32_t ma64_full[] = {
    0x00000000,
    0x00000001,
    0xfffffffe,
    0xffffffff,
};

#define ARRLEN(x)       (sizeof x / sizeof x[0])

static void assert_muladd64(void)
{
    for (unsigned i = 0; i < ARRLEN(ma64_half); i++)
        for (unsigned j = 0; j < ARRLEN(ma64_half); j++)
            for (unsigned k = 0; k < ARRLEN(ma64_half); k++)
                for (unsigned l = 0; l < ARRLEN(ma64_half); l++)
                    for (unsigned m = 0; m < ARRLEN(ma64_full); m++)
                        for (unsigned n = 0; n < ARRLEN(ma64_full); n++)
                        {
                            uint32_t x = ((uint32_t) ma64_half[i] << 16)
                                                   + ma64_half[j];
                            uint32_t y = ((uint32_t) ma64_half[k] << 16)
                                                   + ma64_half[l];
                            uint32_t z = ma64_full[m];
                            uint32_t t = ma64_full[n];

                            uint64_t u = u32_muladd64(x, y, z, t);
                            uint64_t v = (uint64_t) x * y + z + t;
                            assert(u == v);
                        }
}

static void assert_madd(void)
{
    uint32_t z[LIMBS];

    /* x + y < p */
    mN_add(z, p384_n.m, word, &p384_p);
    assert(memcmp(z, npwmp, sizeof z) == 0);

    /* p <= x + y < 2^BITS */
    mN_add(z, p384_n.m, bmid, &p384_p);
    assert(memcmp(z, npbmp, sizeof z) == 0);

    /* x + y >= 2^BITS */
    mN_add(z, p384_n.m, p384_n.m, &p384_p);
    assert(memcmp(z, npnmp, sizeof z) == 0);
}

static void assert_msub(void)
{
    uint32_t z[LIMBS];

    /* x > y */
    mN_sub(z, one, zero, &p384_p);
    assert(memcmp(z, one, sizeof z) == 0);

    /* x == y */
    mN_sub(z, one, one, &p384_p);
    assert(memcmp(z, zero, sizeof z) == 0);

    /* x < y by few */
    mN_sub(z, zero, one, &p384_p);
    assert(memcmp(z, pm1, sizeof z) == 0);

    /* x < y by far */
    mN_sub(z, zero, pm1, &p384_p);
    assert(memcmp(z, one, sizeof z) == 0);
}

static void assert_mmul(void)
{
    uint32_t z[LIMBS];

    mN_mul(z, r, s, &p384_p);
    assert(memcmp(z, rsRip, sizeof z) == 0);

    mN_mul(z, r, s, &p384_n);
    assert(memcmp(z, rsRin, sizeof z) == 0);
}

static void assert_prep_mul_done(void)
{
    uint32_t rm[LIMBS], sm[LIMBS], z[LIMBS];

    /* mod p */
    memcpy(rm, r, sizeof rm);
    memcpy(sm, s, sizeof rm);

    mN_prep(rm, &p384_p);
    mN_prep(sm, &p384_p);

    mN_mul(z, rm, sm, &p384_p);

    mN_done(z, &p384_p);

    assert(memcmp(z, rtsmp, sizeof z) == 0);

    /* mod n */
    memcpy(rm, r, sizeof rm);
    memcpy(sm, s, sizeof rm);

    mN_prep(rm, &p384_n);
    mN_prep(sm, &p384_n);

    mN_mul(z, rm, sm, &p384_n);

    mN_done(z, &p384_n);

    assert(memcmp(z, rtsmn, sizeof z) == 0);
}

static void assert_inv(void)
{
    uint32_t rm[LIMBS], z[LIMBS];

    memcpy(rm, r, sizeof rm);
    mN_prep(rm, &p384_p);
    mN_inv(z, rm, &p384_p);
    mN_done(z, &p384_p);
    assert(memcmp(z, rip, sizeof z) == 0);

    memcpy(rm, r, sizeof rm);
    mN_prep(rm, &p384_n);
    mN_inv(z, rm, &p384_n);
    mN_done(z, &p384_n);
    assert(memcmp(z, rin, sizeof z) == 0);

    /* Special case: rm == 0 */
    mN_set32(rm, 0, &p384_p);
    mN_inv(z, rm, &p384_p);
    mN_done(z, &p384_p);
    assert(memcmp(z, zero, sizeof z) == 0);
}

static void assert_mbytes(void)
{
    int ret;
    uint32_t z[LIMBS];
    uint8_t p[BYTES];

    /* mod p */
    ret = mN_from_bytes(z, rbytes, &p384_p);
    assert(ret == 0);
    assert(memcmp(z, rmontp, sizeof z) == 0);

    mN_to_bytes(p, z, &p384_p);
    assert(memcmp(p, rbytes, sizeof p) == 0);

    /* mod n */
    ret = mN_from_bytes(z, rbytes, &p384_n);
    assert(ret == 0);
    assert(memcmp(z, rmontn, sizeof z) == 0);

    mN_to_bytes(p, z, &p384_n);
    assert(memcmp(p, rbytes, sizeof p) == 0);

    /* too large by one, mod p and n */
    uN_to_bytes(p, p384_p.m);
    ret = mN_from_bytes(z, p, &p384_p);
    assert(ret == -1);

    uN_to_bytes(p, p384_n.m);
    ret = mN_from_bytes(z, p, &p384_n);
    assert(ret == -1);
}

static void assert_pt_params(void)
{
    uint32_t z[LIMBS];

    uN_cmov(z, p384_b, 1);
    mN_done(z, &p384_p);
    assert(memcmp(z, b_raw, sizeof z) == 0);

    uN_cmov(z, p384_gx, 1);
    mN_done(z, &p384_p);
    assert(memcmp(z, gx_raw, sizeof z) == 0);

    uN_cmov(z, p384_gy, 1);
    mN_done(z, &p384_p);
    assert(memcmp(z, gy_raw, sizeof z) == 0);
}

static void assert_pt_check(void)
{
    assert(point_check(p384_gx, p384_gy) == 0);

    assert(point_check(p384_gx, p384_gx) != 0);
    assert(point_check(p384_gy, p384_gx) != 0);
    assert(point_check(p384_gy, p384_gy) != 0);
}

static void assert_pt_affine(void)
{
    uint32_t x[LIMBS], y[LIMBS], z[LIMBS];

    uN_cmov(x, jac_gx, 1);
    uN_cmov(y, jac_gy, 1);
    uN_cmov(z, jac_gz, 1);

    point_to_affine(x, y, z);

    assert(memcmp(x, p384_gx, sizeof x) == 0);
    assert(memcmp(y, p384_gy, sizeof y) == 0);

    /* Special case: z == 0 (that is, input point is 0) */
    mN_set32(x, 1, &p384_p);
    mN_set32(y, 1, &p384_p);
    mN_set32(z, 0, &p384_p);

    point_to_affine(x, y, z);

    assert(memcmp(x, zero, sizeof x) == 0);
    assert(memcmp(y, zero, sizeof y) == 0);
}

static void assert_pt_double(void)
{
    uint32_t dx[LIMBS], dy[LIMBS], dz[LIMBS];

    uN_cmov(dx, jac_gx, 1);
    uN_cmov(dy, jac_gy, 1);
    uN_cmov(dz, jac_gz, 1);

    point_double(dx, dy, dz);

    point_to_affine(dx, dy, dz);
    mN_done(dx, &p384_p);
    mN_done(dy, &p384_p);

    assert(memcmp(dx, g2x, sizeof dx) == 0);
    assert(memcmp(dy, g2y, sizeof dy) == 0);
}

static void assert_pt_add(void)
{
    uint32_t tx[LIMBS], ty[LIMBS], tz[LIMBS], mg2x[LIMBS], mg2y[LIMBS];

    uN_cmov(mg2x, g2x, 1);
    uN_cmov(mg2y, g2y, 1);
    mN_prep(mg2x, &p384_p);
    mN_prep(mg2y, &p384_p);

    uN_cmov(tx, jac_gx, 1);
    uN_cmov(ty, jac_gy, 1);
    uN_cmov(tz, jac_gz, 1);

    point_add(tx, ty, tz, mg2x, mg2y);

    point_to_affine(tx, ty, tz);
    mN_done(tx, &p384_p);
    mN_done(ty, &p384_p);

    assert(memcmp(tx, g3x, sizeof tx) == 0);
    assert(memcmp(ty, g3y, sizeof ty) == 0);
}

static void assert_pt_add_or_double(void)
{
    uint32_t rx[LIMBS], ry[LIMBS], mx[LIMBS], my[LIMBS];

    /* r = 2G + G (generic addition) */
    uN_cmov(mx, g2x, 1);
    uN_cmov(my, g2y, 1);
    mN_prep(mx, &p384_p);
    mN_prep(my, &p384_p);

    point_add_or_double_leaky(rx, ry, mx, my, p384_gx, p384_gy);

    mN_done(rx, &p384_p);
    mN_done(ry, &p384_p);

    assert(memcmp(rx, g3x, sizeof rx) == 0);
    assert(memcmp(ry, g3y, sizeof ry) == 0);

    /* r = G + G (double) */
    point_add_or_double_leaky(rx, ry, p384_gx, p384_gy, p384_gx, p384_gy);

    mN_done(rx, &p384_p);
    mN_done(ry, &p384_p);

    assert(memcmp(rx, g2x, sizeof rx) == 0);
    assert(memcmp(ry, g2y, sizeof ry) == 0);

    /* r = (-G) + G (zero) */
    uN_cmov(my, g1yn, 1);
    mN_prep(my, &p384_p);

    point_add_or_double_leaky(rx, ry, p384_gx, my, p384_gx, p384_gy);

    mN_done(rx, &p384_p);
    mN_done(ry, &p384_p);

    assert(memcmp(rx, zero, sizeof rx) == 0);
    assert(memcmp(ry, zero, sizeof rx) == 0);
}

static void assert_pt_bytes(void)
{
    uint8_t p[2 * BYTES];
    uint32_t x[LIMBS], y[LIMBS];
    int ret;

    /* valid */
    ret = point_from_bytes(x, y, gbytes);
    assert(ret == 0);
    assert(memcmp(x, p384_gx, sizeof x) == 0);
    assert(memcmp(y, p384_gy, sizeof y) == 0);

    point_to_bytes(p, x, y);
    assert(memcmp(p, gbytes, sizeof p) == 0);

    /* invalid: x or y too big, (x, y) not on curve */
    uN_to_bytes(p, p384_p.m);
    ret = point_from_bytes(x, y, p);
    assert(ret != 0);

    uN_to_bytes(p, one);
    uN_to_bytes(p + BYTES, p384_p.m);
    ret = point_from_bytes(x, y, p);
    assert(ret != 0);

    uN_to_bytes(p, one);
    uN_to_bytes(p + BYTES, one);
    ret = point_from_bytes(x, y, p);
    assert(ret != 0);
}

static void assert_scalar_mult(void)
{
    uint32_t x[LIMBS], y[LIMBS], k[LIMBS], xx[LIMBS], yy[LIMBS];

    /* 1 * g */
    uN_set32(k, 1);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    assert(memcmp(x, p384_gx, sizeof x) == 0);
    assert(memcmp(y, p384_gy, sizeof y) == 0);

    /* 2 * g */
    uN_set32(k, 2);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, g2x, sizeof x) == 0);
    assert(memcmp(y, g2y, sizeof y) == 0);

    /* 3 * g */
    uN_set32(k, 3);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, g3x, sizeof x) == 0);
    assert(memcmp(y, g3y, sizeof y) == 0);

    /* (n-1) * g */
    uN_sub(k, p384_n.m, one);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, gx_raw, sizeof x) == 0);
    assert(memcmp(y, g1yn, sizeof y) == 0);

    /* (n-2) * g */
    uN_sub(k, k, one);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, g2x, sizeof x) == 0);
    assert(memcmp(y, g2yn, sizeof y) == 0);

    /* (n-3) * g */
    uN_sub(k, k, one);
    scalar_mult(x, y, p384_gx, p384_gy, k);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, g3x, sizeof x) == 0);
    assert(memcmp(y, g3yn, sizeof y) == 0);

    /* rG then s(rG) */
    scalar_mult(x, y, p384_gx, p384_gy, r);
    uN_cmov(xx, x, 1);
    uN_cmov(yy, y, 1);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, rgx, sizeof x) == 0);
    assert(memcmp(y, rgy, sizeof y) == 0);

    scalar_mult(x, y, xx, yy, s);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, rsgx, sizeof x) == 0);
    assert(memcmp(y, rsgy, sizeof y) == 0);

    /* sG then r(sG) */
    scalar_mult(x, y, p384_gx, p384_gy, s);
    uN_cmov(xx, x, 1);
    uN_cmov(yy, y, 1);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, sgx, sizeof x) == 0);
    assert(memcmp(y, sgy, sizeof y) == 0);

    scalar_mult(x, y, xx, yy, r);
    mN_done(x, &p384_p);
    mN_done(y, &p384_p);
    assert(memcmp(x, rsgx, sizeof x) == 0);
    assert(memcmp(y, rsgy, sizeof y) == 0);
}

static void assert_sbytes(void)
{
    uint32_t z[LIMBS];

    uint8_t p[BYTES] = { 0 };
    assert(scalar_from_bytes(z, p) == -1);

    p[BYTES - 1] = 1;
    assert(scalar_from_bytes(z, p) == 0);
    assert(memcmp(z, one, sizeof z) == 0);

    uN_cmov(z, p384_n.m, 1);
    uN_to_bytes(p, z);
    assert(scalar_from_bytes(z, p) == -1);

    uN_sub(z, p384_n.m, one);
    uN_to_bytes(p, z);
    assert(scalar_from_bytes(z, p) == 0);

    assert(scalar_from_bytes(z, rbytes) == 0);
    assert(memcmp(z, r, sizeof z) == 0);
}

/*
 * RNG for testing - may optionally return fixed bytes at the beginning
 */
static uint8_t fixed[4 * BYTES];
static unsigned nb_fixed, nb_drawn;
static int fixed_ret;

static void fix_rng(const uint8_t *bytes, unsigned nb_bytes, int retval)
{
    assert(nb_bytes <= sizeof fixed);
    if (bytes != NULL) {
        memcpy(fixed, bytes, nb_bytes);
    } else {
        memset(fixed, 0, nb_bytes);
    }
    nb_fixed = nb_bytes;
    nb_drawn = 0;
    fixed_ret = retval;
}

static void unfix_rng(void)
{
    nb_fixed = 0;
    nb_drawn = 0;
    fixed_ret = 0;
}

int p384_generate_random(uint8_t *output, unsigned output_size)
{
    unsigned output_offset = 0;

    while (output_offset < output_size && nb_drawn < nb_fixed) {
        output[output_offset++] = fixed[nb_drawn++];
    }

    while (output_offset < output_size) {
        output[output_offset++] = (uint8_t) rand();
        nb_drawn++;
    }

    return fixed_ret;
}

static void printout(char *name, uint8_t *p, unsigned len,
                     unsigned drawn, int ret)
{
    printf("%s: ", name);
    for (unsigned i = 0; i < len; i++)
        printf("%02x", p[i]);
    printf(" (%d, %d)\n", drawn, ret);
}

static void assert_rng_for_tests(void)
{
    uint8_t out[80], fix[64];
    int ret;

    for (uint8_t i = 0; i < 64; i++)
        fix[i] = i;

    ret = p384_generate_random(out, 80);
    printout("rnd", out, 32, nb_drawn, ret);
    assert(ret == 0);

    fix_rng(fix, 32, -1);
    ret = p384_generate_random(out, 80);
    //printout("f32", out, 80, nb_drawn, ret);
    assert(memcmp(fix, out, 32) == 0);
    assert(ret == -1);

    unfix_rng();
    ret = p384_generate_random(out, 80);
    //printout("rnd", out, 80, nb_drawn, ret);
    assert(ret == 0);

    fix_rng(fix, 64, 0);
    ret = p384_generate_random(out, 32);
    ret = p384_generate_random(out + 32, 32);
    ret = p384_generate_random(out + 64, 16);
    //printout("f64", out, 80, nb_drawn, ret);
    assert(memcmp(fix, out, 32) == 0);

    unfix_rng();
    ret = p384_generate_random(out, 80);
    //printout("rnd", out, 80, nb_drawn, ret);
    assert(ret == 0);
}

/*
 * ECDH functions
 */

static void assert_gen_keypair(void)
{
    int ret;
    uint8_t priv[BYTES], pub[2 * BYTES];

    /* non-random RNG - always zero */
    fix_rng(NULL, sizeof fixed, 0);
    ret = p384_gen_keypair(priv, pub);
    assert(ret == -1);

    /* unlucky RNG, need to retry */
    memset(pub, 0, BYTES);
    uN_to_bytes(pub + BYTES, p384_n.m);
    fix_rng(pub, 2 * BYTES, 0);
    ret = p384_gen_keypair(priv, pub);
    assert(ret == 0);
    assert(nb_drawn == 3 * BYTES);
}

/*
 * ECDSA
 */

static void assert_ecdsa_mod_n(void)
{
    uint32_t z[LIMBS];

    /* less than n */
    uN_cmov(z, r, 1);
    ecdsa_mN_mod_n(z);
    assert(memcmp(z, r, sizeof z) == 0);

    /* just less than n: equal to n-1 */
    uN_cmov(z, nm1, 1);
    ecdsa_mN_mod_n(z);
    assert(memcmp(z, nm1, sizeof z) == 0);

    /* equal to n */
    uN_cmov(z, p384_n.m, 1);
    ecdsa_mN_mod_n(z);
    assert(memcmp(z, zero, sizeof z) == 0);

    /* larger than n */
    uN_cmov(z, p384_p.m, 1);
    ecdsa_mN_mod_n(z);
    assert(memcmp(z, pmn, sizeof z) == 0);
}

static void assert_ecdsa_from_hash(void)
{
    uint32_t z[LIMBS];

    ecdsa_mN_from_hash(z, h160a, sizeof h160a);
    assert(memcmp(z, h160a_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h224a, sizeof h224a);
    assert(memcmp(z, h224a_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h256a, sizeof h256a);
    assert(memcmp(z, h256a_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h384a, sizeof h384a);
    assert(memcmp(z, h384a_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h512a, sizeof h512a);
    assert(memcmp(z, h512a_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h160b, sizeof h160b);
    assert(memcmp(z, h160b_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h224b, sizeof h224b);
    assert(memcmp(z, h224b_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h256b, sizeof h256b);
    assert(memcmp(z, h256b_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h384b, sizeof h384b);
    assert(memcmp(z, h384b_e, sizeof z) == 0);

    ecdsa_mN_from_hash(z, h512b, sizeof h512b);
    assert(memcmp(z, h512b_e, sizeof z) == 0);
}

static void assert_ecdsa_sign_one(const uint8_t k[BYTES], const uint8_t sigref[2 * BYTES],
                                  const uint8_t *hash, size_t hlen)
{
    int ret;
    uint8_t sig[2 * BYTES];

    fix_rng(k, BYTES, 0);
    ret = p384_ecdsa_sign(sig, ecdsa_priv, hash, hlen);
    assert(ret == 0);
    assert(memcmp(sig, sigref, sizeof sig) == 0);
}

static void assert_ecdsa_sign(void)
{
    /* known values */
    assert_ecdsa_sign_one(k160a, sig160a, h160a, sizeof h160a);
    assert_ecdsa_sign_one(k224a, sig224a, h224a, sizeof h224a);
    assert_ecdsa_sign_one(k256a, sig256a, h256a, sizeof h256a);
    assert_ecdsa_sign_one(k384a, sig384a, h384a, sizeof h384a);
    assert_ecdsa_sign_one(k512a, sig512a, h512a, sizeof h512a);
    assert_ecdsa_sign_one(k160b, sig160b, h160b, sizeof h160b);
    assert_ecdsa_sign_one(k224b, sig224b, h224b, sizeof h224b);
    assert_ecdsa_sign_one(k256b, sig256b, h256b, sizeof h256b);
    assert_ecdsa_sign_one(k384b, sig384b, h384b, sizeof h384b);
    assert_ecdsa_sign_one(k512b, sig512b, h512b, sizeof h512b);

    uint8_t sig[2 * BYTES];
    int ret;

    /* non-random RNG */
    fix_rng(NULL, sizeof fixed, 0);
    ret = p384_ecdsa_sign(sig, ecdsa_priv, h256a, sizeof h256a);
    assert(ret == -1);

    /* unlucky RNG, need to retry */
    memset(sig, 0, BYTES);
    uN_to_bytes(sig + BYTES, p384_n.m);
    fix_rng(sig, 2 * BYTES, 0);
    ret = p384_ecdsa_sign(sig, ecdsa_priv, h256a, sizeof h256a);
    assert(ret == 0);
    assert(nb_drawn == 3 * BYTES);

    /* invalid private key (checked after r is computed): r erased from sig */
    memset(sig, 42, sizeof sig);
    fix_rng(k256a, BYTES, 0);
    ret = p384_ecdsa_sign(sig, priv_bad_0, h256a, sizeof h256a);
    assert(ret == P384_INVALID_PRIVKEY);
    for (unsigned i = 0; i < BYTES; i++) {
        assert(sig[i] == 0 && sig[i + BYTES] == 42);
    }

    /* crafted hash value to reach s == 0 */
    memset(sig, 42, sizeof sig);
    fix_rng(k256a, BYTES, 0);
    ret = p384_ecdsa_sign(sig, ecdsa_priv, h256a_s0, sizeof h256a_s0);
    assert(ret == P384_RANDOM_FAILED);
    for (unsigned i = 0; i < BYTES; i++) {
        assert(sig[i] == 0 && sig[i + BYTES] == 42);
    }
}

int main(void)
{
    PUTS("\np384-m open-box test suite");

    /* testing the test RNG */
    RUN(assert_rng_for_tests());

    /* uN */
    RUN(assert_add(r, s, rps, 0u));
    RUN(assert_sub(r, s, rms, 0u));
    RUN(assert_sub(s, r, smr, 1u));
    RUN(assert_addc_subc());
    RUN(assert_cmov());
    RUN(assert_ubytes());

    /* 64-bit multiply */
    RUN(assert_muladd64());

    /* mN */
    RUN(assert_madd());
    RUN(assert_msub());
    RUN(assert_mmul());
    RUN(assert_prep_mul_done());
    RUN(assert_inv());
    RUN(assert_mbytes());

    /* point */
    RUN(assert_pt_params());
    RUN(assert_pt_check());
    RUN(assert_pt_affine());
    RUN(assert_pt_double());
    RUN(assert_pt_add());
    RUN(assert_pt_add_or_double());
    RUN(assert_pt_bytes());

    /* scalar */
    RUN(assert_scalar_mult());
    RUN(assert_sbytes());

    /* ecdh */
    RUN(assert_gen_keypair());

    /* ecdsa */
    RUN(assert_ecdsa_mod_n());
    RUN(assert_ecdsa_from_hash());
    RUN(assert_ecdsa_sign());

    PUTS("PASSED");
}
