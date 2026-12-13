/*
 * Path-covering testing of curve P-384 (ECDH and ECDSA)
 *
 * - reach every branch of p384-m.c (but one, see coverage.sh) through the
 *   public API only, with as few calls as possible
 * - deterministic: the RNG only returns the bytes each test gives it
 *
 * This is the suite that consttime.sh runs under MemSan and valgrind. That's
 * enough because they check each instruction that's reached with secret data,
 * whatever its value, and in constant-time code which instructions are
 * reached depends only on public data. Going through the public API
 * guarantees that secrets are marked as such (CT_POISON) along every path,
 * and coverage.sh checks that every path is reached. Each result is checked,
 * so that every build takes the paths that coverage.sh measured.
 *
 * Testing correctness (carries etc.) needs many more values: that's what the
 * other suites do.
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "p384-m.h"
#include "test-data.h"
#include "test-common.h"

#include <stdio.h>
#include <assert.h>
#include <string.h>

/*
 * RNG that returns the bytes given to rng_add() since rng_reset() (failing if
 * asked for more), and the return value given to rng_reset().
 */
static uint8_t rng_bytes[4 * CURVE_BYTES];
static unsigned rng_len, rng_drawn;
static int rng_ret;

static void rng_reset(int ret)
{
    rng_len = 0;
    rng_drawn = 0;
    rng_ret = ret;
}

static void rng_add(const uint8_t bytes[CURVE_BYTES])
{
    assert(rng_len + CURVE_BYTES <= sizeof rng_bytes);
    memcpy(rng_bytes + rng_len, bytes, CURVE_BYTES);
    rng_len += CURVE_BYTES;
}

/* check that the test drew all the bytes it set */
static void rng_check(void)
{
    assert(rng_drawn == rng_len);
}

int p384_generate_random(uint8_t *output, unsigned output_size)
{
    assert(output_size <= rng_len - rng_drawn);
    memcpy(output, rng_bytes + rng_drawn, output_size);
    rng_drawn += output_size;
    return rng_ret;
}

static void assert_gen_keypair(void)
{
    uint8_t priv[CURVE_BYTES], pub[2 * CURVE_BYTES];

    /* invalid scalars (0, then n): retry, then success */
    rng_reset(0);
    rng_add(priv_bad_0);
    rng_add(priv_bad_n);
    rng_add(ecdsa_priv);
    assert(p384_gen_keypair(priv, pub) == P384_SUCCESS);
    rng_check();
    /* not checking priv: it's still a secret for consttime.sh, and pub can
     * only be right if priv is */
    assert(memcmp(pub, ecdsa_pub, sizeof pub) == 0);

    /* failing RNG */
    rng_reset(42);
    rng_add(ecdsa_priv);
    assert(p384_gen_keypair(priv, pub) == P384_RANDOM_FAILED);
    rng_check();

    /* invalid scalar four times: give up */
    rng_reset(0);
    for (unsigned i = 0; i < 4; i++)
        rng_add(priv_bad_0);
    assert(p384_gen_keypair(priv, pub) == P384_RANDOM_FAILED);
    rng_check();
}

static void assert_ecdsa_sign(void)
{
    uint8_t sig[2 * CURVE_BYTES];

    /* hash shorter than n */
    rng_reset(0);
    rng_add(k256a);
    assert(p384_ecdsa_sign(sig, ecdsa_priv, h256a, sizeof h256a) == P384_SUCCESS);
    rng_check();
    assert(memcmp(sig, sig256a, sizeof sig) == 0);

    /* failing RNG */
    rng_reset(42);
    rng_add(k256a);
    assert(p384_ecdsa_sign(sig, ecdsa_priv, h256a, sizeof h256a) == P384_RANDOM_FAILED);
    rng_check();

    /* invalid private key (checked after r is computed) */
    rng_reset(0);
    rng_add(k256a);
    assert(p384_ecdsa_sign(sig, priv_bad_0, h256a, sizeof h256a) == P384_INVALID_PRIVKEY);
    rng_check();

    /* crafted hash (as long as n) to reach s == 0 */
    rng_reset(0);
    rng_add(k256a);
    assert(p384_ecdsa_sign(sig, ecdsa_priv, h256a_s0, sizeof h256a_s0) == P384_RANDOM_FAILED);
    rng_check();

    /* r == 0 can't be reached: it would take finding k with x(kG) = 0 mod n */
}

static void assert_ecdsa_verify(void)
{
    /* valid, hash longer than n */
    assert(p384_ecdsa_verify(sig512a, ecdsa_pub, h512a, sizeof h512a) == P384_SUCCESS);

    /* valid, with u1 == 0 */
    assert(p384_ecdsa_verify(sig_h0, ecdsa_pub, h0, sizeof h0) == P384_SUCCESS);

    /* r, s out of range */
    assert(p384_ecdsa_verify(sig_bad_r0, ecdsa_pub, h256a, sizeof h256a) == P384_INVALID_SIGNATURE);
    assert(p384_ecdsa_verify(sig_bad_s0, ecdsa_pub, h256a, sizeof h256a) == P384_INVALID_SIGNATURE);

    /* pub invalid (x out of range; ECDH does y) */
    assert(p384_ecdsa_verify(sig256a, pub_bad_xp, h256a, sizeof h256a) == P384_INVALID_PUBKEY);

    /* invalid signature, crafted hash that gives u1 G + u2 Q == 0 */
    assert(p384_ecdsa_verify(sig256a, ecdsa_pub, h256a_s0, sizeof h256a_s0) == P384_INVALID_SIGNATURE);

    /* invalid signature, crafted hash that gives u1 G == u2 Q */
    assert(p384_ecdsa_verify(sig256a, ecdsa_pub, h256a_double, sizeof h256a_double) == P384_INVALID_SIGNATURE);
}

static void assert_ecdh_shared(void)
{
    uint8_t sec[CURVE_BYTES];

    /* valid */
    assert(p384_ecdh_shared_secret(sec, ecdh0_d, ecdh0_o) == P384_SUCCESS);
    assert(memcmp(sec, ecdh0_z, sizeof sec) == 0);

    /* bad priv */
    assert(p384_ecdh_shared_secret(sec, priv_bad_0, ecdh0_o) == P384_INVALID_PRIVKEY);

    /* bad peer (y out of range; verify does x) */
    assert(p384_ecdh_shared_secret(sec, ecdh0_d, pub_bad_yp) == P384_INVALID_PUBKEY);
}

int main(void)
{
    PUTS("\np384-m path-covering test suite");

    RUN(assert_gen_keypair());
    RUN(assert_ecdsa_sign());
    RUN(assert_ecdsa_verify());
    RUN(assert_ecdh_shared());

    PUTS("PASSED");
}
