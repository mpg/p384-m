/*
 * Closed-box testing of curve P-384 (ECDH and ECDSA)
 *
 * - validate determinstic public functions against standard test vectors
 * - validate non-deterministic public functions against other functions
 * - exercise error cases that can be reached in a deterministic way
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
#include <stdlib.h>

static int rng_ret = 0;

/* test version based on stdlib - never do this in production! */
int p384_generate_random(uint8_t *output, unsigned output_size)
{
    for (unsigned i = 0; i < output_size; i++) {
        output[i] = (uint8_t) rand();
    }

    int ret = rng_ret;
    rng_ret = 0;
    return ret;
}

/* validate ecdsa_verify against one set of test vectors */
static void assert_ecdsa_verify_one(const uint8_t sig[2 * CURVE_BYTES],
                                    const uint8_t *hash, size_t hlen)
{
    int ret;

    /* valid */
    ret = p384_ecdsa_verify(sig, ecdsa_pub, hash, hlen);
    assert(ret == P384_SUCCESS);

    /* corrupt the first or last bit of r or s */
    uint8_t bad_sig[2 * CURVE_BYTES];

    memcpy(bad_sig, sig, sizeof bad_sig);
    bad_sig[0] ^= 0x80;
    ret = p384_ecdsa_verify(bad_sig, ecdsa_pub, hash, hlen);
    assert(ret == P384_INVALID_SIGNATURE);

    memcpy(bad_sig, sig, sizeof bad_sig);
    bad_sig[CURVE_BYTES - 1] ^= 0x01;
    ret = p384_ecdsa_verify(bad_sig, ecdsa_pub, hash, hlen);
    assert(ret == P384_INVALID_SIGNATURE);

    memcpy(bad_sig, sig, sizeof bad_sig);
    bad_sig[CURVE_BYTES] ^= 0x80;
    ret = p384_ecdsa_verify(bad_sig, ecdsa_pub, hash, hlen);
    assert(ret == P384_INVALID_SIGNATURE);

    memcpy(bad_sig, sig, sizeof bad_sig);
    bad_sig[2 * CURVE_BYTES - 1] ^= 0x01;
    ret = p384_ecdsa_verify(bad_sig, ecdsa_pub, hash, hlen);
    assert(ret == P384_INVALID_SIGNATURE);

    /* corrupt the first bit of hash (the last one may be truncated away) */
    uint8_t bad_hash[64];

    memcpy(bad_hash, hash, hlen);
    bad_hash[0] ^= 0x80;
    ret = p384_ecdsa_verify(sig, ecdsa_pub, bad_hash, hlen);
    assert(ret == P384_INVALID_SIGNATURE);
}

static void assert_ecdsa_verify(void)
{
    /* known-good values */
    assert_ecdsa_verify_one(sig160a, h160a, sizeof h160a);
    assert_ecdsa_verify_one(sig224a, h224a, sizeof h224a);
    assert_ecdsa_verify_one(sig256a, h256a, sizeof h256a);
    assert_ecdsa_verify_one(sig384a, h384a, sizeof h384a);
    assert_ecdsa_verify_one(sig512a, h512a, sizeof h512a);
    assert_ecdsa_verify_one(sig160b, h160b, sizeof h160b);
    assert_ecdsa_verify_one(sig224b, h224b, sizeof h224b);
    assert_ecdsa_verify_one(sig256b, h256b, sizeof h256b);
    assert_ecdsa_verify_one(sig384b, h384b, sizeof h384b);
    assert_ecdsa_verify_one(sig512b, h512b, sizeof h512b);
    assert_ecdsa_verify_one(sig_h0, h0, sizeof h0);

    /* r, s out of range */
    const size_t hlen = sizeof h256a;
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_r0, ecdsa_pub, h256a, hlen));
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_rn, ecdsa_pub, h256a, hlen));
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_rm, ecdsa_pub, h256a, hlen));
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_s0, ecdsa_pub, h256a, hlen));
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_sn, ecdsa_pub, h256a, hlen));
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig_bad_sm, ecdsa_pub, h256a, hlen));

    /* pub invalid (coordinates out of range) */
    assert(P384_INVALID_PUBKEY == p384_ecdsa_verify(sig256a, pub_bad_xp, h256a, hlen));
    assert(P384_INVALID_PUBKEY == p384_ecdsa_verify(sig256a, pub_bad_xm, h256a, hlen));
    assert(P384_INVALID_PUBKEY == p384_ecdsa_verify(sig256a, pub_bad_yp, h256a, hlen));
    assert(P384_INVALID_PUBKEY == p384_ecdsa_verify(sig256a, pub_bad_ym, h256a, hlen));

    /* invalid signature for crafted hash that gives u1 G + u2 Q == 0 */
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig256a, ecdsa_pub, h256a_s0, sizeof h256a_s0));

    /* invalid signature for crafted hash that gives u1 G == u2 Q */
    assert(P384_INVALID_SIGNATURE == p384_ecdsa_verify(sig256a, ecdsa_pub, h256a_double, sizeof h256a_double));
}

/* validate sign against verify */
static void assert_ecdsa_sign_one(const uint8_t *hash, size_t hlen)
{
    int ret;
    uint8_t sig[2 * CURVE_BYTES];

    ret = p384_ecdsa_sign(sig, ecdsa_priv, hash, hlen);
    assert(ret == P384_SUCCESS);
    assert(p384_ecdsa_verify(sig, ecdsa_pub, hash, hlen) == P384_SUCCESS);
}

static void assert_ecdsa_sign(void)
{
    assert_ecdsa_sign_one(h160a, sizeof h160a);
    assert_ecdsa_sign_one(h224a, sizeof h224a);
    assert_ecdsa_sign_one(h256a, sizeof h256a);
    assert_ecdsa_sign_one(h384a, sizeof h384a);
    assert_ecdsa_sign_one(h512a, sizeof h512a);
    assert_ecdsa_sign_one(h160b, sizeof h160b);
    assert_ecdsa_sign_one(h224b, sizeof h224b);
    assert_ecdsa_sign_one(h256b, sizeof h256b);
    assert_ecdsa_sign_one(h384b, sizeof h384b);
    assert_ecdsa_sign_one(h512b, sizeof h512b);
    assert_ecdsa_sign_one(h0, sizeof h0);

    /* bad priv (out-of-range) */
    uint8_t sig[2 * CURVE_BYTES];
    assert(P384_INVALID_PRIVKEY == p384_ecdsa_sign(sig, priv_bad_0, h256a, sizeof h256a));
    assert(P384_INVALID_PRIVKEY == p384_ecdsa_sign(sig, priv_bad_n, h256a, sizeof h256a));
    assert(P384_INVALID_PRIVKEY == p384_ecdsa_sign(sig, priv_bad_m, h256a, sizeof h256a));

    /* failing RNG */
    rng_ret = 42;
    assert(P384_RANDOM_FAILED == p384_ecdsa_sign(sig, ecdsa_priv, h256a, sizeof h256a));
}

/* validate ecdh_shared_secret() against one test vector */
static void assert_ecdh_shared_one(const uint8_t refsec[CURVE_BYTES],
                                   const uint8_t priv[CURVE_BYTES],
                                   const uint8_t pub[2 * CURVE_BYTES])
{
    uint8_t sec[CURVE_BYTES];
    int ret = p384_ecdh_shared_secret(sec, priv, pub);
    assert(ret == P384_SUCCESS);
    assert(memcmp(sec, refsec, sizeof sec) == P384_SUCCESS);
}

static void assert_ecdh_shared(void)
{
    assert_ecdh_shared_one(ecdh0_z, ecdh0_d, ecdh0_o);
    assert_ecdh_shared_one(ecdh1_z, ecdh1_d, ecdh1_o);
    assert_ecdh_shared_one(ecdh2_z, ecdh2_d, ecdh2_o);
    assert_ecdh_shared_one(ecdh3_z, ecdh3_d, ecdh3_o);
    assert_ecdh_shared_one(ecdh4_z, ecdh4_d, ecdh4_o);
    assert_ecdh_shared_one(ecdh5_z, ecdh5_d, ecdh5_o);
    assert_ecdh_shared_one(ecdh6_z, ecdh6_d, ecdh6_o);
    assert_ecdh_shared_one(ecdh7_z, ecdh7_d, ecdh7_o);
    assert_ecdh_shared_one(ecdh8_z, ecdh8_d, ecdh8_o);
    assert_ecdh_shared_one(ecdh9_z, ecdh9_d, ecdh9_o);

    /* bad priv (out-of-range) */
    uint8_t sec[CURVE_BYTES];
    assert(P384_INVALID_PRIVKEY == p384_ecdh_shared_secret(sec, priv_bad_0, ecdh0_o));
    assert(P384_INVALID_PRIVKEY == p384_ecdh_shared_secret(sec, priv_bad_n, ecdh0_o));
    assert(P384_INVALID_PRIVKEY == p384_ecdh_shared_secret(sec, priv_bad_m, ecdh0_o));

    /* bad peer (out-of-range coordinates) */
    assert(P384_INVALID_PUBKEY == p384_ecdh_shared_secret(sec, ecdh0_d, pub_bad_xp));
    assert(P384_INVALID_PUBKEY == p384_ecdh_shared_secret(sec, ecdh0_d, pub_bad_xm));
    assert(P384_INVALID_PUBKEY == p384_ecdh_shared_secret(sec, ecdh0_d, pub_bad_yp));
    assert(P384_INVALID_PUBKEY == p384_ecdh_shared_secret(sec, ecdh0_d, pub_bad_ym));
}

/* validate gen_keypair() against ecdh_shared_secret() */
static void assert_gen_keypair_one(void)
{
    int ret;
    uint8_t a_priv[CURVE_BYTES], a_pub[2 * CURVE_BYTES], a_sec[CURVE_BYTES];
    uint8_t b_priv[CURVE_BYTES], b_pub[2 * CURVE_BYTES], b_sec[CURVE_BYTES];

    ret = p384_gen_keypair(a_priv, a_pub);
    assert(ret == P384_SUCCESS);

    ret = p384_gen_keypair(b_priv, b_pub);
    assert(ret == P384_SUCCESS);

    ret = p384_ecdh_shared_secret(a_sec, a_priv, b_pub);
    assert(ret == P384_SUCCESS);

    ret = p384_ecdh_shared_secret(b_sec, b_priv, a_pub);
    assert(ret == P384_SUCCESS);

    assert(memcmp(a_sec, b_sec, sizeof a_sec) == P384_SUCCESS);
}

static void assert_gen_keypair(void)
{
    for (unsigned i = 0; i < 5; i++)
        assert_gen_keypair_one();

    /* failing RNG */
    uint8_t priv[CURVE_BYTES], pub[2 * CURVE_BYTES];
    rng_ret = 42;
    assert(P384_RANDOM_FAILED == p384_gen_keypair(priv, pub));
}

int main(void)
{
    PUTS("\np384-m closed-box test suite");

    RUN(assert_ecdsa_verify());
    RUN(assert_ecdsa_sign());

    RUN(assert_ecdh_shared());
    RUN(assert_gen_keypair());

    PUTS("PASSED");
}
