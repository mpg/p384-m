/*
 * See deps.sh - this provides an entry point for the linker.
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "p384-m.h"

/* dummy non-random version just to make the linker happy */
int p384_generate_random(uint8_t *output, unsigned output_size)
{
    for (unsigned i = 0; i < output_size; i++) {
        output[i] = 0;
    }

    return 0;
}

int p384_entry(void)
{
    uint8_t priv[48], pub[96], secret[48], sig[96], hash[32];

    p384_gen_keypair(priv, pub);
    p384_ecdh_shared_secret(secret, priv, pub);
    p384_ecdsa_sign(sig, priv, hash, sizeof hash);
    p384_ecdsa_verify(sig, pub, hash, sizeof hash);

    return 0;
}
