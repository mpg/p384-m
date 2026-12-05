/*
 * Dummy program for on-host profiling.
 * See prof-vg.sh, prof-g.sh, prof-gpt.sh
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include <stdlib.h>
#include <string.h>

#include "p384-m.h"

/* test version based on stdlib - never do this in production! */
int p384_generate_random(uint8_t *output, unsigned output_size)
{
    for (unsigned i = 0; i < output_size; i++) {
        output[i] = (uint8_t) rand();
    }

    return 0;
}

#if !defined(TIMES)
#define TIMES 1
#endif

int main(void)
{
    uint8_t priv[48], pub[96], secret[48], sig[96], hash[32];
    int ret = 0;

    /* any fixed value; an all-zero hash would skip half of verify */
    memset(hash, 0xa5, sizeof hash);

    for (unsigned i = 0; i < TIMES; i++)
    {
        ret |= p384_gen_keypair(priv, pub);
        ret |= p384_ecdh_shared_secret(secret, priv, pub);
        ret |= p384_ecdsa_sign(sig, priv, hash, sizeof hash);
        ret |= p384_ecdsa_verify(sig, pub, hash, sizeof hash);
    }

    return ret;
}
