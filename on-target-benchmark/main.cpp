/*
 * On-target benchmark program for p384-m using Mbed OS.
 */
#include "mbed.h"
#include <string.h>

extern "C" {
#include "p384-m.h"
}

/* test version based on stdlib - never do this in production! */
int p384_generate_random(uint8_t *output, unsigned output_size)
{
    for (unsigned i = 0; i < output_size; i++) {
        output[i] = (uint8_t) rand();
    }

    return 0;
}

Timer t;
int total_ms = 0;

#define FMT "%10s: %5d ms\n"

#define TIMEIT(NAME, CODE)          \
    t.reset();                      \
    t.start();                      \
    CODE;                           \
    t.stop();                       \
    total_ms += t.read_ms();        \
    printf(FMT, NAME, t.read_ms());

int main()
{
    uint8_t priv[48], pub[96], secret[48], sig[96], hash[32];

    /* any fixed value; an all-zero hash would skip half of verify */
    memset(hash, 0xa5, sizeof hash);

    puts("\np384-m benchmark");
    TIMEIT("Keygen", p384_gen_keypair(priv, pub));
    TIMEIT("ECDH", p384_ecdh_shared_secret(secret, priv, pub));
    TIMEIT("Sign", p384_ecdsa_sign(sig, priv, hash, sizeof hash));
    TIMEIT("Verify", p384_ecdsa_verify(sig, pub, hash, sizeof hash));

    /* The total is useful for quick comparisons.
     *
     * It also happens to represent the computation time for a mutually
     * authenticated TLS handshake with directly-trusted certs or raw public
     * keys (with actual cert chains there are extra signature verifications).
     */
    printf(FMT, "Total", total_ms);
}
