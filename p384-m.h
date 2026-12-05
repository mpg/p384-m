/*
 * Interface of curve P-384 (ECDH and ECDSA)
 *
 * Author: Manuel Pégourié-Gonnard.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */
#ifndef P384_M_H
#define P384_M_H

#include <stdint.h>
#include <stddef.h>

/* Status codes */
#define P384_SUCCESS            0
#define P384_RANDOM_FAILED      -1
#define P384_INVALID_PUBKEY     -2
#define P384_INVALID_PRIVKEY    -3
#define P384_INVALID_SIGNATURE  -4

#ifdef __cplusplus
extern "C" {
#endif

/*
 * RNG function - must be provided externally and be cryptographically secure.
 *
 * in: output - must point to a writable buffer of at least output_size bytes.
 *     output_size - the number of random bytes to write to output.
 * out: output is filled with output_size random bytes.
 *      return 0 on success, non-zero on errors.
 */
extern int p384_generate_random(uint8_t * output, unsigned output_size);

/*
 * ECDH/ECDSA generate key pair
 *
 * [in] draws from p384_generate_random()
 * [out] priv: on success, holds the private key, as a big-endian integer
 * [out] pub: on success, holds the public key, as two big-endian integers
 *
 * return:  P384_SUCCESS on success
 *          P384_RANDOM_FAILED on failure
 */
int p384_gen_keypair(uint8_t priv[48], uint8_t pub[96]);

/*
 * ECDH compute shared secret
 *
 * [out] secret: on success, holds the shared secret, as a big-endian integer
 * [in] priv: our private key as a big-endian integer
 * [in] pub: the peer's public key, as two big-endian integers
 *
 * return:  P384_SUCCESS on success
 *          P384_INVALID_PRIVKEY if priv is invalid
 *          P384_INVALID_PUBKEY if pub is invalid
 */
int p384_ecdh_shared_secret(uint8_t secret[48],
                            const uint8_t priv[48], const uint8_t pub[96]);

/*
 * ECDSA sign
 *
 * [in] draws from p384_generate_random()
 * [out] sig: on success, holds the signature, as two big-endian integers
 * [in] priv: our private key as a big-endian integer
 * [in] hash: the hash of the message to be signed
 * [in] hlen: the size of hash in bytes
 *
 * return:  P384_SUCCESS on success
 *          P384_RANDOM_FAILED on failure
 *          P384_INVALID_PRIVKEY if priv is invalid
 */
int p384_ecdsa_sign(uint8_t sig[96], const uint8_t priv[48],
                    const uint8_t *hash, size_t hlen);

/*
 * ECDSA verify
 *
 * [in] sig: the signature to be verified, as two big-endian integers
 * [in] pub: the associated public key, as two big-endian integers
 * [in] hash: the hash of the message that was signed
 * [in] hlen: the size of hash in bytes
 *
 * return:  P384_SUCCESS on success - the signature was verified as valid
 *          P384_INVALID_PUBKEY if pub is invalid
 *          P384_INVALID_SIGNATURE if the signature was found to be invalid
 */
int p384_ecdsa_verify(const uint8_t sig[96], const uint8_t pub[96],
                      const uint8_t *hash, size_t hlen);

#ifdef __cplusplus
}
#endif

#endif /* P384_M_H */
