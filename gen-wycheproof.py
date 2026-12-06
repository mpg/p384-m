#!/usr/bin/python3
# coding: utf-8
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

"""Generate test-wycheproof.h from the Wycheproof vectors in wycheproof/.

Usage:
    gen-wycheproof.py           print test-wycheproof.h
    gen-wycheproof.py --stats   same, and print what was kept/skipped
    gen-wycheproof.py --check   check every vector kept against ecc.py

The vectors are adapted to p384-m's API: messages are hashed here, so the
header only holds hashes; DER signatures are decoded to r || s; public keys
are x || y. Vectors that the API can't express are skipped, and counted on
stderr by flag with --stats: signatures that aren't 2 * 48 bytes (P1363) or
not in strict DER, or whose r or s doesn't fit in 48 bytes; ECDH public keys
that aren't uncompressed points. Each kept vector is expected to give
P384_SUCCESS (and the expected shared secret) if Wycheproof says "valid", and
a specific error if it says "invalid" ("acceptable" vectors are all skipped).

Vectors that are identical once adapted (the same hash, signature and key,
from the P1363 and DER files) are kept only once.

--check is slow (pure Python, a few minutes even with several cores), so make
doesn't run it: it checks that ecc.py agrees with each kept vector's result,
which checks the conversions done here as well as the reference.
"""

import hashlib
import json
import multiprocessing
import os
import sys
from collections import Counter

from ecc import p384 as curve, CurvePoint, ModInt, EcdsaVerifier

DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wycheproof')
COMMIT = 'c0cfeee0654850a5f407628a00381e6e685227cd'

ECDSA_FILES = [
    'ecdsa_secp384r1_sha384_p1363_test.json',
    'ecdsa_secp384r1_sha512_p1363_test.json',
    'ecdsa_secp384r1_shake256_p1363_test.json',
    'ecdsa_secp384r1_sha256_test.json',
    'ecdsa_secp384r1_sha384_test.json',
    'ecdsa_secp384r1_sha512_test.json',
    'ecdsa_secp384r1_sha3_384_test.json',
    'ecdsa_secp384r1_sha3_512_test.json',
    'ecdsa_secp384r1_shake256_test.json',
]
ECDH_FILE = 'ecdh_secp384r1_ecpoint_test.json'

# For SHAKE256, Wycheproof uses 512 bits of output (as RFC 8692 does): that's
# the only length for which its "Untruncatedhash" vector is consistent.
HASHES = {
    'SHA-256': lambda m: hashlib.sha256(m).digest(),
    'SHA-384': lambda m: hashlib.sha384(m).digest(),
    'SHA-512': lambda m: hashlib.sha512(m).digest(),
    'SHA3-384': lambda m: hashlib.sha3_384(m).digest(),
    'SHA3-512': lambda m: hashlib.sha3_512(m).digest(),
    'SHAKE256': lambda m: hashlib.shake_256(m).digest(64),
}

NB = curve.p_bytes

# Return values from p384-m.h
SUCCESS, INVALID_PUBKEY, INVALID_PRIVKEY, INVALID_SIGNATURE = (
    'P384_SUCCESS', 'P384_INVALID_PUBKEY', 'P384_INVALID_PRIVKEY',
    'P384_INVALID_SIGNATURE')

skipped = Counter()


def skip(why, t):
    """Count a skipped test vector, by reason and flags."""
    skipped[why + ' (' + ', '.join(t['flags']) + ')'] += 1


def der_int(b, i):
    """Parse a strict DER INTEGER at b[i:], return (value, next index).

    Return (None, None) unless the encoding is strict DER, non-negative.
    """
    if i + 2 > len(b) or b[i] != 0x02 or b[i + 1] >= 0x80:
        return None, None
    n = b[i + 1]
    v = b[i + 2:i + 2 + n]
    if n == 0 or len(v) != n or v[0] >= 0x80:
        return None, None
    if n > 1 and v[0] == 0 and v[1] < 0x80:  # not minimal
        return None, None
    return int.from_bytes(v, 'big'), i + 2 + n


def der_sig(b):
    """Parse a strict DER ECDSA signature, return (r, s) or None."""
    # For P-384 the SEQUENCE is shorter than 128 bytes: short form length.
    if len(b) < 2 or b[0] != 0x30 or b[1] >= 0x80 or b[1] != len(b) - 2:
        return None
    r, i = der_int(b, 2)
    if r is None:
        return None
    s, i = der_int(b, i)
    if s is None or i != len(b):
        return None
    return r, s


def point_ok(x, y):
    """Tell if (x, y) are in range and the point is on the curve."""
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    x, y = ModInt(x, curve.p), ModInt(y, curve.p)
    return y * y == x * x * x + curve.a * x + curve.b


def load(name):
    """Load a Wycheproof file from DIR."""
    with open(os.path.join(DIR, name)) as f:
        return json.load(f)


def ecdsa_vectors():
    """Return keys (list of int pairs) and vectors (dicts), deduplicated."""
    keys, vectors, seen = [], [], {}
    for fid, name in enumerate(ECDSA_FILES):
        d = load(name)
        p1363 = d['schema'] == 'ecdsa_p1363_verify_schema_v1.json'
        assert p1363 or d['schema'] == 'ecdsa_verify_schema_v1.json'
        for g in d['testGroups']:
            assert g['publicKey']['curve'] == 'secp384r1'
            q = (int(g['publicKey']['wx'], 16), int(g['publicKey']['wy'], 16))
            # Wycheproof's ECDSA keys are all valid. If one wasn't, the
            # expected error would depend on the order of the checks in
            # p384_ecdsa_verify() (r and s first, then the key).
            assert point_ok(*q), name
            if q not in keys:
                keys.append(q)
            kid = keys.index(q)
            hash_fn = HASHES[g['sha']]
            for t in g['tests']:
                if t['result'] == 'acceptable':
                    skip('acceptable', t)
                    continue
                assert t['result'] in ('valid', 'invalid')
                sig = bytes.fromhex(t['sig'])
                if p1363:
                    if len(sig) != 2 * NB:
                        skip('P1363 size', t)
                        continue
                    rs = (int.from_bytes(sig[:NB], 'big'),
                          int.from_bytes(sig[NB:], 'big'))
                else:
                    rs = der_sig(sig)
                    if rs is None:
                        skip('not strict DER', t)
                        continue
                    if max(rs) >= 2**(8 * NB):
                        skip('r or s too large', t)
                        continue
                h = hash_fn(bytes.fromhex(t['msg']))
                valid = t['result'] == 'valid'
                ret = SUCCESS if valid else INVALID_SIGNATURE
                v = dict(key=kid, hash=h, rs=rs, ret=ret, valid=valid,
                         src='%s #%d' % (name, t['tcId']), file=fid,
                         tcid=t['tcId'])
                k = (kid, h, rs)
                if k in seen:
                    assert seen[k]['ret'] == ret, (seen[k]['src'], v['src'])
                    skipped['duplicate'] += 1
                    continue
                seen[k] = v
                vectors.append(v)
    return keys, vectors


def ecdh_vectors():
    """Return the ECDH vectors (dicts)."""
    vectors = []
    d = load(ECDH_FILE)
    assert d['schema'] == 'ecdh_ecpoint_test_schema_v1.json'
    for g in d['testGroups']:
        assert g['curve'] == 'secp384r1' and g['encoding'] == 'ecpoint'
        for t in g['tests']:
            if t['result'] == 'acceptable':
                skip('acceptable', t)
                continue
            assert t['result'] in ('valid', 'invalid')
            pub = bytes.fromhex(t['public'])
            if len(pub) != 1 + 2 * NB or pub[0] != 0x04:
                skip('not uncompressed', t)
                continue
            x = int.from_bytes(pub[1:1 + NB], 'big')
            y = int.from_bytes(pub[1 + NB:], 'big')
            priv = int(t['private'], 16)
            assert priv < 2**(8 * NB)
            valid = t['result'] == 'valid'
            if not 0 < priv < curve.n:
                assert not valid
                ret = INVALID_PRIVKEY
            elif not point_ok(x, y):
                assert not valid
                ret = INVALID_PUBKEY
            else:
                # Wycheproof's invalid vectors are all about the public key
                assert valid, t['tcId']
                ret = SUCCESS
            shared = int(t['shared'], 16) if valid else 0
            vectors.append(dict(priv=priv, q=(x, y), shared=shared, ret=ret,
                                valid=valid, tcid=t['tcId'],
                                src='%s #%d' % (ECDH_FILE, t['tcId'])))
    return vectors


def check_ecdsa(args):
    """Check one ECDSA vector against ecc.py, return an error or None."""
    q, v = args
    Q = CurvePoint((ModInt(q[0], curve.p), ModInt(q[1], curve.p)), curve)
    ok = EcdsaVerifier(curve, Q).is_valid(v['rs'], v['hash'])
    return None if ok == v['valid'] else v['src']


def check_ecdh(v):
    """Check one ECDH vector against ecc.py, return an error or None."""
    if not v['valid']:
        return None
    x, y = v['q']
    Q = CurvePoint((ModInt(x, curve.p), ModInt(y, curve.p)), curve)
    S = v['priv'] * Q
    ok = not S.is_zero() and int(S.x()) == v['shared']
    return None if ok else v['src']


def check():
    """Check every vector against ecc.py."""
    keys, ecdsa = ecdsa_vectors()
    ecdh = ecdh_vectors()
    with multiprocessing.Pool() as pool:
        errs = pool.map(check_ecdsa, [(keys[v['key']], v) for v in ecdsa])
        errs += pool.map(check_ecdh, ecdh)
    errs = [e for e in errs if e is not None]
    for e in errs:
        print('ecc.py disagrees:', e, file=sys.stderr)
    print('checked %d ECDSA and %d ECDH vectors: %s' % (
        len(ecdsa), len(ecdh), 'FAILED' if errs else 'OK'))
    return not errs


def c_bytes(val, n):
    """Return a C initializer for int val as n big-endian bytes."""
    b = val.to_bytes(n, 'big') if isinstance(val, int) else val
    b = b + bytes(n - len(b))
    return '{' + ','.join('0x%02x' % x for x in b) + '}'


def print_header(stats):
    """Print test-wycheproof.h, and if stats, what was kept on stderr."""
    keys, ecdsa = ecdsa_vectors()
    ecdh = ecdh_vectors()
    print('/*')
    print(' * Wycheproof test vectors for P-384, from C2SP/wycheproof')
    print(' * commit %s, adapted to p384-m\'s API.' % COMMIT)
    print(' * This file was generated by gen-wycheproof.py')
    print(' */')
    print('\n/* source files, indexed by the "file" field below */')
    print('static const char *const wp_ecdsa_files[] = {')
    for name in ECDSA_FILES:
        print('    "%s",' % name)
    print('};')
    print('\n/* ECDSA public keys, x || y */')
    print('static const uint8_t wp_ecdsa_keys[%d][%d] = {' % (
        len(keys), 2 * NB))
    for x, y in keys:
        print('    ' + c_bytes((x << (8 * NB)) + y, 2 * NB) + ',')
    print('};')
    print("""
typedef struct {
    uint8_t sig[%d];
    uint8_t hash[64];
    uint8_t hlen;
    uint8_t file;   /* index in wp_ecdsa_files */
    uint16_t key;   /* index in wp_ecdsa_keys */
    uint16_t tcid;  /* tcId in that file */
    int16_t ret;    /* expected return value of p384_ecdsa_verify() */
} wp_ecdsa_t;""" % (2 * NB))
    assert len(keys) < 2**16 and len(ECDSA_FILES) < 256
    print('\nstatic const wp_ecdsa_t wp_ecdsa[%d] = {' % len(ecdsa))
    for v in ecdsa:
        r, s = v['rs']
        print('    {%s,\n     %s,\n     %d, %d, %d, %d, %s},' % (
            c_bytes((r << (8 * NB)) + s, 2 * NB), c_bytes(v['hash'], 64),
            len(v['hash']), v['file'], v['key'], v['tcid'], v['ret']))
    print('};')
    print("""
/* from %s */
typedef struct {
    uint8_t priv[%d];
    uint8_t pub[%d];
    uint8_t shared[%d];
    uint16_t tcid;
    int16_t ret;    /* expected return value of p384_ecdh_shared_secret() */
} wp_ecdh_t;""" % (ECDH_FILE, NB, 2 * NB, NB))
    print('\nstatic const wp_ecdh_t wp_ecdh[%d] = {' % len(ecdh))
    for v in ecdh:
        x, y = v['q']
        print('    {%s,\n     %s,\n     %s,\n     %d, %s},' % (
            c_bytes(v['priv'], NB), c_bytes((x << (8 * NB)) + y, 2 * NB),
            c_bytes(v['shared'], NB), v['tcid'], v['ret']))
    print('};')
    if not stats:
        return
    print('ECDSA: %d vectors kept, ECDH: %d' % (len(ecdsa), len(ecdh)),
          file=sys.stderr)
    for why, nb in sorted(skipped.items()):
        print('skipped %4d: %s' % (nb, why), file=sys.stderr)


if __name__ == '__main__':
    if sys.argv[1:] == ['--check']:
        sys.exit(0 if check() else 1)
    elif sys.argv[1:] in ([], ['--stats']):
        print_header(sys.argv[1:] == ['--stats'])
    else:
        sys.exit(__doc__)
