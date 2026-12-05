#!/usr/bin/python3
# coding: utf-8
#
# Author: Manuel Pégourié-Gonnard.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

"""Generate test data for p256-m's curve and related functions.

Usage:
    gen-test-data.py                    print test-data.h
    gen-test-data.py --check-code FILE  check the curve's constants in FILE
    gen-test-data.py --update-code FILE write the curve's constants in FILE

The curve is selected below; the constants in p256-m.c are generated from it
as well (with --update-code), and make checks that they match.
"""

import math
import random
import sys

from p256 import (ModInt, p256, p256_tvs, p384, p384_tvs,
                  ecdsa_modint_from_hash, EcdsaSigner)

# The curve that p256-m.c implements, and its test vectors
curve, tvs = p256, p256_tvs

base = 2**32
n_limbs = curve.p_bits // 32
n_bytes = curve.p_bytes
curve_bits = 32 * n_limbs
top = base ** n_limbs


def is_prime(m, rounds=64):
    """Miller-Rabin probabilistic primality test."""
    if m < 4:
        return m in (2, 3)
    d, r = m - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    rng = random.Random(m)  # deterministic, so the output is reproducible
    for _ in range(rounds):
        x = pow(rng.randrange(2, m - 1), d, m)
        if x in (1, m - 1):
            continue
        for _ in range(r - 1):
            x = x * x % m
            if x == m - 1:
                break
        else:
            return False
    return True


def check_curve(c, bits):
    """Check the assumptions that p256-m.c makes about the curve.

    See "Assumptions on the curve" in p256-m.c: each check here matches an
    item there.
    """
    # p and n are odd primes, with m % 2^32 >= 2
    for m in (c.p, c.n):
        assert m % 2 == 1 and is_prime(m)
        assert m % 2**32 >= 2
    # p and n are BITS bits long, BITS is a multiple of 32
    assert bits % 32 == 0
    assert c.p.bit_length() == bits and c.n.bit_length() == bits
    # consequences used in the code (implied by the above, checked anyway)
    assert 2**bits < 2 * c.n
    assert c.n > 2**(bits - 1) + 1
    # short Weierstrass with a = -3 and b != 0
    assert c.p > 3
    assert c.a == ModInt(-3, c.p)
    assert not c.b.is_zero()
    # cofactor 1: G is on the curve, and since n is prime and n G == 0, G has
    # order n. The curve's order is then a multiple of n in the Hasse interval
    # [p + 1 - 2 sqrt(p), p + 1 + 2 sqrt(p)], and 2n is above that interval.
    G = c.base_point()
    assert G.y()**2 == G.x()**3 + c.a * G.x() + c.b
    assert (c.n * G).is_zero()
    two_sqrt_p = math.isqrt(4 * c.p) + 1  # rounded up
    assert c.p + 1 - two_sqrt_p <= c.n <= c.p + 1 + two_sqrt_p
    assert 2 * c.n > c.p + 1 + two_sqrt_p


check_curve(curve, curve_bits)


def montmul(x, y, m):
    """Montgomery multiplication of x, y mod m."""
    x = ModInt(x, m)
    y = ModInt(y, m)
    R = ModInt(top, m)
    return int(x * y / R)


Rp = ModInt(top, curve.p)
Rn = ModInt(top, curve.n)


def get(x, i):
    """Return i-th limb of x."""
    return (x // base**i) % base


def c_print(name, val):
    """Print value as little-endian array of n_limbs 32-bit values."""
    print('static const uint32_t', name + '[' + str(n_limbs) + '] = {', end='')
    for i in range(n_limbs):
        sep = '\n    ' if i % 4 == 0 else ' '
        print(sep + '0x' + format(get(val, i), '08x') + ',', end='')
    print('\n};')


def c_bytes(name, val, n):
    """Print int value as big-endian array of n bytes."""
    array = name + '[' + str(n) + ']'
    print('static const uint8_t', array, '= {', end='')
    for i in range(n):
        sep = '\n    ' if i % 8 == 0 else ' '
        limb = (val // 256**(n-1-i)) % 256
        print(sep + '0x' + format(limb, '02x') + ',', end='')
    print('\n};')


def c_point(name, p):
    """Print curve point as array of bytes."""
    val = top * int(p.x()) + int(p.y())
    c_bytes(name, val, 2 * n_bytes)


def c_bytestr(name, val):
    """Print byte string as an array of bytes."""
    array = name + '[' + str(len(val)) + ']'
    print('static const uint8_t', array, '= {', end='')
    for i, b in enumerate(val):
        sep = '\n    ' if i % 8 == 0 else ' '
        print(sep + '0x' + format(b, '02x') + ',', end='')
    print('\n};')


def c_pair(name, r, s):
    """Print a pair of values as an array of 2 * n_bytes bytes."""
    val = top * r + s
    c_bytes(name, val, 2 * n_bytes)


def print_e(name, h):
    """Print the e value (Montgomery domain) derive from hash h."""
    e = ecdsa_modint_from_hash(h, curve.n, curve.n_bits)
    e_mont = int(e) * top % curve.n
    c_print(name, e_mont)


def print_val(name, x, y, m):
    """Print result of Montgomery multiplication."""
    v = montmul(x, y, m)
    c_print(name, v)


def com(msg):
    """Skip a line and print a comment."""
    print("\n/*", msg, "*/")


def code_constants():
    """Return the definitions of the curve's constants in p256-m.c.

    Each one is a list of lines, from its first line to its closing "};".
    """
    def limbs(val, fmt):
        words = ['0x' + format(get(val, i), fmt) + ',' for i in range(n_limbs)]
        return [' '.join(words[i:i + 4]) for i in range(0, n_limbs, 4)]

    defs = []
    for name, m in (('p', curve.p), ('n', curve.n)):
        R2 = top * top % m
        ni = -pow(m, -1, base) % base
        lines = ['static const mN_mod p256_%s = {' % name,
                 "    {   /* the curve's %s */" % name]
        lines += ['        ' + line for line in limbs(m, '08X')]
        lines += ['    },', '    {   /* 2^(2*BITS) mod %s */' % name]
        lines += ['        ' + line for line in limbs(R2, '08x')]
        lines += ['    },', '    0x%08x, /* -%s^-1 mod 2^32 */' % (ni, name), '};']
        defs.append(lines)
    for name, val, label in (('b', curve.b, 'b'),
                             ('gx', curve.gx, 'G_x'), ('gy', curve.gy, 'G_y')):
        lines = ['static const uint32_t p256_%s[LIMBS] = '
                 '{ /* %s * 2^BITS mod p */' % (name, label)]
        lines += ['    ' + line for line in limbs(int(val * Rp), '08x')]
        lines += ['};']
        defs.append(lines)
    return defs


def check_or_update_code(path, update):
    """Check (or update) the curve's constants in p256-m.c."""
    with open(path) as f:
        code = f.read().split('\n')
    ok = True
    for lines in code_constants():
        starts = [i for i, line in enumerate(code) if line == lines[0]]
        if len(starts) != 1:
            sys.exit('%s: expected one line: %s' % (path, lines[0]))
        i = starts[0]
        j = code.index('};', i)
        if code[i:j + 1] != lines:
            ok = False
            print('%s: wrong value: %s' % (path, lines[0]), file=sys.stderr)
            code[i:j + 1] = lines
    if update:
        with open(path, 'w') as f:
            f.write('\n'.join(code))
    elif not ok:
        sys.exit('%s: run %s --update-code %s' % (path, sys.argv[0], path))


if len(sys.argv) == 3 and sys.argv[1] in ('--check-code', '--update-code'):
    check_or_update_code(sys.argv[2], sys.argv[1] == '--update-code')
    sys.exit(0)

print("""
/*
 * Test data for ECDH, ECDSA, and internal functions.
 * This file was generated by gen-test-data.py
 */
""")

print("#define CURVE_BYTES", n_bytes)


# generated by random.randrange(2**bits), with s < r < n and r + s < 2**bits
r, s = {
    'P-256': (
        0x760cd745ec0db49cf76db5ed0a14613ed937cbcb9c4ecc3c7d3d0eb8dcd1d063,
        0x17380bcf120eb6d7dde65249accbcfffb3b1c6ed5444fc98c5e403b2514595c2,
    ),
    'P-384': (
        int('a64977c1687e1cdfaaaaba84655dc6d8ad34d462c29df7bc5a9c42222679ac0a'
            '4d466149d2226bda1af942fb456614d2', 16),
        int('34e33a7534b33c3e6e47d3c15eb3c3aaf8203c7e07bd766d8611a8a574a6692f'
            '2249ba33068bd66beb627d97390700c2', 16),
    ),
}[curve.name]
assert s < r < curve.n and r + s < top

rfc6979_section = {'P-256': 'A.2.5', 'P-384': 'A.2.6'}[curve.name]

com("General-purpose random values")
c_print('r', r)
c_print('s', s)

com("r+s, r-s, s-r")
c_print('rps', r + s)
c_print('rms', r - s)
c_print('smr', s - r)

com("Useful values for arithmetic tests""")
c_print('zero', 0)
c_print('one', 1)
c_print('word', 2**32 - 1)
# middle of [p - n, 2^BITS - n), so that p <= n + bmid < 2^BITS
bmid = (curve.p - curve.n + top - curve.n) // 2
c_print('bmid', bmid)

# for the three cases in assert_madd(): x + y < p, p <= x + y < 2^BITS,
# and x + y >= 2^BITS
assert curve.n + 2**32 - 1 < curve.p
assert curve.p <= curve.n + bmid < top
assert 2 * curve.n >= top
com("n + 2**32 - 1 mod p")
c_print('npwmp', (curve.n + 2**32 - 1) % curve.p)
com("n + bmid mod p")
c_print('npbmp', (curve.n + bmid) % curve.p)
com("n + n mod p")
c_print('npnmp', (curve.n * 2) % curve.p)
com("p - 1")
c_print('pm1', curve.p - 1)
com("n - 1")
c_print('nm1', curve.n - 1)
com("p - n")
c_print('pmn', curve.p - curve.n)

com("r * 2^%d mod p and mod n" % curve_bits)
c_print('rmontp', int(r * Rp))
c_print('rmontn', int(r * Rn))

com("r * s / 2^%d mod p" % curve_bits)
print_val("rsRip", r, s, curve.p)
com("r * s / 2^%d mod n" % curve_bits)
print_val("rsRin", r, s, curve.n)

com("r * s mod p")
c_print("rtsmp", r * s % curve.p)
com("r * s mod n")
c_print("rtsmn", r * s % curve.n)

com("r^-1 mod p")
c_print("rip", int(ModInt(r, curve.p).inv()))
com("r^-1 mod n")
c_print("rin", int(ModInt(r, curve.n).inv()))

com("actual curve parameters (not in Montgomery domain)")
c_print("b_raw", int(curve.b))
c_print("gx_raw", int(curve.gx))
c_print("gy_raw", int(curve.gy))

com("some jacobian coordinates for the base point, in Montgomery domain")
z = ModInt(r*s, curve.p)
c_print("jac_gx", int(curve.gx * z**2 * Rp))
c_print("jac_gy", int(curve.gy * z**3 * Rp))
c_print("jac_gz", int(z * Rp))

com("affine coordinates (not Montgomery) for 2 * G")
g2 = 2 * curve.base_point()
c_print("g2x", int(g2.x()))
c_print("g2y", int(g2.y()))

com("affine coordinates (not Montgomery) for 3 * G")
g3 = 3 * curve.base_point()
c_print("g3x", int(g3.x()))
c_print("g3y", int(g3.y()))

com("affine (non-Montgomery) y coordinates for -G, -2G, -3G")
c_print("g1yn", int(-curve.base_point().y()))
c_print("g2yn", int(-g2.y()))
c_print("g3yn", int(-g3.y()))

com("affine (non-Montgomery) coordinates for rG, sG, and rsG")
rg = r * curve.base_point()
sg = s * curve.base_point()
rsg = r * s * curve.base_point()
c_print("rgx", int(rg.x()))
c_print("rgy", int(rg.y()))
c_print("sgx", int(sg.x()))
c_print("sgy", int(sg.y()))
c_print("rsgx", int(rsg.x()))
c_print("rsgy", int(rsg.y()))

com("r and s as bytes, big-endian")
c_bytes("rbytes", r, n_bytes)
c_bytes("sbytes", s, n_bytes)

com("the curve's base point as bytes")
c_point('gbytes', curve.base_point())

com("rG, sG and rsG as bytes")
c_point("rgb", rg)
c_point("sgb", sg)
c_bytes("rsgxb", int(rsg.x()), n_bytes)

com("ECDSA test vectors from RFC 6979 %s + integers derived from hashes"
    % rfc6979_section)
for i, tv in enumerate(tvs['ecdsa_rfc6979']):
    h = tv['h']
    bits = len(h) * 8
    case = str(bits) + "ab"[i // 5]

    c_bytestr("h" + case, h)
    print_e("h" + case + "_e", h)

    c_bytes("k" + case, tv['k'], n_bytes)
    c_pair("sig" + case, tv['r'], tv['s'])

com("key material from RFC %s" % rfc6979_section)
key = tvs['ecdsa_rfc6979_key']
c_bytes("ecdsa_priv", key['x'], n_bytes)
c_pair("ecdsa_pub", key['Ux'], key['Uy'])

com("bad key matetial")
c_bytes("priv_bad_0", 0, n_bytes)
c_bytes("priv_bad_n", curve.n, n_bytes)
c_bytes("priv_bad_m", top - 1, n_bytes)

Ux, Uy = key['Ux'], key['Uy']
c_pair("pub_bad_xp", curve.p, Uy)
c_pair("pub_bad_xm", top - 1, Uy)
c_pair("pub_bad_yp", Ux, curve.p)
c_pair("pub_bad_ym", Ux, top - 1)

com("bad ECDSA signature (out-of-range)")
tv = tvs['ecdsa_rfc6979'][2]
sigr, sigs = tv['r'], tv['s']
c_pair("sig_bad_r0", 0, sigs)
c_pair("sig_bad_rn", curve.n, sigs)
c_pair("sig_bad_rm", top - 1, sigs)
c_pair("sig_bad_s0", sigr, 0)
c_pair("sig_bad_sn", sigr, curve.n)
c_pair("sig_bad_sm", sigr, top - 1)

com("ECDSA: crafted hash values to hit sign/verify special cases")
# h256a_s0:
#   when signing: gives s == 0
#   when verifying: with dummy non-zero s, gives R == 0 (u1 G = - u2 Q)
# h256a_double:
#   when verifying: with dummy non-zero s, gives u1 G == u2 Q
sigr = ModInt(sigr, curve.n)
d = ModInt(tvs['ecdsa_rfc6979_key']['x'], curve.n)
# 0 == s == e + rd / k  <=>  e = -rd
e = - sigr * d
c_bytes("h256a_s0", int(e), n_bytes)
# u1 G == u2 Q <=> e = rd
e = sigr * d
c_bytes("h256a_double", int(e), n_bytes)

com("ECDSA: signature on all-0 hash")
key = tvs['ecdsa_rfc6979_key']
signer = EcdsaSigner(curve, key['x'])
sig = signer.sign(b"\0" * n_bytes)
c_pair("sig_h0", sig[0], sig[1])
c_bytes("h0", 0, n_bytes)

com("ECDH test vectors from NIST")
for i, tv in enumerate(tvs['ecdh_nist']):
    base = "ecdh" + str(i) + "_"
    c_pair(base + "o", tv['ox'], tv['oy'])
    c_bytes(base + "d", tv['d'], n_bytes)
    c_pair(base + "q", tv['Qx'], tv['Qy'])
    c_bytes(base + "z", tv['Z'], n_bytes)
