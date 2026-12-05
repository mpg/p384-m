#!/usr/bin/python3
# coding: utf-8
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

"""Extract the P-384 curve and test vectors added to p256.py from their sources.

Usage: python3 -I port/extract-p384-vectors.py DIR
where DIR holds the files that port/fetch-p384-sources.sh downloads.

Prints the Python code for the P-384 curve, then a line @@VECTORS@@, then the
code for the test vectors. Each parser is first checked by extracting the
P-256 data from the same documents and comparing it to p256.py.
"""

import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import p256  # noqa: E402


def rfc6979(text, start, end):
    """Parse a section of RFC 6979 appendix A.2."""
    i = text.index(start, text.index(start) + 1)  # skip the table of contents
    j = text.index(end, i)
    out = {'key': {}, 'sigs': []}
    cur, last = out['key'], None
    for line in text[i:j].split('\n'):
        if re.match(r'^(Pornin|RFC 6979)\s', line):
            continue
        m = re.match(r'^\s*With (SHA-\d+), message = "(\w+)":', line)
        if m:
            cur = {'hash': m.group(1), 'msg': m.group(2)}
            out['sigs'].append(cur)
            last = None
            continue
        m = re.match(r'^\s*(\w+) = ([0-9A-F]+)\s*$', line)
        if m:
            last = m.group(1)
            cur[last] = m.group(2)
            continue
        m = re.match(r'^\s*([0-9A-F]+)\s*$', line)
        if m and last:
            cur[last] += m.group(1)
            continue
        last = None
    return out


def labelled(text, start, end):
    """Parse 'label:' lines followed by groups of 8 hex digits (RFC 5903, 4754)."""
    i = text.index(start, text.index(start) + 1) if text.count(start) > 1 \
        else text.index(start)
    j = text.index(end, i)
    vals, label = {}, None
    for line in text[i:j].split('\n'):
        if re.match(r'^(Fu & Solinas|RFC 5903|RFC 4754)\s', line):
            continue
        m = re.match(r'^([A-Za-z][\w/ ]*):\s*$', line)
        if m:
            label = m.group(1)
            vals[label] = ''
            continue
        m = re.match(r'^ ((?:[0-9A-F]{8} ?)+)$', line)
        if m and label is not None:
            vals[label] += m.group(1).replace(' ', '')
            continue
        if line.strip():
            label = None
    return {k: v for k, v in vals.items() if v}


def cavp(text, curve, count):
    """Parse the first count vectors for curve in a CAVP response file."""
    sec = text.split('[' + curve + ']', 1)[1].split('\n[', 1)[0]
    out = []
    for block in re.split(r'\n\s*\n', sec):
        d = dict(re.findall(r'^(\w+) = ([0-9a-fA-F]+)\s*$', block, re.M))
        if 'COUNT' in d and int(d['COUNT']) < count:
            out.append(d)
    return out


def main(src):
    def read(name):
        with open(os.path.join(src, name)) as f:
            return f.read()

    t6979, t5903, t4754 = read('rfc6979.txt'), read('rfc5903.txt'), read('rfc4754.txt')
    tcavp = read('KAS_ECC_CDH_PrimitiveTest.txt')

    a25 = rfc6979(t6979, 'A.2.5.  ECDSA, 256 Bits', 'A.2.6.  ECDSA')
    a26 = rfc6979(t6979, 'A.2.6.  ECDSA, 384 Bits', 'A.2.7.  ECDSA')
    g256 = labelled(t5903, '3.1.  256-Bit Random ECP Group', '3.2.  384-Bit')
    g384 = labelled(t5903, '3.2.  384-Bit Random ECP Group', '3.3.  521-Bit')
    e256 = labelled(t5903, '8.1.  256-Bit Random ECP Group', '8.2.  384-Bit')
    e384 = labelled(t5903, '8.2.  384-Bit Random ECP Group', '8.3.  521-Bit')
    d256 = labelled(t4754, '8.1.  ECDSA-256', '8.2.  ECDSA-384')
    d384 = labelled(t4754, '8.2.  ECDSA-384', '8.3.  ECDSA-521')
    c256 = cavp(tcavp, 'P-256', 10)
    c384 = cavp(tcavp, 'P-384', 10)

    # Check each parser on the P-256 data already in p256.py
    k = p256.tv_ecdsa_rfc6979_key
    assert all(int(a25['key'][f], 16) == k[f] for f in ('x', 'Ux', 'Uy'))
    assert len(a25['sigs']) == len(a26['sigs']) == 10
    for s, tv in zip(a25['sigs'], p256.tv_ecdsa_rfc6979):
        h = hashlib.new(s['hash'].replace('-', '').lower(), s['msg'].encode())
        assert h.digest() == tv['h']
        assert all(int(s[f], 16) == tv[f] for f in 'krs')
    c = p256.p256
    assert int(g256['Group Prime/Irreducible Polynomial'], 16) == c.p
    assert int(g256['Group Curve b'], 16) == int(c.b)
    assert int(g256['Group Order'], 16) == c.n
    assert (int(g256['gx'], 16), int(g256['gy'], 16)) == (int(c.gx), int(c.gy))
    assert all(int(e256[f], 16) == v for f, v in p256.tv_ecdh_rfc5903.items())
    tv = p256.tv_ecdsa_rfc4754
    assert all(int(d256[f], 16) == tv[f] for f in ('w', 'gwx', 'gwy', 'k', 'r', 's'))
    assert d256['h'] == tv['h']
    M = [('ox', 'QCAVSx'), ('oy', 'QCAVSy'), ('d', 'dIUT'),
         ('Qx', 'QIUTx'), ('Qy', 'QIUTy'), ('Z', 'ZIUT')]
    assert len(c256) == len(c384) == 10
    for d, tv in zip(c256, p256.tv_ecdh_nist):
        assert all(int(d[f], 16) == tv[k] for k, f in M)
    # The P-384 sections must agree with each other
    assert g384['Group Prime/Irreducible Polynomial'] == d384['p']
    assert (g384['Group Curve b'], g384['Group Order']) == (d384['b'], d384['q'])
    assert (g384['gx'], g384['gy']) == (d384['gx'], d384['gy'])
    assert int(d384['p'], 16) == 2**384 - 2**128 - 2**96 + 2**32 - 1
    assert int(a26['key']['q'], 16) == int(d384['q'], 16)

    H = lambda s: '0x' + s.upper()  # noqa: E731
    print('# rfc 5903 3.2, or sec2-v2 2.5.1, or FIPS 186-4 D.1.2.4')
    print('p384 = Curve(\n    "P-384",')
    print('    p=%s,' % H(g384['Group Prime/Irreducible Polynomial']))
    print('    a=-3,')
    print('    b=%s,' % H(g384['Group Curve b']))
    print('    n=%s,' % H(g384['Group Order']))
    print('    gx=%s,' % H(g384['gx']))
    print('    gy=%s' % H(g384['gy']))
    print(')')
    print('@@VECTORS@@')
    print('# Section 8.2 of RFC 5903')
    print('tv_ecdh_rfc5903_p384 = dict(')
    for k in ('i', 'gix', 'giy', 'r', 'grx', 'gry', 'girx', 'giry'):
        print('    %s=%s,' % (k, H(e384[k])))
    print(')\n')
    print('# NIST KAS_ECC_CDH_PrimitiveTest.txt P-384 counts 0 to 9')
    print('tv_ecdh_nist_p384 = (')
    for i, t in enumerate(c384):
        print('    dict(' if i == 0 else '    ), dict(')
        for k, f in M:
            print('        %s=0x%s,' % (k, t[f].lower()))
    print('    )\n)\n')
    print('# Section 8.2 of RFC 4754')
    print('tv_ecdsa_rfc4754_p384 = dict(')
    for k in ('w', 'gwx', 'gwy', 'k', 'r', 's'):
        print('    %s=%s,' % (k, H(d384[k])))
    print('    h="%s",' % d384['h'].upper())
    print(')\n')
    print('# Section A.2.6 of RFC 6979')
    print('tv_ecdsa_rfc6979_key_p384 = dict(')
    for k in ('x', 'Ux', 'Uy'):
        print('    %s=%s,' % (k, H(a26['key'][k])))
    print(')')
    print('tv_ecdsa_rfc6979_p384 = (')
    for i, s in enumerate(a26['sigs']):
        print('    dict(' if i == 0 else '    ), dict(')
        print('        h=hashlib.%s(b"%s").digest(),'
              % (s['hash'].replace('-', '').lower(), s['msg']))
        for k in 'krs':
            print('        %s=%s,' % (k, H(s[k])))
    print('    ),\n)')


if __name__ == '__main__':
    main(sys.argv[1])
