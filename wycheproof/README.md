Test vectors from [Project Wycheproof](https://github.com/C2SP/wycheproof),
`testvectors_v1/`, at commit `c0cfeee0654850a5f407628a00381e6e685227cd`:
the ECDSA and ECDH files for secp384r1 (P-384) whose encodings p384-m's API
can express (or that `gen-wycheproof.py` can convert: DER signatures,
uncompressed points). `fetch.sh` downloads them again and checks them against
`SHA256SUMS`.

These files are copied unmodified from Wycheproof and are under its license,
Apache-2.0. They're only test data: they're not part of the library.

`gen-wycheproof.py` (at the top level) turns them into `test-wycheproof.h`,
for `test-wycheproof.c`.
