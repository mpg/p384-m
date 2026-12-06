#!/bin/sh

# Download the Wycheproof test vectors used by gen-wycheproof.py into this
# directory, from a fixed commit of https://github.com/C2SP/wycheproof, and
# check them against SHA256SUMS. The files are committed: this script shows
# where they come from, and updates them (after changing COMMIT and, once
# the new files are reviewed, SHA256SUMS; the commit is also quoted in
# gen-wycheproof.py).
#
# Usage: wycheproof/fetch.sh
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

COMMIT=c0cfeee0654850a5f407628a00381e6e685227cd
URL=https://raw.githubusercontent.com/C2SP/wycheproof/$COMMIT/testvectors_v1

cd "$(dirname "$0")"
for F in $(cut -d' ' -f3 SHA256SUMS); do
    curl -sSf -o "$F" "$URL/$F"
done
sha256sum -c --quiet SHA256SUMS
