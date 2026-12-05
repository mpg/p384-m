#!/bin/sh

# Download the documents that port/extract-p384-vectors.py reads into DIR.
#
# Usage: port/fetch-p384-sources.sh DIR
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

set -eu

DIR=$1
mkdir -p "$DIR"
for RFC in 4754 5903 6979; do
    curl -sSf -o "$DIR/rfc$RFC.txt" "https://www.rfc-editor.org/rfc/rfc$RFC.txt"
done

CAVP=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components
curl -sSfL -o "$DIR/ecccdhtestvectors.zip" "$CAVP/ecccdhtestvectors.zip"
unzip -o -q "$DIR/ecccdhtestvectors.zip" KAS_ECC_CDH_PrimitiveTest.txt -d "$DIR"
