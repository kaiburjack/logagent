#!/bin/sh
# Replaces third_party/mbedtls with the parts of an Mbed TLS release that the
# build needs.
#
#   tar -xf mbedtls-4.3.0.tar.bz2 -C /tmp
#   scripts/vendor-mbedtls.sh /tmp/mbedtls-4.3.0
#
# Running this script is the whole upgrade. The two configuration headers
# next to the tree are written as diffs against upstream's defaults, and the
# Makefile compiles every .c file in the directories below.
#
# Use the release tarball, not a git checkout. The tarball contains the files
# that upstream generates at release time: the driver wrappers, the error
# table and the configuration checks. A checkout needs python to generate
# them.
#
# The script copies these parts of the tarball, not all of it:
#
#   include/ library/           the TLS and X.509 library
#   tf-psa-crypto/              the cryptography library it is built on:
#     include/                    its public headers
#     core/ dispatch/             the PSA core and its driver dispatch
#     drivers/builtin/            the built-in implementations
#     extras/ platform/ utilities/
#     drivers/pqcp/include/       two headers the public headers include
#                                 whether or not that driver is built
#
# The optional drivers (everest, p256-m, pqcp) are off in the default
# configuration and are not copied. Neither are the tests, the programs or
# the two build systems.
set -e

[ $# -eq 1 ] && [ -f "$1/tf-psa-crypto/core/psa_crypto.c" ] || {
    echo "usage: $0 <extracted mbedtls release directory>" >&2
    exit 2
}
SRC=$1
DST=$(cd "$(dirname "$0")/.." && pwd)/third_party/mbedtls

copy() {
    mkdir -p "$DST/$1"
    rsync -a --delete --exclude=CMakeLists.txt --exclude=Makefile --exclude='*.make' \
        --exclude='*.cmake' --exclude=.gitignore "$SRC/$1/" "$DST/$1/"
}

rm -rf "$DST"
mkdir -p "$DST/tf-psa-crypto"
cp "$SRC/LICENSE" "$DST/LICENSE"
cp "$SRC/tf-psa-crypto/LICENSE" "$DST/tf-psa-crypto/LICENSE"

for d in include library; do
    copy "$d"
done
for d in include core dispatch extras platform utilities drivers/builtin/include \
         drivers/builtin/src drivers/pqcp/include; do
    copy "tf-psa-crypto/$d"
done

version=$(sed -n 's/^#define MBEDTLS_VERSION_STRING  *"\(.*\)"/\1/p' \
              "$DST/include/mbedtls/build_info.h")
echo "vendor-mbedtls: third_party/mbedtls is now ${version:-an unknown version}"
echo "vendor-mbedtls: the library objects do not depend on the tree's file list;"
echo "                rebuild from clean (rm -rf build*/mbedtls) before testing"
