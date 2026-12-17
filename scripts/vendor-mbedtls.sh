#!/bin/sh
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
