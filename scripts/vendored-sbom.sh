#!/bin/sh
# The libraries compiled into the release binary, as a CycloneDX document on
# standard output:
#
#   scripts/vendored-sbom.sh > vendored.cdx.json
#
# The binary is one static file in an image with no package database, so no
# scanner can tell what it is made of by looking at it. This says it: Mbed
# TLS and its TF-PSA-Crypto and nghttp2, at the versions their headers in
# third_party/ carry, and musl at the version of third_party/musl/VERSION,
# which the release build holds to the sysroot it links (`musl-is-%` in the
# Makefile). Each with its CPE, which is what a vulnerability database knows
# a C library by. scripts/grype.sh vendored asks one.
#
# Not listed: libgcc's arithmetic helpers from the same sysroot, which have
# no version of their own to be known by.
set -e
cd "$(dirname "$0")/.."

# version FILE NAME: the string a header defines NAME as.
version() {
    v=$(sed -nE "s/^#define +$2 +\"([^\"]+)\".*/\\1/p" "$1")
    [ -n "$v" ] || {
        echo "vendored-sbom.sh: $1 does not define $2" >&2
        exit 1
    }
    echo "$v"
}
mbedtls=$(version third_party/mbedtls/include/mbedtls/build_info.h MBEDTLS_VERSION_STRING)
crypto=$(version third_party/mbedtls/tf-psa-crypto/include/tf-psa-crypto/build_info.h \
    TF_PSA_CRYPTO_VERSION_STRING)
nghttp2=$(version third_party/nghttp2/lib/includes/nghttp2/nghttp2ver.h NGHTTP2_VERSION)
musl=$(cat third_party/musl/VERSION)
case "$musl" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "vendored-sbom.sh: third_party/musl/VERSION is not a version: '$musl'" >&2
    exit 1
    ;;
esac

# component NAME VERSION CPE-VENDOR CPE-PRODUCT PURL
component() {
    printf '    { "type": "library", "name": "%s", "version": "%s",\n' "$1" "$2"
    printf '      "cpe": "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*",\n' "$3" "$4" "$2"
    printf '      "purl": "%s" }' "$5"
}
printf '{\n  "bomFormat": "CycloneDX",\n  "specVersion": "1.6",\n  "version": 1,\n'
printf '  "metadata": { "component": { "type": "application", "name": "logagent" } },\n'
printf '  "components": [\n'
component mbedtls "$mbedtls" arm mbed_tls "pkg:github/Mbed-TLS/mbedtls@v$mbedtls"
printf ',\n'
component tf-psa-crypto "$crypto" arm tf-psa-crypto "pkg:github/Mbed-TLS/TF-PSA-Crypto@v$crypto"
printf ',\n'
component nghttp2 "$nghttp2" nghttp2 nghttp2 "pkg:github/nghttp2/nghttp2@v$nghttp2"
printf ',\n'
component musl "$musl" musl-libc musl "pkg:generic/musl@$musl"
printf '\n  ]\n}\n'
