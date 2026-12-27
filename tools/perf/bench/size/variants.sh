#!/bin/sh
set -eu
cd "$(dirname "$0")/../../../.."

ARCHS=${*:-arm64 amd64}
JOBS=$(sh scripts/cpus.sh)
LIBS="-std=c11 -Wall -fno-common"
NOUNWIND="-fno-asynchronous-unwind-tables -fno-unwind-tables"
RELA="-static-pie -s -fuse-ld=lld -rtlib=libgcc --unwindlib=none"

mkdir -p build-size
printf '%-12s %-6s %10s %10s %10s\n' variant arch bytes gzip-6 gzip-9

build() {
    name=$1
    shift
    log=build-size/$name.$arch.log
    if ! make -B -j"$JOBS" BUILD="build-size/$name" "$@" "static-$arch" > "$log" 2>&1; then
        echo "$name: the build failed, see $log"
        return 0
    fi
    bin=build-size/$name/$arch/logagent
    printf '%-12s %-6s %10s %10s %10s\n' "$name" "$arch" "$(wc -c < "$bin")" \
        "$(gzip -6c "$bin" | wc -c)" "$(gzip -9c "$bin" | wc -c)"
}

for arch in $ARCHS; do
    build release
    build no-pgo      PGO=0
    build unwind      NO_UNWIND=
    build rela        CROSS_LDFLAGS="$RELA"
    build libs-O2     MBEDTLS_CFLAGS="-O2 $LIBS" NGHTTP2_CFLAGS="-O2 $LIBS"
    build all-O3      SIZE_MODULES=
    build all-Os      RELEASE_OPT="-Os -flto=thin $NOUNWIND"
    build libs-Oz     MBEDTLS_CFLAGS="-Oz $LIBS" NGHTTP2_CFLAGS="-Oz $LIBS"
    build no-lto      RELEASE_OPT="-O3 $NOUNWIND"
done
