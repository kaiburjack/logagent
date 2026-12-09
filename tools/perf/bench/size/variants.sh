#!/bin/sh
# What each of the release build's size settings is worth (builder).
#
#   scripts/devpod.sh run 'sh tools/perf/bench/size/variants.sh [arch...]'
#
# The first variant is the release as the Makefile has it -- `make
# static-<arch>`: the toolchain image's clang, -O3 and thin LTO, the modules
# no line passes through at -Oz (SIZE_MODULES), the libraries at -Os, no
# unwind tables, packed relocations, static-pie against musl, stripped. Each
# of the others undoes one of those, or goes one step further, through the
# make variables on its line. Every variant is built into
# build-size/<variant>/<arch> and reported as its stripped size and what gzip
# makes of it: level 6 is what BuildKit compresses an image layer with, so
# that column is close to what a node pulls.
#
# Size is half of it. What a variant costs a line is the other half, and is
# measured with scripts/allocdrill.sh under callgrind (BIN=, SHAPE=gke TLS=1
# SINK=gcp and the bare default) and scripts/trickledrill.sh; the Makefile
# says what the present settings measured.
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
    # -B: make cannot see a change of flags, so a directory an earlier run
    # built with other settings would otherwise be reported as this one.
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
    build unwind      NO_UNWIND=
    build rela        CROSS_LDFLAGS="$RELA"
    build libs-O2     MBEDTLS_CFLAGS="-O2 $LIBS" NGHTTP2_CFLAGS="-O2 $LIBS"
    build all-O3      SIZE_MODULES=
    build all-Os      RELEASE_OPT="-Os -flto=thin $NOUNWIND"
    build libs-Oz     MBEDTLS_CFLAGS="-Oz $LIBS" NGHTTP2_CFLAGS="-Oz $LIBS"
    build no-lto      RELEASE_OPT="-O3 $NOUNWIND"
done
