#!/bin/sh
# Measures how many bytes each size setting of the release build saves. Runs
# in the builder.
#
#   scripts/devpod.sh run 'sh tools/perf/bench/size/variants.sh [arch...]'
#
# The first variant is the release build as the Makefile defines it (`make
# static-<arch>`): the toolchain image's clang, -O3 and thin LTO, -Oz for the
# modules that no log line passes through (SIZE_MODULES), -Os for the
# libraries, no unwind tables, packed relocations, static-pie against musl,
# and stripped. Each other variant undoes one of these settings, or goes one
# step further, through the make variables on its line. Each variant is built
# into build-size/<variant>/<arch>. The report gives its stripped size and
# its gzip size. BuildKit compresses image layers with gzip level 6, so that
# column is close to what a node pulls.
#
# Size is only half of the trade-off. The other half is the cost per line,
# measured with scripts/allocdrill.sh under callgrind (BIN=, SHAPE=gke TLS=1
# SINK=gcp, and the plain default) and with scripts/trickledrill.sh. The
# Makefile lists what the current settings measured.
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
    # -B because make does not notice a change of flags. Without it, a
    # directory that an earlier run built with other settings would be
    # reported as this variant.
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
