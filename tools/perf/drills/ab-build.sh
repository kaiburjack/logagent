#!/bin/sh
set -e
cd "${1:?usage: $0 <source folder>}"
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
log=$(mktemp)
trap 'rm -f "$log"' EXIT

build() {
    what=$1
    shift
    make -j16 "static-$arch" "$@" > "$log" 2>&1 || {
        tail -20 "$log"
        exit 1
    }
    echo "$what ok"
}

build stripped
build "with symbols" BUILD=build-muslg PGO=0 RELEASE_OPT='-O3 -g -flto=thin' \
    CROSS_LDFLAGS='-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none'
ls -la "build/$arch/logagent" "build-muslg/$arch/logagent"
