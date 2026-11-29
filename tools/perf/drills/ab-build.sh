#!/bin/sh
# Build the baseline worktree's static arm64 binary (stripped + unstripped twin)
set -e
cd /work/build/base-src
make -j16 static-arm64 >/dev/null 2>&1 && echo "base stripped ok"
make -j16 static-arm64 BUILD=build-muslg RELEASE_OPT='-O3 -g -flto=thin' CROSS_LDFLAGS='-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none' >/dev/null 2>&1 && echo "base muslg ok"
ls -la build/arm64/logagent build-muslg/logagent
