#!/bin/sh
# Tests scripts/hardening-check.sh with a binary for each line of its
# report. One binary is linked the way the check requires. Each other binary
# is linked on purpose so that it lacks one thing the check rejects or
# reports. Run in the builder:
#
#   scripts/devpod.sh run 'cd /work && sh tools/perf/hardening-selftest.sh'
set -u
cd "$(dirname "$0")/../.." || exit 1
clang=${CLANG:-clang}
sysroot=${SYSROOT_DIR:-/opt/sysroot}
d=$(mktemp -d "${TMPDIR:-/tmp}/hardening-selftest.XXXXXX")
trap 'rm -rf "$d"' EXIT
bad=0

cat > "$d/p.c" <<'C'
#include <stdio.h>
#include <string.h>
static int value = 7;
#ifdef IN_TEXT
__attribute__((section(".text"))) int *const in_text = &value;
#endif
__attribute__((noinline)) static int copy(const char *from, size_t n)
{
    char to[64];
    memcpy(to, from, n);
    return puts(to);
}
int main(int argc, char **argv)
{
#ifdef IN_TEXT
    value += *in_text;
#endif
    return copy(argv[0], (size_t)argc) + value;
}
C

# expect NAME 'LINE PATTERN' EXIT COMPILER...
# Builds p.c with COMPILER... as NAME, and checks that hardening-check.sh
# exits with EXIT and prints a line that matches LINE PATTERN.
expect() {
    name=$1 want=$2 status=$3
    shift 3
    if ! "$@" -o "$d/$name" "$d/p.c" > "$d/$name.log" 2>&1; then
        echo "FAIL $name: does not build"
        sed 's/^/     /' "$d/$name.log" | head -5
        bad=1
        return
    fi
    out=$(sh scripts/hardening-check.sh "$d/$name")
    got=$?
    if [ "$got" -ne "$status" ] || ! printf '%s\n' "$out" | grep -qE "$want"; then
        echo "FAIL $name: exit $got, wanted $status and a line '$want'"
        printf '%s\n' "$out" | sed 's/^/     /'
        bad=1
    else
        echo "ok   $name"
    fi
}

for arch in x86_64 aarch64; do
    set -- "$clang" --target="$arch-alpine-linux-musl" --sysroot="$sysroot/$arch-alpine-linux-musl" \
        -O1 -fuse-ld=lld -rtlib=libgcc --unwindlib=none
    expect "$arch-static" '^  ok +no symbol table' 0 "$@" -static-pie -s
    expect "$arch-static-fixed" '^  FAIL +position independent' 1 "$@" -static -no-pie -s
    expect "$arch-static-execstack" '^  FAIL +the stack is not executable' 1 "$@" -static-pie -s -Wl,-z,execstack
    expect "$arch-static-norelro" '^  FAIL +read-only after relocation' 1 "$@" -static-pie -s -Wl,-z,norelro
    expect "$arch-static-symbols" '^  FAIL +no symbol table' 1 "$@" -static-pie
    expect "$arch-static-rwx" '^  FAIL +no segment is writable and executable' 1 "$@" -static -no-pie -s -Wl,--omagic
    expect "$arch-static-textrel" '^  FAIL +no relocation against code' 1 "$@" -static-pie -s -DIN_TEXT -Wl,-z,notext
done
set -- "$clang" --target=x86_64-alpine-linux-musl --sysroot="$sysroot/x86_64-alpine-linux-musl" \
    -O1 -fuse-ld=lld -rtlib=libgcc --unwindlib=none -static-pie -s
expect x86_64-plain '^  off +stack protector' 0 "$@"
expect x86_64-canary '^  (on|few) +stack protector' 0 "$@" -fstack-protector-all
expect x86_64-cet '^  on +control-flow enforcement' 0 "$@" -fcf-protection=full -Wl,-z,force-ibt -Wl,-z,shstk
set -- "$clang" --target=aarch64-alpine-linux-musl --sysroot="$sysroot/aarch64-alpine-linux-musl" \
    -O1 -fuse-ld=lld -rtlib=libgcc --unwindlib=none -static-pie -s
expect aarch64-plain '^  off +return addresses signed' 0 "$@"
expect aarch64-pac '^  (on|few) +return addresses signed' 0 "$@" -mbranch-protection=pac-ret
expect aarch64-bti '^  on +branch targets marked' 0 "$@" -mbranch-protection=standard -Wl,-z,force-bti

# Dynamically linked binaries, built with the machine's own compiler and libc.
set -- "$clang" -O2 -fuse-ld=lld -pie -fPIE
expect dynamic '^  ok +every symbol bound at start' 0 "$@" -Wl,-z,relro,-z,now
expect dynamic-lazy '^  FAIL +every symbol bound at start' 1 "$@" -Wl,-z,relro,-z,lazy
expect dynamic-rpath '^  FAIL +no library search path' 1 "$@" -Wl,-z,relro,-z,now -Wl,-rpath,/opt/somewhere
expect dynamic-plain '^  off +checked libc calls' 0 "$@" -Wl,-z,relro,-z,now -U_FORTIFY_SOURCE
expect dynamic-fortify '^  on +checked libc calls' 0 "$@" -Wl,-z,relro,-z,now -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2

[ "$bad" -eq 0 ] && echo "hardening-selftest: every case as expected"
exit "$bad"
