#!/bin/sh
# Milliseconds of one control-plane survey (the pod-cache walk behind the
# page's pickers, run on the control plane's loop) in the builder:
#   sh tools/perf/bench/survey/run.sh [src dir] [tag] [pods] [rounds]
# Links against the tree's build -- make build/logagent first; only cpui.c is
# taken from src dir (tools/perf/bench/oldsrc.sh <rev> gives an older one).
set -e
D=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$D/../../../.." && pwd)
SRC=$(cd "${1:-$ROOT/src}" && pwd)
TAG=${2:-tree}
PODS=${3:-32768}
ROUNDS=${4:-5}
W=$ROOT/tools/perf/data/work
mkdir -p "$W"
cd "$ROOT"
PM=$W/print.mk
# shellcheck disable=SC2016 # make expands it, not the shell
printf 'print-%%:\n\t@echo $($*)\n' > "$PM"
v() { make -s -f Makefile -f "$PM" "print-$1"; }
CC=$(v CC)
B=$W/survey-bench.$TAG
# shellcheck disable=SC2046 # the flag and object lists are meant to split
$CC $(v CPPFLAGS) $(v CFLAGS) -DCPUI_C="\"$SRC/cpui.c\"" -c -o "$B.o" "$D/bench.c"
# shellcheck disable=SC2046
$CC $(v LDFLAGS) -o "$B" "$B.o" $(v OBJ_LIB | tr ' ' '\n' | grep -v '/cpui\.o$') \
    $(v MBEDTLS_OBJ) $(v NGHTTP2_OBJ) $(v LDLIBS)
printf '%s: ' "$TAG"
"$B" "$PODS" "$ROUNDS"
