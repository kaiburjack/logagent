#!/bin/sh
# Runs the analyzer checkers that `make analyze` leaves off, over src/ and
# with the same flags:
#   - Clang's alpha and optin checkers, including taint, one file at a time
#     and across files;
#   - GCC's taint checker, as is, and with the functions that receive
#     untrusted bytes marked;
#   - cppcheck's misc addon. The CERT addon is no longer open source, and
#     this code does not follow the MISRA style.
# Run it in the builder:
#   scripts/devpod.sh run 'sh tools/perf/analyze-extra.sh'
# Each tool's findings go to tools/perf/data/analyze-extra/, and the script
# prints a count per checker. Nothing here fails. The output is for triage,
# not a gate.
cd "$(dirname "$0")/../.." || exit 1
OUT=tools/perf/data/analyze-extra
rm -rf $OUT
mkdir -p $OUT
NPROC=$(sh scripts/cpus.sh)

var() { make --no-print-directory -pn analyze-clang 2>/dev/null | sed -n "s/^$1 := //p" | head -1; }
CLANG_FLAGS=$(var CLANG_ANALYZE_FLAGS)
GCC_FLAGS=$(var GCC_ANALYZE_FLAGS)
CPP_FLAGS=$(var ANALYZE_CPPFLAGS)
CLANG=$(ls -d /usr/lib/llvm-*/bin/clang 2>/dev/null | sort -V | tail -1)
GCC=${GCC:-gcc}
export CLANG GCC CLANG_FLAGS GCC_FLAGS CPP_FLAGS OUT

CHECKERS=alpha.core,alpha.deadcode,alpha.security,alpha.unix,optin.core,optin.portability,optin.taint

# Clang: each file on its own, as the analyze target runs it.
printf '%s\n' src/*.c | xargs -P "$NPROC" -I{} sh -c '
  eval "set -- $CLANG_FLAGS"
  "$CLANG" "$@" --analyze -Xanalyzer -analyzer-output=text \
    -Xanalyzer -analyzer-checker='"$CHECKERS"' "{}" -o /dev/null 2>&1' \
  | grep -E "^src/.*: warning: .*\[[a-zA-Z.]+\]$" | sort -u > $OUT/clang.txt

# GCC: only the taint checker, because the analyze target runs the others.
printf '%s\n' src/*.c | xargs -P "$NPROC" -I{} sh -c '
  eval "set -- $CPP_FLAGS $GCC_FLAGS"
  "$GCC" "$@" -fanalyzer -fanalyzer-checker=taint -fdiagnostics-plain-output \
    -c -o /dev/null "{}" 2>&1' \
  | grep -E "^src/.*: warning: .*\[-Wanalyzer-[a-z-]+\]$" | sort -u > $OUT/gcc-taint.txt

# cppcheck's misc addon, with the same suppressions as the analyze target.
eval "set -- $CPP_FLAGS"
cppcheck --quiet --std=c2y --enable=all --inconclusive --addon=misc \
  --suppress=missingIncludeSystem --suppress=checkersReport --suppress=unmatchedSuppression \
  --suppressions-list=.cppcheck-suppressions --template='{file}:{line}: {severity}: {message} [{id}]' \
  -j"$NPROC" "$@" src/ 2>&1 | grep -E "\[misc-[A-Za-z0-9-]+\]$" | sort -u > $OUT/cppcheck-misc.txt

# Clang across files (CTU). Every function body is visible from every other
# file, so the analyzer can follow one path from where bytes are read to
# where they are parsed.
CTU=$(pwd)/$OUT/ctu
mkdir -p $CTU/ast
printf '%s\n' src/*.c | xargs -P "$NPROC" -I{} sh -c '
  eval "set -- $CLANG_FLAGS"
  "$CLANG" "$@" -emit-ast -o "'"$CTU"'/ast/$(basename {}).ast" "{}" 2>/dev/null'
EXTDEF=$(dirname "$CLANG")/clang-extdef-mapping
for f in src/*.c; do
  eval "set -- $CLANG_FLAGS"
  "$EXTDEF" "$f" -- "$@" 2>/dev/null | sed "s| [^ ]*$| ast/$(basename $f).ast|"
done | sort -u -k1,1 > $CTU/externalDefMap.txt
printf '%s\n' src/*.c | xargs -P "$NPROC" -I{} sh -c '
  eval "set -- $CLANG_FLAGS"
  "$CLANG" "$@" --analyze -Xanalyzer -analyzer-output=text \
    -Xanalyzer -analyzer-checker='"$CHECKERS"' \
    -Xanalyzer -analyzer-config -Xanalyzer experimental-enable-naive-ctu-analysis=true,ctu-dir='"$CTU"',ctu-index-name=externalDefMap.txt \
    "{}" -o /dev/null 2>&1' \
  | grep -E "^src/.*: warning: .*\[[a-zA-Z.]+\]$" | sort -u > $OUT/clang-ctu.txt

# GCC's taint checker with marked entry points. In a copy of src/, the
# functions that receive untrusted bytes (the ones the fuzz targets call)
# are marked tainted_args. The checker reports any index or size derived
# from their arguments that is not bounds-checked. The length of a
# (pointer, length) pair counts as such, so s[n - 1] alone is reported.
TAINT=$OUT/taint
mkdir -p $TAINT
cp -R src $TAINT/
python3 - $TAINT/src <<'PY'
import os, re, sys
d = sys.argv[1]
fns = ["cri_parse", "parse_line", "text_parse", "text_detect", "json_parse", "json_parse_object",
       "json_scan_begin", "multiline_classify", "redact_apply", "redact_may_mask",
       "redact_scan_all", "httplog_slots", "es_bulk_read", "otlp_response_read", "pb_read_init"]
for f in os.listdir(d):
    if f.endswith(".h"):
        p = os.path.join(d, f)
        s = open(p).read()
        for fn in fns:
            s = re.sub(r"(?m)^((?:static inline |extern )?[A-Za-z_][\w \*]*?\b)(%s)\(" % fn,
                       r"__attribute__((tainted_args)) \1\2(", s)
        open(p, "w").write(s)
PY
for f in cri parse text json multiline redact httplog eswire otlpwire proto; do
  eval "set -- $CPP_FLAGS $GCC_FLAGS"
  "$GCC" "$@" -I$TAINT/src -fanalyzer -fanalyzer-checker=taint -fdiagnostics-plain-output \
    -c -o /dev/null $TAINT/src/$f.c 2>&1
done | grep -E ": warning: .*\[-Wanalyzer-[a-z-]+\]$" | sed "s|^$TAINT/||" | sort -u > $OUT/gcc-taint-marked.txt

for f in clang clang-ctu gcc-taint gcc-taint-marked cppcheck-misc; do
  echo "== $f: $(wc -l < $OUT/$f.txt) finding(s)"
  sed -E 's/.*\[([^]]+)\]$/\1/' $OUT/$f.txt | sort | uniq -c | sort -rn
done
