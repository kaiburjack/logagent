#!/bin/sh
set -u
W=${TMPDIR:-/tmp}/cppcheck-cache-check
SRC=src/util.c
FINDING='int la_cache_probe(void); int la_cache_probe(void) { int unread = 1; return 0; }'

tree() {
  rm -rf "$1" && mkdir -p "$1" && git ls-files -z | xargs -0 cp --parents -t "$1"
  [ "${2:-}" = finding ] && printf '\n%s\n' "$FINDING" >> "$1/$SRC"
  return 0
}
analyze() { (cd "$1" && make analyze-cppcheck >/dev/null 2>&1); }
old() { touch -d '2001-01-01' "$1/$SRC"; }

rc=0
check() {
  if analyze "$3"; then got=pass; else got=fail; fi
  if [ "$got" = "$2" ]; then echo "ok    $1: $got"; else echo "WRONG $1: $got, want $2"; rc=1; fi
}

tree "$W/clean" && analyze "$W/clean" || { echo "the clean tree does not pass"; exit 1; }
tree "$W/dirty" finding
check "the finding, no cache" fail "$W/dirty"

tree "$W/a" finding && old "$W/a" && mkdir -p "$W/a/build/analyze"
cp -a "$W/clean/build/analyze/cppcheck" "$W/a/build/analyze/"
check "clean cache, changed file with an old time" fail "$W/a"

tree "$W/b" finding && mkdir -p "$W/b/build/analyze"
cp -a "$W/dirty/build/analyze/cppcheck" "$W/b/build/analyze/"
check "cache with the finding, file unchanged" fail "$W/b"

tree "$W/c" && old "$W/c" && mkdir -p "$W/c/build/analyze"
cp -a "$W/dirty/build/analyze/cppcheck" "$W/c/build/analyze/"
check "cache with the finding, file fixed with an old time" pass "$W/c"

rm -rf "$W"
exit $rc
