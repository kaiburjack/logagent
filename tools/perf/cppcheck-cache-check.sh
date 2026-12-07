#!/bin/sh
# Does a restored cppcheck build directory (CI's cache of build/analyze/cppcheck)
# ever pass a file it should fail? Run in the builder:
#   scripts/devpod.sh run 'sh tools/perf/cppcheck-cache-check.sh'
# Each case copies the tree to a scratch directory, plants a build directory
# made from one version of a source file, then analyses another version whose
# timestamp is older than every file in that build directory -- the case a
# timestamp-based cache would get wrong.
set -u
W=${TMPDIR:-/tmp}/cppcheck-cache-check
SRC=src/util.c
FINDING='int la_cache_probe(void); int la_cache_probe(void) { int unread = 1; return 0; }'

tree() { # DIR [finding] -> a copy of the tree, the finding appended to SRC if asked
  rm -rf "$1" && mkdir -p "$1" && git ls-files -z | xargs -0 cp --parents -t "$1"
  [ "${2:-}" = finding ] && printf '\n%s\n' "$FINDING" >> "$1/$SRC"
  return 0
}
analyze() { (cd "$1" && make analyze-cppcheck >/dev/null 2>&1); }
old() { touch -d '2001-01-01' "$1/$SRC"; }

rc=0
check() { # NAME WANT(pass|fail) DIR
  if analyze "$3"; then got=pass; else got=fail; fi
  if [ "$got" = "$2" ]; then echo "ok    $1: $got"; else echo "WRONG $1: $got, want $2"; rc=1; fi
}

tree "$W/clean" && analyze "$W/clean" || { echo "the clean tree does not pass"; exit 1; }
tree "$W/dirty" finding
check "the finding, no cache" fail "$W/dirty"

# A cache from the clean tree, a changed file older than it: reanalysed?
tree "$W/a" finding && old "$W/a" && mkdir -p "$W/a/build/analyze"
cp -a "$W/clean/build/analyze/cppcheck" "$W/a/build/analyze/"
check "clean cache, changed file with an old time" fail "$W/a"

# A cache holding the finding, the same file unchanged: reported again?
tree "$W/b" finding && mkdir -p "$W/b/build/analyze"
cp -a "$W/dirty/build/analyze/cppcheck" "$W/b/build/analyze/"
check "cache with the finding, file unchanged" fail "$W/b"

# A cache holding the finding, the file fixed but older: passes?
tree "$W/c" && old "$W/c" && mkdir -p "$W/c/build/analyze"
cp -a "$W/dirty/build/analyze/cppcheck" "$W/c/build/analyze/"
check "cache with the finding, file fixed with an old time" pass "$W/c"

rm -rf "$W"
exit $rc
