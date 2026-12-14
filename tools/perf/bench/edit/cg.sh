#!/bin/sh
# Instructions a record for the edit rules, per scenario of bench.c: the file's
# program, the same rules written out by hand in C (where bench.c has them:
# what machine code made for the rules could come to), the rules as they are
# written, and what making the file's program costs.
# Run in the builder, after `make` (it links the tree's own objects):
#   sh tools/perf/bench/edit/cg.sh [tag]            the table
#   sh tools/perf/bench/edit/cg.sh <tag> <scenario> [mode]   where one scenario's go, by function
# Counted by callgrind as the difference between two counts of records, so what
# a run costs to start is not in it, and with the copy of the fields taken off.
set -e
cd "$(dirname "$0")/../../../.."
ulimit -n 4096 # valgrind will not start under the container's limit
tag=${1:-tree}
W=tools/perf/data/work
mkdir -p $W
B=$W/edit-bench.$tag

# The agent's own link line, with this in place of main.
link=$(make -n -B build/logagent 2>/dev/null | tail -1)
obj=$W/edit-bench.$tag.o
cflags=$(make -n -B build/cond.o 2>/dev/null | grep -- '-c -o build/cond.o' | sed -e 's/ -c -o .*//' -e 's/^[^ ]* //')
# shellcheck disable=SC2086
clang $cflags -w -c -o $obj tools/perf/bench/edit/bench.c
# The link line is a command as make would run it.
sh -c "$(echo "$link" | sed -e "s#build/main.o#$obj#" -e "s#-o build/logagent#-o $B#")"

count() {
    valgrind --tool=callgrind --callgrind-out-file=/dev/null "$B" "$1" "$2" "$3" 2>&1 >/dev/null |
        awk '/Collected/ {print $NF}'
}
per() {
    a=$(count "$1" "$2" 2000)
    b=$(count "$1" "$2" 22000)
    echo $(( (b - a) / 20000 ))
}

if [ -n "$2" ]; then
    mode=${3:-prog}
    valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=$W/edit-bench.$tag.out \
        "$B" "$2" "$mode" 20000 >/dev/null 2>&1
    nm -n "$B" > $W/edit-bench.$tag.nm
    python3 tools/perf/callgrind/instr.py $W/edit-bench.$tag.out $W/edit-bench.$tag.nm 16 |
        awk -v n=20000 'NR==1{print; next} {printf "%s %8.1f/record %s\n", $1, $2/n, $3}'
    exit 0
fi

printf '%-36s %6s %7s %8s %6s %8s %9s\n' scenario steps program by-hand rules written building
n=0
while "$B" $n copy 1 >/dev/null 2>&1; do
    name=$("$B" $n prog 1 | sed -e 's/: .*//')
    steps=$("$B" $n prog 1 | sed -e 's/.*: \([0-9]*\) steps.*/\1/')
    rules=$("$B" $n build 1 | sed -e 's/.*: \([0-9]*\) rules.*/\1/')
    [ "$("$B" $n prog 4000)" = "$("$B" $n plain 4000)" ] || { echo "scenario $n: the program and the rules disagree"; exit 1; }
    c=$(per $n copy)
    p=$(( $(per $n prog) - c ))
    w=$(( $(per $n plain) - c ))
    h=-
    if "$B" $n hand 1 >/dev/null 2>&1; then
        [ "$("$B" $n prog 4000)" = "$("$B" $n hand 4000)" ] || { echo "scenario $n: the program and the hand disagree"; exit 1; }
        h=$(( $(per $n hand) - c ))
    fi
    ba=$(count $n build 20)
    bb=$(count $n build 220)
    printf '%-36s %6s %7s %8s %6s %8s %9s\n' "$name" "$steps" "$p" "$h" "$rules" "$w" "$(( (bb - ba) / 200 ))"
    n=$((n + 1))
done
