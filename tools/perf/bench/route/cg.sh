#!/bin/sh
# Instructions a record for routing, per scenario of bench.c: the file's
# program, the table as it is written, and what making the file's program
# costs.
# Run in the builder, after `make` (it links the tree's own objects):
#   sh tools/perf/bench/route/cg.sh [tag]            the table
#   sh tools/perf/bench/route/cg.sh <tag> <scenario> [mode]   where one scenario's go, by function,
#                                                         a record or (mode build) a program made
# Counted by callgrind as the difference between two counts of records, so what
# a run costs to start is not in it, and with the making of the records taken
# off.
set -e
cd "$(dirname "$0")/../../../.."
ulimit -n 4096 # valgrind will not start under the container's limit
tag=${1:-tree}
W=tools/perf/data/work
mkdir -p $W
B=$W/route-bench.$tag

# The agent's own link line, with this in place of main.
link=$(make -n -B build/logagent 2>/dev/null | tail -1)
obj=$W/route-bench.$tag.o
cflags=$(make -n -B build/cond.o 2>/dev/null | grep -- '-c -o build/cond.o' | sed -e 's/ -c -o .*//' -e 's/^[^ ]* //')
# shellcheck disable=SC2086
clang $cflags -w -c -o $obj tools/perf/bench/route/bench.c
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
    # A program is made a few dozen times, and records are routed by the thousand.
    n=20000
    [ "$mode" = build ] && n=50
    valgrind --tool=callgrind --dump-instr=yes --callgrind-out-file=$W/route-bench.$tag.out \
        "$B" "$2" "$mode" $n >/dev/null 2>&1
    nm -n "$B" > $W/route-bench.$tag.nm
    python3 tools/perf/callgrind/instr.py $W/route-bench.$tag.out $W/route-bench.$tag.nm 16 |
        awk -v n=$n 'NR==1{print; next} {printf "%s %8.1f/each %s\n", $1, $2/n, $3}'
    exit 0
fi

printf '%-40s %6s %6s %8s %8s %10s\n' scenario rules steps program written building
n=0
while "$B" $n none 1 >/dev/null 2>&1; do
    name=$("$B" $n prog 1 | sed -e 's/: .*//')
    steps=$("$B" $n prog 1 | sed -e 's/.*: \([0-9]*\) steps.*/\1/')
    rules=$("$B" $n build 1 | sed -e 's/.*: \([0-9]*\) rules.*/\1/')
    [ "$("$B" $n prog 4000)" = "$("$B" $n plain 4000)" ] || { echo "scenario $n: the program and the table disagree"; exit 1; }
    c=$(per $n none)
    p=$(( $(per $n prog) - c ))
    w=$(( $(per $n plain) - c ))
    ba=$(count $n build 20)
    bb=$(count $n build 220)
    printf '%-40s %6s %6s %8s %8s %10s\n' "$name" "$rules" "$steps" "$p" "$w" "$(( (bb - ba) / 200 ))"
    n=$((n + 1))
done
