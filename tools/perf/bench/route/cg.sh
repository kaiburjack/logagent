#!/bin/sh
# Counts the instructions per record that routing takes, for each scenario in
# bench.c. Reports three numbers: with the file's compiled routing program,
# with the table as written, and the cost of building the file's program.
# Run in the builder, after `make`, because it links the tree's own objects:
#   sh tools/perf/bench/route/cg.sh [tag]
#       prints the results table
#   sh tools/perf/bench/route/cg.sh <tag> <scenario> [mode]
#       prints one scenario's instructions by function, per record, or per
#       program built with mode build
# callgrind counts two runs with different numbers of records, and the result
# is the difference per extra record. This leaves out the startup cost. The
# cost of creating the records (mode none) is subtracted too.
set -e
cd "$(dirname "$0")/../../../.."
ulimit -n 4096 # valgrind does not start with the container's default limit
tag=${1:-tree}
W=tools/perf/data/work
mkdir -p $W
B=$W/route-bench.$tag

# Use the agent's own link line, with bench.c's object in place of main.o.
link=$(make -n -B build/logagent 2>/dev/null | tail -1)
obj=$W/route-bench.$tag.o
cflags=$(make -n -B build/cond.o 2>/dev/null | grep -- '-c -o build/cond.o' | sed -e 's/ -c -o .*//' -e 's/^[^ ]* //')
# shellcheck disable=SC2086
clang $cflags -w -c -o $obj tools/perf/bench/route/bench.c
# The link line is a shell command, as make would run it.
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
    # Use 50 builds but 20000 records, because a program is built a few dozen
    # times while records are routed by the thousand.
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
