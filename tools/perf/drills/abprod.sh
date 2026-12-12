#!/bin/sh
# Two binaries, alternated, in the production shape: what each costs in
# processor time and page faults with lines arriving live, and the most
# memory each holds -- with lines arriving, and when 110 containers' backlogs
# are read at once.
#
#   scripts/devpod.sh run 'A=build/ab/head B=build/ab/new sh tools/perf/drills/abprod.sh'
#
# The live run is scripts/ratedrill.sh as a GKE node runs: 110 containers,
# three of them writing 3,000 lines a second between them, every second one
# of the rest a line now and then, Cloud Logging answering after 50 ms. The
# backlog run is gkemem.sh. The live run reads the counters every ten seconds,
# as a node is scraped, so that the drill's own reading is not most of what
# is measured. A round runs A then B, the next B then A, so that
# a host growing busier or quieter in between moves both alike; the VM counts
# time stolen by the host as the agent's, so only pairs taken together are
# comparable. ROUNDS (3), SECS (20) for the live run; ONLY=rate or ONLY=mem.
set -u
A=${A:?A=binary}; B=${B:?B=binary}
ROUNDS=${ROUNDS:-3}; SECS=${SECS:-20}; ONLY=${ONLY:-}
cd "$(dirname "$0")/../../.." || exit 1

rate() {
    out=$(FILES=110 BUSY=3 QUIET_EVERY=2 RATE=3000 DELAY_MS=50 SCRAPE_EVERY=10 SECS=$SECS REST=3 BIN=./$2 \
          sh scripts/ratedrill.sh 2>/dev/null)
    cpu=$(echo "$out" | awk '/^cpu while writing/{print $4}')
    flt=$(echo "$out" | awk '/^cpu while writing/{print $6}')
    peak=$(echo "$out" | awk '/^peak rss kB/{print $4}')
    drop=$(echo "$out" | awk '/^dropped/{print $2}')
    printf '%-6s live  cpu %6s ms/s  faults %5s/s  peak rss %5s kB  dropped %s\n' \
        "$1" "${cpu:-?}" "${flt:-?}" "${peak:-?}" "${drop:-?}"
}

mem() {
    out=$(REST=1 BIN=./$2 sh tools/perf/drills/gkemem.sh 2>/dev/null)
    printf '%-6s start %s\n' "$1" "$out"
}

i=0
while [ $i -lt "$ROUNDS" ]; do
    i=$((i + 1))
    if [ $((i % 2)) -eq 1 ]; then set -- A "$A" B "$B"; else set -- B "$B" A "$A"; fi
    [ "$ONLY" = mem ] || { rate "$1" "$2"; rate "$3" "$4"; }
    [ "$ONLY" = rate ] || { mem "$1" "$2"; mem "$3" "$4"; }
done
