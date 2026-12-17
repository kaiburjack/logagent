#!/bin/sh
status=0
for proof in "$@"; do
    name=${proof#./}
    name=${name%.c}
    opts=$(sed -nE 's|^// cbmc: (.*)$|\1|p' "$proof")
    if [ -z "$opts" ]; then
        echo "FAILED   $name: no // cbmc: line with its loop bounds"
        status=1
        continue
    fi
    expect=$(sed -nE 's|^// expect: (.*)$|\1|p' "$proof")
    log=/tmp/$(echo "$name" | tr / _).log
    start=$(date +%s)
    # shellcheck disable=SC2086
    timeout "${CBMC_TIMEOUT:-1800}" cbmc $opts --c23 --object-bits 16 --drop-unused-functions \
        --bounds-check --pointer-check --pointer-overflow-check --pointer-primitive-check \
        --signed-overflow-check --div-by-zero-check --undefined-shift-check \
        --unwinding-assertions --trace \
        -D_GNU_SOURCE -D'_Countof(a)=(sizeof(a)/sizeof((a)[0]))' -I /w/src \
        "$proof" > "$log" 2>&1
    rc=$?
    took=$(($(date +%s) - start))
    properties=$(sed -nE 's/^\*\* ([0-9]+) of ([0-9]+) failed.*$/\1 of \2 refuted/p' "$log")
    case "$expect:$rc" in
    :0) echo "proved   $name ($properties, ${took}s)" ;;
    failure:10) echo "refuted  $name, as it has to be ($properties, ${took}s)" ;;
    *:124)
        echo "FAILED   $name: no answer in ${took}s"
        status=1
        ;;
    *)
        echo "FAILED   $name: cbmc exit $rc${expect:+, expected a refutation} ($properties, ${took}s)"
        grep -E 'FAILURE$|^(.*error|PARSING ERROR|CONVERSION ERROR)' "$log" | head -20 | sed 's/^/           /'
        status=1
        ;;
    esac
done
exit "$status"
