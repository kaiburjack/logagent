#!/bin/sh
# Builds the differential fuzzer. It compares parse_line at a given revision
# with the tree's version, natively on the macOS workstation with libFuzzer,
# ASan and UBSan.
#   sh tools/perf/bench/parse-diff/build.sh [rev] [arm64|x86_64]   -> prints the binary
#   sh tools/perf/bench/parse-diff/run.sh [rev] [arch] [seconds]     builds and runs it
set -e
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../.." && pwd)
REV=${1:-HEAD}; ARCH=${2:-arm64}
O=$(sh $D/../oldsrc.sh "$REV"); N=$ROOT/src
W=$ROOT/tools/perf/data/work/parse-diff-$(basename "$O")-$ARCH; mkdir -p $W
REN=""
for s in json_number_double json_parse json_parse_object json_object_get json_scan_begin \
         json_scan_next json_scan_batch json_number_text_double json_write json_write_string \
         jstr_dup parse_config_defaults parse_ts_from_text parse_key_rank parse_config_index \
         parse_line parse_severity_from_fields; do
    REN="$REN -D$s=old_$s"
done
CF="-std=c2y -O1 -g -arch $ARCH -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -w"
clang $CF $REN -DRUN=old_run -I$O -c $D/wrap.c -o $W/w_old.o
clang $CF $REN -I$O -c $O/json.c -o $W/json_old.o
clang $CF $REN -I$O -c $O/parse.c -o $W/parse_old.o
clang $CF -DRUN=new_run -I$N -c $D/wrap.c -o $W/w_new.o
clang $CF -I$N -c $N/json.c -o $W/json_new.o
clang $CF -I$N -c $N/parse.c -o $W/parse_new.o
clang $CF -I$N -c $N/record.c -o $W/record.o
clang $CF -I$N -c "$(sh $D/../pure-util.sh)" -o $W/util.o
clang $CF -I$N -c $ROOT/tools/perf/bench/parse/stubs.c -o $W/stubs.o
clang $CF -I$D -c $D/driver.c -o $W/driver.o
clang $CF -o $W/fdiff $W/w_old.o $W/json_old.o $W/parse_old.o $W/w_new.o $W/json_new.o \
    $W/parse_new.o $W/record.o $W/util.o $W/stubs.o $W/driver.o
echo $W/fdiff
