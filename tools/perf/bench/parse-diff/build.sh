#!/bin/sh
set -e
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/../../../.." && pwd)
REV=${1:-HEAD}; ARCH=${2:-arm64}
O=$(sh $D/../oldsrc.sh "$REV"); N=$ROOT/src
W=$ROOT/tools/perf/data/work/parse-diff-$(basename "$O")-$ARCH; mkdir -p $W
REN=""
for s in json_lines_init json_lines_reset json_lines_free json_lines_feed parse_note_severity \
         json_number_double json_parse json_parse_object json_object_get json_scan_begin \
         json_scan_next json_scan_batch json_draft_column json_draft_end json_keys_put \
         json_keys_drop json_scan_known json_key_prefix_init json_scan_prefixed \
         json_number_text_double json_write json_write_string \
         jstr_dup parse_config_defaults parse_ts_from_text parse_key_rank parse_config_index \
         parse_line parse_line_cached parse_severity_from_fields; do
    REN="$REN -D$s=old_$s"
done
CF="-std=c2y -O1 -g -arch $ARCH -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -w"
clang $CF $REN -DRUN=old_run -I$O -c $D/wrap.c -o $W/w_old.o
clang $CF $REN -I$O -c $O/json.c -o $W/json_old.o
clang $CF $REN -I$O -c $O/parse.c -o $W/parse_old.o
clang $CF -DRUN=new_run -DCACHED -I$N -c $D/wrap.c -o $W/w_new.o
clang $CF -I$N -c $N/json.c -o $W/json_new.o
clang $CF -I$N -c $N/parse.c -o $W/parse_new.o
clang $CF -I$N -c $N/record.c -o $W/record.o
clang $CF -I$N -c "$(sh $D/../pure-util.sh)" -o $W/util.o
clang $CF -I$N -c $ROOT/tools/perf/bench/parse/stubs.c -o $W/stubs.o
clang $CF -I$D -c $D/driver.c -o $W/driver.o
clang $CF -o $W/fdiff $W/w_old.o $W/json_old.o $W/parse_old.o $W/w_new.o $W/json_new.o \
    $W/parse_new.o $W/record.o $W/util.o $W/stubs.o $W/driver.o
echo $W/fdiff
