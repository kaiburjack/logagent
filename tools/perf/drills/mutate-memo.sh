#!/bin/sh
# Each mutation: apply to src/pipeline.c, build build-mut unit tests, run, restore.
cp src/pipeline.c /tmp/pipeline.c.orig
cp src/podcache.c /tmp/podcache.c.orig
trap 'cp /tmp/pipeline.c.orig src/pipeline.c; cp /tmp/podcache.c.orig src/podcache.c' EXIT
run() {
  name=$1; file=$2; old=$3; new=$4
  python3 - "$file" "$old" "$new" <<'PY'
import sys
p, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(p).read()
assert s.count(old) == 1, (old, s.count(old))
open(p, 'w').write(s.replace(old, new))
PY
  if make -j16 BUILD=build-mut build-mut/unit_tests >/tmp/mut.build 2>&1 && ./build-mut/unit_tests >/tmp/mut.out 2>&1; then
    echo "SURVIVED $name"
  else
    echo "caught   $name ($(grep -c FAIL /tmp/mut.out) failing)"
  fi
  cp /tmp/pipeline.c.orig src/pipeline.c; cp /tmp/podcache.c.orig src/podcache.c
}
run maybe-as-always src/pipeline.c "        if (a == APPLIES_ALWAYS)
            src->route_always |= (uint8_t)(1u << src->route_count);" "        src->route_always |= (uint8_t)(1u << src->route_count);"
run never-rebuild src/pipeline.c "    if (src->route_tables != p->merged_gen || src->route_meta_gen != meta_gen)" "    if (src->route_tables == 0)"
run ignore-meta-gen src/pipeline.c "    if (src->route_tables != p->merged_gen || src->route_meta_gen != meta_gen)" "    if (src->route_tables != p->merged_gen)"
run no-gen-bump src/pipeline.c "    if (++p->merged_gen == 0)
        p->merged_gen = 1;

    const route_table *lct" "    if (p->merged_gen == 0)
        p->merged_gen = 1;

    const route_table *lct"
run drop-overflow src/pipeline.c "    if (!src->route_more)
        return nullptr;" "    return nullptr;"
run resume-off-by-one src/pipeline.c "            src->route_resume = i;" "            src->route_resume = i + 1;"
run stop-after-maybe src/pipeline.c "        src->route_rule[src->route_count++] = (uint16_t)i;
        if (a == APPLIES_ALWAYS)
            return;" "        src->route_rule[src->route_count++] = (uint16_t)i;
        return;"
run no-sync-bump src/podcache.c "    if (synced != pc->synced)
        pc->generation++;" "    (void)0;"
