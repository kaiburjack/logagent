# Performance tools

What the agent's CPU and memory are measured with. Run from the repository's
root; "builder" means `scripts/devpod.sh run '...'`, "workstation" the macOS
checkout. Whatever the tools collect -- corpora taken from pods, a node's pod
list, request bodies, build products -- goes to `data/`, which git ignores.

## callgrind/ -- instructions, the referee for a code path (builder)

- `cg.sh <tag> [callgrind flags]` -- `scripts/allocdrill.sh` under callgrind;
  BIN, FORMAT, SINK, SHAPE, TLS, LINES pass through. Prints the total.
- `cgprof.sh <unstripped bin> <tag>` -- the same with `--dump-instr=yes` and
  self cost per function, by address (`instr.py`).
- `cgset.sh <bin> <tag>`, `cgtable.sh [bin]` -- the production-shaped runs, and
  the two tables in `scripts/allocdrill.sh`'s header.
- `cgsinks.sh <bin> <tag> [sinks] [formats]` -- SHAPE=gke to Loki,
  Elasticsearch and OTLP for both corpora; PROFILE=1 adds self cost per
  function.
- `cgdiff.sh <bin a> <bin b> [n]` -- one shape (FORMAT, SINK, SHAPE pass
  through) under both unstripped binaries, and the functions whose self cost
  moved most. gzip's share of an Elasticsearch or OTLP run moves by a few
  tenths of a per cent with where batches were cut; read the code's share
  from the other lines.
- `cgab.sh <tag> [base tag]` -- the working tree built as the unstripped
  static musl binary and run on the eight SHAPE=gke shapes and the replica,
  each total against an earlier run's; the first run of a round is its own
  base. `cgabdiff.sh <tag a> <tag b> <shape> [n]` -- two such runs function
  by function, from the profiles they left.
- `ddprof.sh <unstripped static bin> <tag>` -- the dev-node replica under
  callgrind, attributed by address.
- `instr.py`, `lines.py` (self cost by source line, optionally of one
  function), `fnlines.py` (one function's self cost by source line and the
  chain of inlined calls each line came through, by address -- the one to use
  under LTO), `callers.py` (a function's callers), `annot.py` (one function's
  disassembly with each instruction's count), `massif_top.py`.

Under LTO callgrind's call tree is not to be trusted; self costs by address
are. `instr.py` files glibc's own code under the symbol `data_start`.
Unstripped static musl build: `make static-arm64 BUILD=build-muslg
RELEASE_OPT="-O3 -g -flto=thin" CROSS_LDFLAGS="-static-pie -fuse-ld=lld
-rtlib=libgcc --unwindlib=none"`; with `-fno-omit-frame-pointer
-mno-omit-leaf-frame-pointer` added for perf call graphs.

## replica/ -- one dev node, reproducibly (builder)

`devdrill.sh` runs the dev config against `scripts/gcp-stub.py`, a stand-in
control plane (`cpstub.py`, carrying the LogConfig) and apiserver, with the
gateway's real lines at RATE a second; prints CPU, wakeups, faults and RSS.
BIN, RATE, SECS, PROF pass through. `snapshot.sh` (workstation) collects its
data from the kind cluster into `data/replica/`. Alternate an old and a new
binary on it: absolute numbers move with the workstation's load.

## bench/ -- pure modules, natively (workstation)

- `parse/run.sh [src dir] [tag] [arch]` -- instructions per `parse_line` for
  five line shapes; `parse/cg.sh` is the same under callgrind (builder).
- `redact/run.sh [src dir] [tag] [arch]` -- the masking of allocdrill's JSON
  line, and its parts.
- `gzip/run.sh [src dir] [rounds] [cflags]` -- the gzip stream, fed each
  captured body in `data/bodies` in one piece: size and best-of-rounds time
  per body, the checksum's share apart; `BENCH_OUT=<dir>` keeps the outputs,
  to compare two builds byte for byte. cflags set deflate.c's tunables (`-DDF_MAX_CHAIN=4`).
  `CC=` picks the compiler. Judge a change of code by the builder's compiler
  (`CC=clang`, in the builder), which is the one that ships: Homebrew clang on
  the workstation compiles deflate.c's bit writer differently, and a change
  that was 15% faster there was 0 to 4% slower here. Time moves about 6%
  between runs: alternate the two builds, three pairs at least. For where the
  time goes on the workstation, `sample <pid> 6` while it runs with many
  rounds gives deflate.c lines.
- `edit/cg.sh [tag]` (builder, after `make`) -- instructions a record for the
  edit rules, per scenario of `edit/bench.c`: the file's program, the same
  rules written out by hand in C where bench.c has them (what machine code
  made for the rules could come to), the rules applied as they are written,
  and what making the program costs. `edit/cg.sh <tag> <scenario> [mode]`
  says where one scenario's go, by function.
- `parse-diff/run.sh [rev] [arch] [secs]` -- differential fuzzer: `parse_line`
  at a revision against the tree's, every field compared, under ASan.
- `size/variants.sh [arch...]` (builder) -- the release binary, and beside it
  the same build with one of its size settings undone or taken further (unwind
  tables, packed relocations, the libraries' -Os, the -Oz modules, LTO), each
  into `build-size/<variant>/<arch>`: its stripped size and gzip -6 (what
  BuildKit compresses a layer with) and -9. What a variant costs a line is
  allocdrill's and trickledrill's to say, under callgrind.
  `size/mapsizes.py <map> [top]` -- where a link map's bytes come from (our
  modules, mbedTLS, nghttp2, musl, the linker), by output section; link with
  `LDFLAGS=... -Wl,-Map=<map>` and without `-s` or LTO to see modules.
- `oldsrc.sh <rev>` (an older revision's `src/` for any of these),
  `pure-util.sh` (`util.c` without its statx part), `misc/` (cpuid, musl's
  size classes measured by slot stride).

x86_64 runs under Rosetta, whose instruction counts are of translated code:
compare them only with each other.

## drills/ -- the shapes production has (builder)

- `gkemem.sh` -- 110 containers' backlogs over TLS to Cloud Logging: peak and
  resting RSS. `scrapecost.sh` -- what one /metrics scrape costs at rest.
- `mixdrill.sh`, `tlssuite/run.sh` (every TLS suite against OpenSSL),
  `mutate-memo.sh` (mutations the routing memo's tests must catch),
  `ab-build.sh` (a baseline worktree's binaries).
- `mutate.py --file src/x.c --fn NAME --test CMD` -- every comparison,
  condition, constant, sum and call in the named functions changed one at a
  time, rebuilt and tested; what the tests do not catch is listed in
  `data/mutate/`. `--lcov` leaves out the lines no test runs, `--list` only
  lists. It changes the sources in place: run it in a worktree of its own.
  `mutate-verdicts.sh` runs it over every sink's verdict on an answer.
- `scripts/ratedrill.sh` itself reports CPU and page faults while writing.
- `flakedrill.sh [RUNS] [CPUS]` -- `make itest` again and again pinned to a
  CI runner's processors, the failing cases counted by name; ASAN=1 for the
  sanitizer build, LOGAGENT_ITEST_JOBS for more cases to a processor.
- `killdrill.py` -- the agent killed, stopped and restarted at random while
  containers write, rotate and restart, with OUTAGE=1 the destination
  refusing for stretches too; every line written must arrive, and nothing
  else. Settings in its header; `SECS=300 PODS=8 RATE=400 OUTAGE=1` is the
  long run.

## live/ -- the dev fleet (workstation)

- `fleetcpu.sh [secs]` -- every agent's CPU, wakeups, faults, I/O and memory.
- `prof.sh '<command>'` -- perf, strace or bpftrace in the podman VM's PID
  namespace; the image is built from `Containerfile.prof`.
- `compare.sh [secs]` -- logagent against the OpenTelemetry Collector of
  `deploy/dev/otel-agent.yaml` on every node: CPU summed over threads,
  wakeups, resident and peak memory, and the lines each read in the window.
- `dashboard-live.py [--prometheus URL] [dashboard.json ...]` -- every query
  of the dashboards asked of the fleet's Prometheus as Grafana would: one it
  refuses is an error, one that answers nothing is listed, to be read against
  what the fleet is doing.

## verify.sh -- before a commit (builder)

Build, unit suite plain, under ASan, as static arm64 and as amd64 under the
emulator, the analyzers, the fuzz replay, and the integration suite against the
glibc and the static musl agent; one line a pass.

## rules-test.sh -- the alert rules and the dashboards (workstation)

`sh tools/perf/rules-test.sh` -- promtool, from the Prometheus image, checks
`charts/logagent/files/prometheus-rules.yaml` and every query of both
dashboards (`scripts/metrics-doc.py --queries` writes them as rules for it to
read), and runs two tests against the alert rules.
`rules-test.yaml` is made-up series and the alerts that must and must not come
of them. `dashboard-test.py` writes the other from the operations dashboard's
own queries and thresholds: a case for every alert, in which that alert fires,
the number that stands for it has left green, and every other alert and number
has not.

## itest-loaded.sh -- the integration suite on a contended machine (builder)

`RUNS=3 sh tools/perf/itest-loaded.sh [itest filter]` -- the suite `RUNS`
times with `LOAD` busy loops beside it (default: one for each processor there
is to run on), each run's output in `data/itest-loaded/`. A case that fails
here and passes alone is waiting on a clock where it should be waiting on the
agent. It finds the cases that are sensitive to a late runner; which step has
to be late is found by forcing one, a sleep in a throwaway copy of the case or
of the stub, until the failure is the same line.

## coverage.sh -- what the tests run (builder)

`coverage.sh [itest filter]` -- clang's source-based coverage of `src/` over
the unit suite, the fuzz targets' corpora and the integration suite, every
agent and control plane the scenarios start counted as it runs, a SIGKILL
included. `data/coverage/`: `summary.txt` per file, `uncovered.txt`
(`coverage-uncovered.py`) the functions no test entered and the lines no
test ran, `lcov/` one export per binary, `html/`. Run is not checked:
`drills/mutate*` are for what the tests assert.

## comments-only.py -- an edit that changes only comments (workstation)

`tools/perf/comments-only.py [--base REV] [FILE...]` -- compares each file
with the file at `REV` (default `HEAD`; files: every changed `.c`/`.h` under
`src/` and `tests/`) and exits 1 on any change outside comments: C by tokens,
Python by syntax tree with docstrings blanked, other files by their lines
without `#` and Helm comments. It also refuses new lines over 100 columns and
trailing whitespace, and prints the comment lines before and after.

## experiments/

Changes measured but not taken, each with what it is waiting on.
