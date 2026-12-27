# Performance tools

What the agent's CPU and memory are measured with. Run from the repository's
root; "builder" means `scripts/devpod.sh run '...'`, "workstation" the macOS
checkout. Whatever the tools collect -- corpora taken from pods, a node's pod
list, request bodies, build products -- goes to `data/`, which git ignores.

## Linux task-clock samples on a Mac

Use the local Podman machine with an existing toolchain image. Run this
from the checkout on the Mac. It builds an unstripped static PIE in the
container and prints the busiest functions in the agent's main thread.

```sh
python3 tools/perf/podman-profile.py localhost/logagent-toolchain:2026-12-14 sh -ec '
  make -s -j8 static-arm64 BUILD=/tmp/build RELEASE_OPT="-O3 -g -flto=thin" \
    CROSS_LDFLAGS="-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none"
  BIN=/tmp/build/arm64/logagent PROF="python3 tools/perf/task-clock.py /tmp/report" \
    N=16 LINES=80000 SINK=loki FORMAT=json SHAPE=gke sh scripts/allocdrill.sh > /tmp/drill
  grep -E "lines read|sent so far" /tmp/drill
  head -25 /tmp/report
'
```

`podman-profile.py` takes the VM's seccomp profile and changes only
`perf_event_open`, allowing it with pid zero (the calling thread). The
VM's SELinux container label also blocks perf events. This one disposable
container runs with labeling disabled, all capabilities dropped, the
checkout read-only and no external network. Use a trusted local image and
command. The VM's settings and the cluster stay unchanged.

`task-clock.py` starts the agent with the event disabled, maps its sample
buffer and enables user-space instruction pointer sampling every 100 µs
of CPU time. It skips startup before the buffer is ready. It reports self
samples by symbol after shutdown. The drill's own CPU and RSS lines
measure the wrapper. The AppleHV VM tested here offers
software events only. Use the native parser benchmark below for hardware
cycles and retired instructions, and Callgrind for whole-agent instruction
counts. Compare CPU seconds and peak RSS in separate runs without a sampler.

## callgrind/ -- instructions, the referee for a code path (builder)

- `cg.sh <tag> [callgrind flags]` -- `scripts/allocdrill.sh` under callgrind;
  BIN, FORMAT, SINK, SHAPE, TLS, LINES pass through. Prints the total.
- `cgprof.sh <unstripped bin> <tag>` -- the same with `--dump-instr=yes` and
  self cost per function, by address (`instr.py`).
- `cgset.sh <bin> <tag>`, `cgtable.sh [bin]` -- the production-shaped runs, and
  the two tables under "allocdrill" below.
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
  base. It builds without the release profile unless PGO=1 is set.
  `cgabdiff.sh <tag a> <tag b> <shape> [n]` -- two such runs function
  by function, from the profiles they left.
- `shapes.py <unstripped bin> [format...]` -- instructions a line for each of
  the log formats in `pgo/train.py`, one format to a run, with the functions
  that take the most. Four files of 3,000 lines go to Loki; `--lines` changes
  their length and `--jobs` the number of runs at a time. It finds the format
  whose cost a byte stands out. It prints how many records arrived, which has
  to be the same for two binaries before their costs mean anything; the next
  two tools refuse to compare them otherwise. All three leave out startup and
  the metrics pages they ask for.
- `services.py <unstripped bin>... [--services 20] [--layouts 10]` --
  instructions a line on a node where every container writes JSON of its own:
  seven logging styles, and in each service several statements with fields of
  their own, some used far more often than others. The first binary is the
  reference; the functions whose cost moved most follow. `--burst` sets how
  many lines a container writes in a row and `--seeds` averages over several
  nodes. A run with one format hides what switching between formats costs.
- `changing-keys.py <unstripped bin>...` -- instructions a line for JSON whose
  member names differ from line to line: a new name at the end, in the middle
  or at the start, a random order, random subsets, more members than one scan
  step holds, and a nested object with an ID as its key. `same` has the same
  names throughout. This is where remembering key layouts costs and does not
  pay. The first binary is the reference; `--only` picks cases by name.
- `cgamd64.sh <amd64 toolchain image> <bin a> <bin b> [format-sink...]`
  (workstation) -- two amd64 binaries on the eight SHAPE=gke shapes, under
  callgrind in an emulated container. Paths are relative to the repository. It
  counts instructions only, and compares two runs only when both delivered the
  same number of records.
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

Compare two versions of the code with `PGO=0`. The release profile fits the
code it was recorded from: a function that changed loses its profile until the
next recording, and looks slower than it will be.

## replica/ -- one dev node, reproducibly (builder)

`devdrill.sh` runs the dev config against `scripts/gcp-stub.py`, a stand-in
control plane (`cpstub.py`, carrying the LogConfig) and apiserver, with the
gateway's real lines at RATE a second; prints CPU, wakeups, faults and RSS.
BIN, RATE, SECS, PROF pass through. `snapshot.sh` (workstation) collects its
data from the kind cluster into `data/replica/`. Alternate an old and a new
binary on it: absolute numbers move with the workstation's load.

## bench/ -- pure modules, natively (workstation)

- `parse/run.sh [src dir] [tag] [arch]` reports instructions and cycles per
  line for five shapes using macOS `/usr/bin/time -l`. Each shape repeats
  200,000 times with one shared layout on versions with `parse_line_cached`.
  `parse/cg.sh` counts instructions under Callgrind (builder).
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
- `parse-diff/run.sh [rev] [arch] [secs]` compares `parse_line` at a revision
  with the working tree's parser under ASan. It primes the current parser
  with the same input or a copy with a changed field name, then compares
  every field on the original input.
  When an input cannot teach a layout, a fixed object primes the cache
  before the second parse to exercise fallback on malformed input.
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

- `python3 tools/perf/drills/loki-cpu.py <old binary> <new binary>` compares
  repeated JSON keys, JSON access logs, a changing final key and plain text.
  Use an isolated Linux container with loopback ports 19701 and 19864 free.
  Each round runs the pair in both orders against the same files and checks
  that every record reached the local Loki stub. It rejects excess deliveries,
  dropped records, sink errors, unverified sends and missing wire bytes.
  The drill reports median
  agent CPU seconds, peak RSS and compressed bytes. Defaults are five rounds
  and 80,000 lines per file across 16 files. Use `--files 1 --lines 1280000`
  to concentrate the same traffic in a single pod.
  Add `--verify-output` to compare one untimed push per input shape. The
  check uses up to 257 lines from one file, sets the batch size to that
  sample and compares the request path, tenant, encoding and compressed
  body exactly. It also works with bursts and paced Spring input. Omit
  this flag for changes that intentionally alter the compressed bytes.
  Run `python3 tools/perf/drills/test_loki_cpu.py` to test the checks.
  Use `--parsing auto` to run the built-in text and multiline detectors
  for all inputs, including proxies. Use `--parsing omit` to leave the
  entire `parse` section out. JSON remains enabled, text stays raw and
  multiline joining is off. Both options check the corresponding parser
  counters on delivery. They skip the duplicate `logfmt` input in the
  proxy drill. The burst drill only checks delivery.
  With `--field-rows` the drill replays the JSON inputs from `queued.py`
  and a five-field variant where the sequence number changes on every line.
  The `raw-json` object has no separate message and its request ID changes on each line.
  Use `--spaced-json` for JSON with spaces after separators, a skipped
  null, and durations ranging from 0 to 96.
  With `--escaped-json` it cycles through 1,024 JSON messages per input in
  one file. The five inputs cover a 17-frame stack trace, a first escape
  after 500 or more bytes, escaped Unicode including a surrogate pair,
  a three-byte decoded message, and dense newline, tab and carriage return
  escapes. The generator runs before the timed section.
  With `--proxy` it models one busy `istio-proxy` container and labels
  Loki streams by `response_code`. The `istio` and `logfmt` rows replay the
  same 24-field logfmt access lines in each parser mode. The `istio-msg`
  row adds a quoted request as the message. The `default` row uses Istio's
  positional access format. The drill checks that the agent parsed every
  line and lifted all 24 logfmt fields. Request IDs, paths, response codes,
  byte counts, timing and remote ports vary. Some user agents contain
  escaped quotes.
  With `--bursts` the drill writes 32 bursts of 8,192 plain lines to one
  file, waiting for delivery between bursts. This mode uses a 262,144-slot
  queue and reports RSS from `smaps_rollup` after the last delivery.
  The burst size is fixed and ignores `--lines`.
  With `--loggen build/loggen` the drill takes Spring lines from the dev
  generator, fixes the timestamps and sequence numbers, and models one
  busy pod with 10,000-entry Loki batches. Build it with `make build/loggen`.
  Use `--lines 1200000 --rounds 4` to drain a backlog. To model one of
  the three busy dev nodes, set `DELAY_MS=100` for the local receiver
  and add `--paced --lines 300000 --rounds 2`. This feeds 300 lines
  every 10 ms. Generating and feeding the file costs no agent CPU time.
- `python3 tools/perf/drills/sparse-writes.py <old binary> <new binary>`
  assembles a 16 KiB CRI fragment and its final line in each of 512 files,
  waits for delivery, and reads RSS from `smaps_rollup`. Use `--fragment-kib 1`
  to measure small reassembly buffers. The drill then appends
  6,000 lines to a single file, sleeping 150 µs between writes with
  `read_interval: 0ms`. It checks delivery again, reports agent thread
  CPU time from `schedstat` and estimates wakeups from voluntary context
  switches. Each round tests both orders. Use the same isolated Linux
  environment as for `loki-cpu.py`.
- `python3 tools/perf/drills/parser-cpu.py <old binary> <new binary>` runs
  the same 24-field Istio workload in an isolated Linux container. It compares
  both native parsers with the new binary running the proxy example from
  [the parser design](../../docs/parser-design.md). It repeats all three cases
  with 300 unrelated selectors in each of the text and multiline lists. Use
  `--selectors` to change this count. Each of five rounds replays one file
  of 200,000 lines in forward and reverse case order. Use `--rounds` and
  `--lines` for shorter runs. The drill checks delivery and field counts.
  It reports median agent CPU seconds, peak RSS, compressed bytes and idle
  reload latency from SIGHUP to the success log over 20 reloads after one
  warmup. Min and max columns show the spread. Pass `--dev` to run both
  binaries with native parsing and with the exact `parse` section from
  [the dev ConfigMap](../../deploy/dev/agent.yaml). The input, redaction
  and local receiver stay the same across all four cases. Use
  `--dev-fanout` for the dev parser with Loki, Elasticsearch and OTLP.
  This checks each destination's delivered record count. The wire byte
  column measures the Loki requests in either mode.
- `python3 tools/perf/drills/queued.py <old binary> <new binary>` holds
  65,536 records behind a local Loki listener that never replies. It prints
  live record bytes and process RSS in KiB for plain text and three JSON
  shapes. Here `raw-json` repeats an identical line. Add `--vary-raw-json`
  to give each line a distinct request ID and timestamp. Use `--structured`
  for JSON in the styles of Cloud Logging, ECS and camel-case loggers, with
  unique IDs in every line, and `--services 4` for a different JSON service in
  every file, each with four sets of fields. Use `--plain` to
  compare a repeated message with short and long lines containing a changing
  request number. Except with `--services`, each run checks
  the number of fields lifted. With `--proxy`,
  the drill holds the 24-field Istio logfmt
  workload from `loki-cpu.py` and checks the lifted field count. It raises
  the buffer and queue limits to 128 MB to fit the larger records.
  Use `--dev` to queue the same proxy lines with the dev parser and join
  rules, or `--dev-fanout` to stall Loki, Elasticsearch and OTLP together.
  Use `--short-logfmt` to hold 24 fields with changing six-digit values
  and measure the choice between packed values and offsets.
  Use `--loggen build/loggen` to hold Spring messages with changing paths,
  worker names and sequence numbers. With `--mixed-spring build/loggen`,
  three JSON records from a different file enter the queue first. This
  keeps the general key table in use throughout the Spring burst.
  Both binaries run in turn for three rounds per shape. Use
  `--files 512 --lines 4` for many lightly loaded files or
  `--files 8 --lines 8192` to fill eight files to their limits. Compare
  builds with the same allocator. Allocator size classes can hide a saving
  in record bytes or turn it into a larger drop in RSS.
- `python3 tools/perf/drills/cycles.py <binary>...` counts the processor
  cycles a line costs, for every log format of `pgo/train.py`. The first
  binary is the reference. Each format appears as four files of 50,000 lines
  and goes to a local receiver. The table shows the medians of five rounds:
  cycles in the program and in the kernel, instructions, instructions per
  cycle, wrongly predicted branches and wakeups. `--formats`, `--sink`,
  `--cores`, `--rounds` and `--lines` change what runs and where. With
  `--rates 600,6000` lines arrive live in 30 containers instead, that many a
  second in all. The numbers come from the hardware's counters through `perf`.
  A virtual machine shows them only if it was made so (on Compute Engine with
  `--performance-monitoring-unit`); without them the tool prints processor
  time. Use it beside the instruction counts: a loop whose steps wait for each
  other, a wrong prediction or a cache miss costs cycles that no instruction
  count shows. A single format can move by 3% because code moved to other
  addresses.
- `python3 tools/perf/drills/sinks-diff.py <old binary> <new binary> [setup...]`
  sends the same logs through both binaries to local receivers for Loki,
  Elasticsearch, OTLP, Cloud Logging and stdout, decodes what arrives and
  compares every record. The logs hold each format of `pgo/train.py`, mixtures
  of them, JSON services with many sets of fields and lines from the fuzz
  corpora. `make fuzz` fills `tests/fuzz/corpus`, which is not in the
  repository, and `--corpora` names another folder. The receivers answer late,
  so records wait in the queue. The four setups are all destinations at once,
  Loki alone, `edit:` rules that remove fields, and lifted nulls. The tool also
  fails when the binaries count lines or records differently, when a record is
  dropped for any other reason than a rule, and when a destination receives
  nothing. Run it for every change to parsing, records or a sink's encoding.
- `gkemem.sh` -- 110 containers' backlogs over TLS to Cloud Logging: peak and
  resting RSS. AT_REST names a command to run before the agent stops, with its
  process ID in PID. With SERVE=1 it prepares the logs and answers as the
  destination, but starts no agent. `scrapecost.sh` -- what one /metrics
  scrape costs at rest.
- `musl-heap.py <pid> <unstripped static bin>` -- the heap of a running agent
  as musl's allocator sees it: for each block size the groups, blocks in use,
  unused bytes and resident pages. `--slots 1632` also prints the start of
  every block of that size. Use it with `AT_REST='python3
  tools/perf/drills/musl-heap.py $PID <binary>' sh tools/perf/drills/gkemem.sh`.
- `working-set.py <toolchain image> <static bin>...` (workstation) -- the
  memory Kubernetes reports for a pod: the agent runs in a container of its
  own on 110 backlogs, and the cgroup's working set, anonymous and file pages
  are printed over time. `--rate 50` keeps writing 50 lines a second after the
  backlog, `--seconds` and `--step` set how long and how often it looks.
  `--must-fall` fails an agent that keeps more than three quarters of its
  active file pages. Run it after every change to `release_code` in
  `src/main.c`: the integration suite sees only the resident size, which falls
  without `MADV_COLD` too. The kernel needs the multi-generational LRU.
- `mixdrill.sh`, `tlssuite/run.sh` (every TLS suite against OpenSSL),
  `mutate-memo.sh` (mutations the routing memo's tests must catch),
  `ab-build.sh <source folder>` (a baseline worktree's binaries).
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
  else. Settings, with defaults: BIN (build/logagent), SECS (120), PODS (4),
  RATE (lines a second per container, 200), ROTATE (lines between rotations,
  1500), RESTART (rotations between restarts, 3), KILL_MIN_MS (300),
  KILL_MAX_MS (4000), DOWN_MAX_MS (1500), TERM_PCT (share of stops by
  SIGTERM, 15), OUTAGE (0), MULTILINE (stack traces, 0), OVERLAP (share of
  stops where the next agent starts at once, 0), DRAIN (120), SEED, PORT
  (19996), TELEMETRY (127.0.0.1:19995), DIR. `SECS=300 PODS=8 RATE=400
  OUTAGE=1` is the long run.

## pgo/ -- recording the release profile (builder)

`record.sh` builds the instrumented static binary for the architecture it runs
on, runs `train.py` with it and writes `src/pgo/<arch>.profdata`. "Release
builds follow a recorded profile" in `docs/development.md` says when to record
and with which commands.

`train.py <binary> <output directory>` starts the agent six times on generated
logs, with local receivers for Loki, Elasticsearch, OTLP over HTTP and gRPC,
and Cloud Logging over HTTP and gRPC, and with pod metadata from
`replica/apistub.py`. Four runs parse with the automatic formats. The other
two use the rules of `examples/runtime-managed.yaml` and
`examples/runtime-systems.yaml` with `edit:` rules and conditional routes.
`grpc-stub.py` answers for the gRPC
destinations. `SHAPES`, `MANAGED` and `SYSTEMS` list the log formats: add one
there when its speed matters, since clang has only its own estimates for a
function the recording never reaches.

## live/ -- the dev fleet (workstation)

- `fleetcpu.sh [secs]` -- every agent's CPU, wakeups, faults, I/O and memory.
- `prof.sh '<command>'` -- perf, strace or bpftrace in the podman VM's PID
  namespace; the image is built from `Containerfile.prof`. A uprobe on the
  agent counts nothing more once the agent has given back its program pages,
  which it does every minute. `perf stat -e mem:<address>:x -p <pid>` counts
  the calls of a function past that, at the address from `/proc/<pid>/maps`
  plus the symbol's value from `nm`.
- `compare.sh [secs]` -- logagent against the OpenTelemetry Collector of
  `deploy/dev/otel-agent.yaml` on every node: CPU summed over threads,
  wakeups, resident and peak memory, and the lines each read in the window.
- `dashboard-live.py [--prometheus URL] [dashboard.json ...]` -- every query
  of the dashboards asked of the fleet's Prometheus as Grafana would: one it
  refuses is an error, one that answers nothing is listed, to be read against
  what the fleet is doing.

## verify.sh -- before a commit (builder)

Build, unit suite plain, under ASan, as static arm64 and as static amd64 (the
one that is not the machine's own runs under the emulator), the analyzers, the
fuzz replay, and the integration suite against the glibc agent and the static
musl one of the machine's own architecture; one line a pass.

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

## allocdrill

`scripts/allocdrill.sh` writes a fixed corpus before the agent starts, and the
agent runs until it has read all of it, so two runs process the same bytes.
Runs repeat to about 1% on CPU and 0.5% on RSS; `memdrill.sh` writes for a
fixed time and varies more than most effects.

```sh
scripts/devpod.sh run "sh scripts/allocdrill.sh"
scripts/devpod.sh run "PROF='valgrind --tool=dhat --dhat-out-file=/tmp/dhat.json' sh scripts/allocdrill.sh"
scripts/devpod.sh run "PROF='valgrind --tool=callgrind --callgrind-out-file=/tmp/cg.out' sh scripts/allocdrill.sh"
```

Judge a change by callgrind's whole-program instruction total, not by seconds:
the dev cluster beside the drill moves CPU time by several percent. Set BIN
for a variant build, and build it with `CFLAGS='-O3 -g'` when per-function
numbers matter, since LTO merges functions.

Measure the shipped binary too (`make static-arm64 &&
BIN=./build/arm64/logagent sh scripts/allocdrill.sh`). It links musl, whose
`memchr`, `memcmp` and `strlen` are plain C and whose `memmove` copies a byte
at a time when source and destination are aligned differently. About a tenth
of the instructions run in the C library, so a cost there may not show in the
glibc build. That is why the hot paths use `mem_find` and `mem_eq`. The static
binary is stripped; for function names build a second one with `make
static-arm64 BUILD=build-muslg RELEASE_OPT='-O3 -g -flto=thin'
CROSS_LDFLAGS='-static-pie -fuse-ld=lld -rtlib=libgcc --unwindlib=none'` and
add `--dump-instr=yes`.

Settings: FORMAT (json, spring), SINK (loki, gcp, es, otlp), COMPRESSION=none
for es and otlp, EXTRA (lines added to the sink's YAML), LINES, SHAPE=gke (the
parse and redact settings of `deploy/gke/agent.yaml`: JSON lifting, automatic
text format, multi-line detection, thirteen keys and five shapes to mask),
TLS=1 (with SINK=gcp, over TLS as in production), POLL (seconds between two
looks at the counters, 1) and SETTLE (seconds before the agent stops, 2). Each
look renders the metrics page, so a slow machine needs larger values.

Recorded results: the agent makes 1.0 allocations per line, 99.6% of them in
`record_new` (one block of 133 bytes on average per line). The allocator is
about 6% of the instructions, about 405 per allocate-and-free pair, so a
record pool would save under 3% and does not change CPU seconds or RSS; there
is none. On the JSON corpus, JSON parsing is about 21% of the instructions,
snappy 7%, lifting fields 6%, `memcpy` 5%, the arena 3% and `memchr` 3%.

Per 400,000 lines to Cloud Logging, static binary, millions of instructions:

|               | bare | SHAPE=gke | SHAPE=gke TLS=1 |
|---------------|-----:|----------:|----------------:|
| FORMAT=json   | 2120 |      2564 |            4009 |
| FORMAT=spring | 2024 |      3006 |            4742 |

TLS is a third of the last column, nearly all of it AES-GCM, so only fewer
bytes reduce it. Masking is a tenth of it for JSON and a sixth for Spring Boot
lines. The last column repeats to about 1%, the first to 0.1%.

Bare pipeline per sink, per 400,000 lines, static binary, millions of
instructions (gzip is a third of the Elasticsearch figure and a seventh of the
OTLP one):

|               | loki |  gcp | otlp |   es |
|---------------|-----:|-----:|-----:|-----:|
| FORMAT=json   | 1827 | 2120 | 2145 | 2692 |
| FORMAT=spring | 1689 | 2024 | 2243 | 2843 |

The drill reads a backlog, hundreds of lines from one file at a time. On a
running node a line often is the only one in its read pass and comes from
another file than the line before; it then costs about a third more.
`trickledrill.sh` measures that case.

For the repeated-key JSON case, run
`N=8 LINES=5000 SINK=loki FORMAT=json SHAPE=gke sh tools/perf/callgrind/cgprof.sh <binary> <tag>`
on each unstripped static arm64 build. Against `97f9744`, caching field roles,
recognising common severities a word at a time and writing short Loki metadata
pairs directly reduced the total from 182.3 to 164.9 million instructions.
Checking compact keys together with their punctuation brought it to 158.9
million. All runs delivered all 40,000 records. This workload repeats the
same keys in the same order throughout.

On the M4 Max running the arm64 Linux VM, ten runs per release binary
and shape processed 1.28 million records each from 16 files with varying
CRI timestamps. The table compares median agent CPU time with `97f9744`
using the GKE parsing and masking settings and a local Loki receiver.
The changing-key case varies the last name among 37 names.

| Input | CPU before | CPU after | Median peak RSS before | Median peak RSS after |
|---|---:|---:|---:|---:|
| Repeated JSON keys | 276 ms | 233 ms | 1,740 KiB | 1,748 KiB |
| JSON access logs | 636 ms | 503 ms | 1,996 KiB | 2,108 KiB |
| Changing last key | 302 ms | 288 ms | 1,740 KiB | 1,748 KiB |
| Plain text | 216 ms | 217 ms | 1,740 KiB | 1,748 KiB |

In a separate comparison against `b88e877`, `drills/loki-cpu.py` ran both
arm64 release binaries ten times per shape. Each run delivered 1.28 million
records. The new encoder reserves space once when the entry size is known.
The parser can reuse roles across changes to ordinary field names.

| Input | CPU before | CPU after | Median peak RSS for both | Compressed bytes change |
|---|---:|---:|---:|---:|
| Repeated JSON keys | 233 ms | 224 ms | 1,840 KiB | −0.61% |
| JSON access logs | 483 ms | 455 ms | 2,096 KiB | +0.30% |
| Changing last key | 270 ms | 263 ms | 1,840 KiB | −0.24% |
| Plain text | 213 ms | 207 ms | 1,840 KiB | −0.04% |

Batch boundaries vary between runs. On the fixed 40,000-record JSON
workload above, Callgrind measured 159.3 million instructions before
and 151.2 million after.

To isolate the cost of sharing field names, both arm64 binaries in the
next comparison include the parser and encoder changes above. With a
stalled Loki receiver, `drills/queued.py` held 65,536 records in memory.
The table gives median RSS over two runs per binary and input.

| Input | Live record bytes before | Live record bytes after | RSS before | RSS after |
|---|---:|---:|---:|---:|
| Plain text | 5,308,416 | 5,308,416 | 9,012 KiB | 9,024 KiB |
| Five JSON fields | 9,371,648 | 7,471,657 | 13,688 KiB | 11,194 KiB |
| Twelve JSON fields | 15,532,032 | 10,420,826 | 21,500 KiB | 15,936 KiB |

With the receiver accepting writes, `drills/loki-cpu.py` measured median
CPU time over ten runs per binary and input. Repeated JSON keys went
from 229 to 224 ms and access logs from 463 to 429 ms. Changing the
last key went from 264 to 266 ms. Plain text stayed at 209 ms.

On `f638db4`, task-clock samples put Snappy at 13–20% of user-space
samples across these four inputs. Checking short matches eight bytes
at a time reduced native compression time on 6.7 MB of captured Loki
protobuf from 1,065 to 986 µs. These are medians of three runs of the
stream benchmark with 250 iterations per input. The compressed output
matched byte for byte on all four inputs and 13 other request bodies.

The following comparison includes the changes to Snappy, JSON prefix
comparisons, in-order acknowledgements and text detection. On arm64,
`drills/loki-cpu.py --rounds 7` delivered 1.28 million records per run,
14 runs per binary and input. CPU times are medians. A separate Callgrind
run used the same inputs with 4,000 lines per file and waited four seconds
before polling for delivery to avoid counting repeated metrics scrapes.

| Input | CPU on `f638db4` | CPU after | Instructions before | Instructions after |
|---|---:|---:|---:|---:|
| Repeated JSON keys | 208.3 ms | 207.4 ms | 233.6 M | 232.3 M |
| JSON access logs | 396.0 ms | 392.2 ms | 407.5 M | 401.6 M |
| Changing last key | 278.6 ms | 270.4 ms | 261.9 M | 260.1 M |
| Plain text | 219.7 ms | 207.7 ms | 208.6 M | 196.7 M |

With the agent pinned to one virtual CPU, a separate comparison measured
5.6% lower CPU time for plain text and 0.6–2.1% lower for JSON. These
times include the Python launcher that sets CPU affinity. Small differences
are sensitive to host load. Peak RSS and RSS with 65,536
records queued were within 4 KiB of baseline. Live record bytes were
identical in all three `queued.py` cases.

On arm64, reducing the record header from 64 to 56 bytes saved 512 KiB
with 65,536 records queued. Many records now fit in a smaller allocator
size class, so the drop in resident memory was larger.
These are medians of three runs of `drills/queued.py` per binary and input.

| Input | Live record bytes on `5db1883` | Live record bytes after | RSS before | RSS after |
|---|---:|---:|---:|---:|
| Plain text | 5,308,416 | 4,784,128 | 9,020 KiB | 8,000 KiB |
| Five JSON fields | 7,471,657 | 6,947,369 | 11,252 KiB | 10,100 KiB |
| Twelve JSON fields | 10,420,826 | 9,896,538 | 15,932 KiB | 13,724 KiB |

With a 262,144-slot queue, `drills/loki-cpu.py --bursts --rounds 5`
measured median RSS after delivery of 4,060 KiB before and 2,016 KiB
after. Restarting at the first slot on each drain keeps short bursts
from touching every page of the pointer array. A queue that fills
still uses the whole array.

The record writer can keep field lengths in registers while filling
a separate output buffer. Both the writer and the Loki encoder use
two fixed-size copies for messages of 16 to 64 bytes. With the receiver
accepting writes, `drills/loki-cpu.py --rounds 5` delivered 1.28 million
records in every run. These are medians over ten runs per input and binary.

| Input | CPU on `5db1883` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Repeated JSON keys | 208.5 ms | 202.3 ms | 1,744 KiB | 1,744 KiB |
| JSON access logs | 385.4 ms | 374.7 ms | 1,872 KiB | 1,872 KiB |
| Changing last key | 244.7 ms | 241.4 ms | 1,744 KiB | 1,872 KiB |
| Plain text | 191.9 ms | 190.5 ms | 1,744 KiB | 1,744 KiB |

CPU differences this small are sensitive to host load and batch boundaries.
With 4,000 lines per file and the four-second wait described above,
Callgrind measured 401.6 million instructions for access logs before and
395.8 million after. The other three inputs were within 0.2% of baseline.

On arm64, starting each file's ring at eight slots cut RSS by 240–244 KiB
with four records pending from each of 512 pods. These are medians of
three runs of `drills/queued.py --files 512 --lines 4` against `59704ca`.

| Input | RSS before | RSS after |
|---|---:|---:|
| Plain text | 2,672 KiB | 2,428 KiB |
| Five JSON fields | 2,748 KiB | 2,508 KiB |
| Twelve JSON fields | 2,872 KiB | 2,628 KiB |

With eight files at 8,192 records each, or 16 files at 4,096 each, the
agent held the same 65,536 records and used 8 KiB more RSS in every case.
Live record bytes were unchanged. The saving comes from the space reserved
for pending acknowledgements on lightly loaded files.

On `59704ca`, scanning repeated JSON prefixes took 18% of task-clock
samples for access logs. Redaction took another 12%. The scanner consumes
the first digit once. The agent checks long field names eight bytes at a
time and skips redaction scans on strings too short to match. The table includes these
changes and the smaller initial rings. Each run delivered 1.28 million
records. The 16-file medians use seven rounds of `drills/loki-cpu.py`.
The single-file medians use five rounds with `--files 1 --lines 1280000`.

| Input | 16 files before | 16 files after | One file before | One file after |
|---|---:|---:|---:|---:|
| Repeated JSON keys | 224.0 ms | 220.3 ms | 212.9 ms | 212.9 ms |
| JSON access logs | 415.5 ms | 405.7 ms | 387.0 ms | 378.4 ms |
| Changing last key | 274.4 ms | 266.4 ms | 252.8 ms | 252.1 ms |
| Plain text | 202.2 ms | 203.3 ms | 186.6 ms | 185.9 ms |

Median peak RSS was unchanged in each pair. With 4,000 lines per file
and the four-second wait, Callgrind measured 395.8 million instructions
for access logs before and 377.7 million after. Plain text was within
0.1% of baseline.

On the dev Spring workload with `a1eefdb`, 5,677 task-clock samples
put 21.3% in Snappy's `stream_run`, 7.8% in Loki's `cut_push`, 6.4%
in `record_new_cached` and 3.1% in `parse_spring_line`. The table
compares dynamically linked arm64 binaries using the `--loggen` drill
above. Each row gives the median of eight runs per binary for backlog
and four per binary for paced input.

| Spring input | CPU on `a1eefdb` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| 1.2 million queued lines | 365.2 ms | 355.6 ms | 6,312 KiB | 6,060 KiB |
| 300,000 lines at 30,000/s | 115.7 ms | 110.5 ms | 6,530 KiB | 6,300 KiB |

With the receiver stalled at 16,384 live records, sharing the logger
name saved 29 bytes per record. Live record storage fell from 3,029,413
to 2,554,306 bytes and median RSS from 6,808 to 6,484 KiB. In a separate
60,000-line replay Callgrind counted 335.0 million instructions before
and 313.8 million after. A byte comparison of eight 10,000-entry
compressed Loki requests found no differences.

On `ef7d5b7`, 6,178 task-clock samples of the Spring workload put
21.7% in Snappy's `stream_run` and 8.8% in `record_new_cached`. Keeping
the end offset, timestamp hash and line count only when needed reduced
the common header from 56 to 40 bytes. In the following comparisons
both binaries were dynamically linked on arm64.

With one busy Spring pod and the receiver stalled at 16,384 records,
live record storage fell from 2,554,306 to 2,292,162 bytes. Median RSS
fell from 6,472 to 6,236 KiB. With 16 files, `drills/queued.py --rounds 3`
held 65,536 records and saved exactly 1 MiB of record storage for each
input.

| Input | Median RSS on `ef7d5b7` | Median RSS after |
|---|---:|---:|
| Plain text | 10,276 KiB | 9,248 KiB |
| Five JSON fields | 12,332 KiB | 11,308 KiB |
| Twelve JSON fields | 14,396 KiB | 13,372 KiB |

With the receiver accepting writes, the sizing pass checked shared
names while counting bytes. The last sink took the original reference
and short message copies covered up to 96 bytes. The table gives
median CPU time in `drills/loki-cpu.py --rounds 4`, with 1.28 million
lines across 16 files, and in the two single-file `--loggen` drills
above. The paced run used three rounds and a 100 ms receiver delay.

| Input | CPU on `ef7d5b7` | CPU after |
|---|---:|---:|
| Repeated JSON keys | 241.2 ms | 244.5 ms |
| JSON access logs | 426.9 ms | 431.3 ms |
| Changing last key | 287.2 ms | 284.4 ms |
| Plain text | 220.3 ms | 217.1 ms |
| 1.2 million Spring lines | 348.3 ms | 346.5 ms |
| 300,000 Spring lines at 30,000/s | 105.5 ms | 112.0 ms |

For Spring logs, median peak RSS fell from 5,990 to 5,792 KiB when
draining a backlog and from 6,274 to 5,930 KiB at 30,000/s. Callgrind
counted 313.8 million instructions before and 311.8 million after on
60,000 lines. Eight compressed 10,000-entry requests matched byte for byte.

To check the paced timing, a second comparison fed the same 300-line
blocks to two agents side by side every 10 ms. Each used its own file,
positions and metrics port. Both used the same local receiver with a
100 ms delay. Across eight runs of 300,000 lines, alternating the launch
order, median peak RSS fell from 6,162 to 5,942 KiB and was lower in
every pair. Median CPU time from `wait4` fell from 112.5 to 110.7 ms.
CPU moved in both directions across runs and the two methods disagree
on its direction. The repeatable saving was memory.

On top of `ed3fa0c`, moving the shared name table pointer to the
source removed eight bytes per record using that table. The source
still occupied 816 bytes on arm64. With one Spring pod and the
receiver stalled at 16,384 records, live storage fell from 2,292,162
to 2,161,098 bytes and median RSS from 6,236 to 5,936 KiB.

With 65,536 records held by `drills/queued.py --rounds 3`, both JSON
inputs saved about 512 KiB of live record storage. Allocator rounding
affected how much of that showed up in RSS.

| Input | Median RSS on `ed3fa0c` | Median RSS after |
|---|---:|---:|
| Plain text | 9,248 KiB | 9,240 KiB |
| Five JSON fields | 11,308 KiB | 10,280 KiB |
| Twelve JSON fields | 13,372 KiB | 13,364 KiB |

Repeating the side-by-side Spring comparison for six pairs at 30,000
lines/s per agent, median peak RSS fell from 5,906 to 5,658 KiB.
Median agent CPU time rose from 109.8 to 111.2 ms per 300,000 lines.
Eight 10,000-entry compressed Loki requests were byte-identical.

On `fc0661d`, a 2.7-million-line Spring replay yielded 6,783 user-space
task-clock samples. Snappy accounted for 22.1%, record construction for
9.7% and Loki's `cut_push` for 7.6%. The next comparison covers sharing
short sets of values, reusing their encoded metadata within a push,
skipping full-batch scans and updating line counts and multiline timers
per input chunk. Both arm64 builds used glibc.

With one Spring file and a stalled receiver, the agent held 16,384
records. The generator and configuration came from the `--loggen` drill
with 40,000 input lines. Live storage fell from 2,161,157 to 1,789,635
bytes, including the shared table. Median RSS over three runs fell from
5,968 to 5,704 KiB.

On 60,000 Spring lines, Callgrind counted 311.9 million instructions
before and 285.8 million after. A separate single-file replay compared
the first eight compressed pushes for each of the five inputs below.
All 40 matched byte for byte.

The table gives medians from `drills/loki-cpu.py --rounds 4`. Spring
used `--loggen build/loggen --lines 1200000`. The other inputs used
80,000 lines each from 16 files.

| Input | CPU on `fc0661d` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Spring backlog | 361.5 ms | 343.5 ms | 5,544 KiB | 5,412 KiB |
| Repeated JSON keys | 261.2 ms | 261.9 ms | 3,116 KiB | 3,116 KiB |
| JSON access logs | 465.5 ms | 470.5 ms | 3,358 KiB | 3,372 KiB |
| Changing last key | 308.3 ms | 299.7 ms | 3,244 KiB | 3,244 KiB |
| Plain text | 228.3 ms | 228.9 ms | 3,224 KiB | 3,218 KiB |

In the side-by-side comparison at 30,000 Spring lines/s per agent,
median peak RSS fell from 5,720 to 5,284 KiB. It fell in all eight
pairs. Median CPU time per 300,000 lines went from 118.6 to 116.5 ms,
with individual pairs moving in both directions. The saving depends
on the repeated values. With 65,536 queued records in `drills/queued.py`,
plain text used the same live bytes and both JSON inputs used 1,028
extra bytes for the table. Median RSS changed by at most 8 KiB.

The next comparison starts with the shared values and per-chunk updates
above. Of 6,506 user-space samples on 2.7 million Spring lines, 22.8%
were in Snappy, 10.8% in record construction and 4.5% in `mem_find`.
The new build reuses bytes from the Snappy match search for the next
hash, scans four 16-byte blocks at a time for delimiters, and uses a
byte loop for the short gaps in Spring headers. The common record header
shrinks from 40 to 32 bytes.

These are arm64 glibc medians with the same four-round backlog drill
and eight side-by-side runs as above. In each pair at 30,000 lines/s,
the new agent used less CPU time and had lower peak RSS.

| Spring input | CPU before | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| 1.2 million queued lines on disk | 344.1 ms | 324.0 ms | 5,414 KiB | 5,088 KiB |
| 300,000 lines at 30,000/s | 107.8 ms | 102.6 ms | 5,414 KiB | 5,158 KiB |

CPU time changed by at most 0.6% on the other four inputs. Callgrind
counted more instructions on 60,000 Spring lines, from 285.7 to 291.2
million. The CPU timings are specific to this machine. All 40 compressed
requests in the single-file comparison matched byte for byte.

At 16,384 Spring records behind a stalled receiver, live bytes fell from
1,789,635 to 1,658,563 and median RSS from 5,704 to 5,504 KiB. With
65,536 queued records, each input to `drills/queued.py --rounds 3`
saved 512 KiB of live storage. Median RSS fell from 9,244 to 8,212 KiB
for plain text and from 13,360 to 12,340 KiB for twelve JSON fields.
Five JSON fields stayed in the same allocator size class and median RSS
changed by 8 KiB. Large field sets and long-lived sources can require
extra length or sequence bytes as described in [the design](../../docs/design.md).

On `c0c4f01`, 6,306 user-space task-clock samples from another 2.7
million Spring lines put 22.5% in Snappy, 7.9% in record construction
and 7.4% in Loki's `cut_push`. The next build shares matching 48-byte
message prefixes for a single Loki destination, recognizes the fixed
four-field Spring layout and reuses the last encoded timestamp within
each Loki push.

With one Spring file and a stalled receiver, the 16,384 live records
used 1,043,063 bytes, down from 1,658,563 bytes. Median RSS across
three runs fell from 5,504 to 4,888 KiB. This saving depends on repeated
prefixes. The shared table itself grew by 1,540 bytes per pipeline.

The arm64 glibc runs used the same backlog drill and eight side-by-side
pairs with a 100 ms receiver delay at 30,000 lines/s. Each pair fed
the same 300 lines to both agents every 10 ms. Peak RSS fell in all
eight pairs and CPU time fell in seven.

| Spring input | Median CPU on `c0c4f01` | Median CPU after | Median peak RSS on `c0c4f01` | Median peak RSS after |
|---|---:|---:|---:|---:|
| 1.2 million lines on disk | 322.6 ms | 316.5 ms | 5,116 KiB | 4,588 KiB |
| 300,000 lines at 30,000/s | 104.7 ms | 100.7 ms | 5,152 KiB | 4,588 KiB |

Callgrind counted 291.0 million instructions before and 279.5 million
after on 60,000 Spring lines. In the four other backlog drills, median
CPU time changed by +0.3% for JSON, −5.5% for access logs, −2.1% for
rotating fields and −0.2% for plain text.

The first eight compressed pushes matched byte for byte for each of the
five single-file inputs with the same batch boundaries. Timing can
change where a batch ends. Six Spring replays with 11 to 17 pushes
produced the same 100,000 decoded entries and stream labels in order.

With 65,536 queued records in `drills/queued.py --rounds 3`, live bytes
for plain text were unchanged. Both JSON inputs added the cost of the
larger table. Median RSS rose by 8 to 28 KiB across the three inputs.

On the next pass, Snappy accounted for 23.1% of 6,022 user-space
samples. Three changes to the match search increased median CPU time
on 600,000 Spring lines, so the encoder stayed unchanged.

Trying one neighboring slot on a field value collision kept the same
32-slot table. Compared with `f9ec11c`, live bytes for 16,384 stalled
Spring records fell from 1,043,063 to 972,399. Median RSS in three
runs fell from 4,888 to 4,820 KiB. At 30,000 lines/s with the same
100 ms receiver delay, six paired runs of 300,000 lines used a median
of 103.2 ms of CPU before and 98.4 ms after. CPU time fell in all six
pairs. Median peak RSS fell from 4,588 to 4,528 KiB. All six single-file
replays of 100,000 lines produced the same ordered entries and labels
across varying push sizes.

On `6b0a08a`, the shared table needed a matching long final value before
it could hold a set of field values. The next build accepts 16 to 95
bytes of values and lengths regardless of the final field. It pauses
lookups after repeated collisions. Loki keeps up to 256 bytes for one
more encoded row on the general encoding path.

These are arm64 glibc medians from `drills/queued.py --rounds 3` with
65,536 records waiting on a stalled receiver. The live byte counts
include the extra 516 bytes per active table.

| Input | Live bytes before | Live bytes after | RSS before | RSS after |
|---|---:|---:|---:|---:|
| Plain text | 3,211,264 | 3,211,264 | 8,224 KiB | 8,220 KiB |
| Five fixed fields | 4,852,793 | 3,083,864 | 10,292 KiB | 8,256 KiB |
| Twelve fixed fields | 7,801,962 | 2,559,678 | 12,348 KiB | 7,240 KiB |

With an accepting receiver, `drills/loki-cpu.py --field-rows --files 1
--lines 600000 --rounds 5` gave these median agent CPU times.

| Input | CPU on `6b0a08a` | CPU after |
|---|---:|---:|
| Five fixed fields | 135.2 ms | 129.2 ms |
| Five fields with a changing sequence | 137.0 ms | 138.0 ms |
| Twelve fixed fields | 238.3 ms | 211.3 ms |

The gains depend on repeated values. In six paired Spring runs at
30,000 lines/s with a 100 ms receiver delay, median CPU time per
300,000 lines changed from 99.1 to 98.8 ms. Median peak RSS changed
from 4,584 to 4,458 KiB. In separate comparisons of 50,000 lines for
each of the three JSON inputs, access logs and Spring, the decoded
entries and labels matched in order.

### Istio access logs

On `1df4de8`, checking that a line was entirely logfmt took 15.2% of
8,062 user-space samples on the synthetic Istio workload. Parsing the
pairs took another 20.1%, plus 5.2% looking up key ranks. The Istio
probe now keeps up to 64 pairs for the parser. Longer lines still go
through the full parser. When a record keeps the whole line, it can use
offsets into its own copy for the fields. Replaced values, including
unescaped and redacted ones, still get copied separately.

These are arm64 glibc medians from six runs per build with
`drills/loki-cpu.py --proxy --lines 150000 --rounds 3`. CPU includes
reading the CRI file, parsing, redaction and delivery to the local Loki
receiver. RSS is the agent's peak during the replay.

| Input and text mode | CPU on `1df4de8` | CPU after | RSS before | RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 283.3 ms | 189.3 ms | 13,930 KiB | 10,476 KiB |
| Logfmt in `logfmt` | 236.7 ms | 185.6 ms | 13,932 KiB | 10,462 KiB |
| Logfmt with `msg` in `istio` | 252.8 ms | 166.9 ms | 10,476 KiB | 7,148 KiB |
| Default Istio access log in `istio` | 114.7 ms | 113.1 ms | 10,602 KiB | 10,604 KiB |

With `--loggen build/loggen --lines 600000 --rounds 3`, median Spring
CPU time changed from 167.8 to 164.3 ms and peak RSS from 4,520 to
4,460 KiB. In separate comparisons of 50,000 lines for each of the four
proxy inputs, Spring and JSON access logs, the decoded Loki labels and
ordered entries matched within every stream.

On `e8bf0dc`, field iteration took 4.1% of 12,624 user-space samples on
the Istio logfmt drill. Four-byte offsets for short key/value pairs let
the Loki encoder size the entire entry before writing it. A repeated
short label such as `response_code` can also reuse the previous stream.
The following arm64 glibc medians cover eight runs per binary with
`drills/loki-cpu.py --proxy --lines 150000 --rounds 4`.

| Input and text mode | CPU on `e8bf0dc` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 185.9 ms | 171.5 ms | 10,664 KiB | 10,016 KiB |
| Logfmt in `logfmt` | 182.1 ms | 167.9 ms | 10,672 KiB | 10,034 KiB |
| Logfmt with `msg` in `istio` | 160.7 ms | 154.0 ms | 7,338 KiB | 7,466 KiB |
| Default Istio access log in `istio` | 113.5 ms | 106.8 ms | 10,796 KiB | 10,804 KiB |

Running the configured proxy example from `drills/parser-cpu.py` on both
builds took 249.8 and 229.5 ms respectively for 200,000 records. With
300 unrelated selectors, CPU time fell from 248.0 to 230.3 ms. Peak RSS
fell by 624 and 638 KiB respectively across eight runs per case.

With `drills/queued.py --proxy --rounds 3`, the 65,536 queued records
occupied 61,322,760 bytes before and 55,094,280 bytes after. Median RSS
fell from 64,956 KiB to 58,900 KiB. Each eligible 24-field record saves
96 bytes. Records with unescaped values outside the message still use
separate storage. Plain text and the two JSON workloads kept the same
live record sizes.

Single-file replays of 480,000 lines of plain text and the three JSON
inputs changed median CPU time by at most 0.6%. Spring with 1.2 million
lines changed from 326.9 to 328.3 ms. In a separate comparison, all
883 compressed pushes matched byte for byte over 14 single-file inputs,
including changing labels and pairs crossing the compact size limits.

With the compact fields and label cache above, `key_names_secret` accounted
for 5.1% of 11,691 user-space samples on Istio logfmt. A message scan can
also clear its fields when it finds no possible secret and every key and
value is still a slice of the message. In a repeat profile with 10,419
samples, `key_names_secret` fell below 0.5%. Snappy's `stream_run` and
`scan_logfmt` accounted for 22.6% and 21.2% respectively.

The same arm64 glibc proxy drill with 150,000 lines and four rounds gave
these medians over eight runs per binary. Both builds used the compact
fields and label cache. The second build also includes the parser fixes.

| Input and text mode | CPU before | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 171.2 ms | 155.9 ms | 10,036 KiB | 10,036 KiB |
| Logfmt in `logfmt` | 167.1 ms | 153.0 ms | 10,036 KiB | 10,036 KiB |
| Logfmt with `msg` in `istio` | 153.4 ms | 153.6 ms | 7,462 KiB | 7,346 KiB |
| Default Istio access log in `istio` | 108.4 ms | 107.6 ms | 10,804 KiB | 10,804 KiB |

With the same configured proxy example on each build, median CPU time
for 200,000 lines fell from 228.4 to 205.3 ms. With 300 unrelated
selectors it fell from 227.3 to 208.2 ms. Peak RSS increased by 2 KiB
in both cases. The single-file plain text and JSON comparisons stayed
within 0.9% of the previous CPU times. Ten runs of 1.2 million Spring
lines per build gave medians of 320.2 and 319.7 ms. All 883 compressed
requests matched again across the 14 single-file inputs.

The next comparison used the redaction optimization above on both sides.
Reusing a bounded copy of the previous logfmt keys lowered `scan_logfmt`
from 21.2% to 16.0% of user-space samples on Istio logfmt. Each line
still has to match every key and separator. Values are parsed afresh.
The same arm64 glibc drills gave these medians over eight runs per binary.

| Input and text mode | Lines | CPU before | CPU after |
|---|---:|---:|---:|
| Logfmt in `istio` | 150,000 | 160.2 ms | 148.2 ms |
| Logfmt in `logfmt` | 150,000 | 162.1 ms | 157.6 ms |
| Logfmt with `msg` in `istio` | 150,000 | 161.1 ms | 148.4 ms |
| Default Istio access log in `istio` | 150,000 | 111.8 ms | 113.5 ms |
| Configured proxy | 200,000 | 216.5 ms | 205.6 ms |
| Configured proxy with 300 unrelated selectors | 200,000 | 217.0 ms | 204.9 ms |

Peak RSS changed by at most 4 KiB in these cases. On the 480,000-line
single-file replays, plain text took 1.7% more CPU time and the three JSON
inputs stayed within 1.1%. Ten runs per build on 1.2 million Spring lines
gave medians of 346.7 and 348.6 ms. Across 16 single-file inputs, including
short values and changing keys, all 893 compressed Loki pushes matched
byte for byte.

With a different first or last key on every line, median CPU time fell by
2.6% and 1.2% respectively over six runs of 105,000 lines per build.
Changing one key every 31 lines saved 8.7%. With 24 short fields, CPU
time fell from 164.7 to 150.5 ms.

Accounting for the four-byte offsets when choosing how to store those
short fields also saved 68 bytes per record and removed a shared table.
With `drills/queued.py --short-logfmt --rounds 3`, live bytes for 65,536
records fell from 37,555,736 to 33,095,680 and median process RSS fell
from 42,436 to 38,316 KiB. The same backlog with `--proxy` still held
55,094,280 live record bytes.

### Short logfmt spans and direct field extraction

The following arm64 comparison starts with the key layout and four-byte
offsets above. Short, consecutive fields can now use two bytes each.
The native parser writes directly into the result when all keys are
distinct and the current configuration rules out message, timestamp
and severity keys. It falls back for escaped or oversized values.

With `drills/queued.py --rounds 3` and 65,536 records waiting for Loki,
each eligible 24-field record saved 48 bytes. The Istio drill includes
escaped user agents that still require separate storage.

| Input | Live bytes before | Live bytes after | glibc RSS before | glibc RSS after |
|---|---:|---:|---:|---:|
| `--proxy` | 55,094,280 | 51,980,040 | 58,884 KiB | 55,896 KiB |
| `--short-logfmt` | 33,095,680 | 29,949,952 | 38,320 KiB | 35,308 KiB |

With `drills/loki-cpu.py --proxy --lines 150000 --rounds 4`, the glibc
medians over eight runs per binary were as follows.

| Input and text mode | CPU before | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 149.3 ms | 142.7 ms | 10,034 KiB | 9,650 KiB |
| Logfmt in `logfmt` | 151.1 ms | 139.9 ms | 10,036 KiB | 9,652 KiB |
| Logfmt with `msg` in `istio` | 144.3 ms | 147.9 ms | 7,348 KiB | 7,348 KiB |
| Default Istio access log in `istio` | 105.7 ms | 107.2 ms | 10,794 KiB | 10,792 KiB |

On the configured proxy example with 200,000 lines, median CPU time rose
from 198.1 to 200.2 ms. With 300 unrelated selectors it rose from 197.4
to 199.8 ms. Peak RSS fell by 114 and 242 KiB respectively. All 893
compressed Loki requests across the same 16 inputs matched byte for byte.

For six runs of 105,000 lines per glibc build, short logfmt values used
11.4% less CPU time. Changing one key every 31 lines saved 3.6%. Changing
the first or last key on every line cost 2.9% and 2.2% respectively.
The 480,000-line plain text and JSON comparisons used 0.4–1.8% more CPU
time. On 1.2 million Spring lines the ten-run medians rose from 323.4
to 326.3 ms.

Repeating the queue drill with the container's static arm64 musl build
gave the same live byte counts. The smaller records crossed allocator
size classes. In all three runs, Istio RSS fell from 68,724 to 55,888 KiB
and short-value RSS fell from 40,604 to 35,908 KiB. With an accepting
receiver, `--proxy --lines 150000 --rounds 3` gave these medians over
six runs per musl binary.

| Input and text mode | CPU before | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 179.9 ms | 171.5 ms | 9,652 KiB | 8,308 KiB |
| Logfmt in `logfmt` | 188.5 ms | 172.9 ms | 9,716 KiB | 8,308 KiB |
| Logfmt with `msg` in `istio` | 165.7 ms | 167.3 ms | 5,876 KiB | 5,876 KiB |
| Default Istio access log in `istio` | 133.9 ms | 135.1 ms | 9,588 KiB | 9,588 KiB |

### Logfmt with a leading message

The next comparison used the preceding static arm64 musl build as the
baseline. With `istio-msg`, three replays of 400,000 records gave 9,730
user-space task-clock samples. Scanning logfmt took 16.9%, assigning
roles took 7.9% and field iteration took 7.6%. The native parser now
allows a leading message when projecting a learned layout directly.
Loki also reads shared field names and values with an inline iterator.

With `drills/loki-cpu.py --proxy --lines 150000 --rounds 4`, the medians
over eight alternating runs per binary were as follows.

| Input and text mode | CPU before | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt in `istio` | 174.2 ms | 172.5 ms | 8,308 KiB | 8,308 KiB |
| Logfmt in `logfmt` | 172.4 ms | 174.4 ms | 8,308 KiB | 8,308 KiB |
| Logfmt with `msg` in `istio` | 169.1 ms | 156.2 ms | 5,834 KiB | 5,876 KiB |
| Default Istio access log in `istio` | 137.6 ms | 135.6 ms | 9,588 KiB | 9,588 KiB |

The configured proxy example took 255.1 and 255.4 ms per 200,000 lines.
With 300 unrelated selectors it took 255.0 and 253.3 ms. In three runs
of the 65,536-record queue drill, live bytes and RSS were unchanged for
both `--proxy` and `--short-logfmt`.

The four 480,000-line single-file comparisons stayed within 0.9% of
the previous median CPU times. Ten runs of 1.2 million Spring lines
per build gave 320.5 and 321.7 ms. In six runs of 105,000 lines per
build, changing the first key on every line cost 1.3%. Changing the last
key, changing a key every 31 lines and using short values stayed within
0.4% of the earlier times.

An initial Spring replay differed at the compressed request level.
A repeat matched all 902 pushes across 18 inputs, including mixed
leading messages and shared final values. Ten more Spring replays with
batch limits of 10,000 and 9,100 records produced identical ordered
labels and entries after decompression, including runs where the batch
boundaries differed.

Repeating the task-clock profile gave 8,762 `istio-msg` samples.
The three functions above each fell outside the top 15. The direct
parser accounted for 5.3% and the value scanner for 8.1%. Snappy
accounted for 15.7% here and 25.1% on Istio logfmt without `msg`.

### Partial message prefixes and token scanning

On `2fd5ca1`, task-clock samples attributed 6.9% of Istio logfmt time to
the delimiter search and 4.7% to byte comparisons. The scanner can use a
first-match byte mask on little-endian machines. Cached logfmt names and
Spring timestamps of 8 to 32 bytes need only two overlapping comparisons.

For messages sharing an indexed row, the first 48 bytes used to have to
match exactly. The next build shares 16 to 56 matching bytes. The index
still fits in one byte. Tracking the available lengths adds 28 bytes per
active table. In three runs of `drills/queued.py --loggen build/loggen`
with 65,536 Spring records, live storage fell from 3,877,112 to 3,305,748
bytes and median RSS from 7,708 to 7,044 KiB. On plain text, the two JSON
inputs and both logfmt inputs, live storage changed by at most 28 bytes.

These are median CPU times and peak RSS for eight interleaved runs per
static ARM64 musl binary with a single input file and a local Loki receiver.

| Input | Lines | CPU on `2fd5ca1` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|---:|
| Spring | 1,200,000 | 311.3 ms | 301.5 ms | 3,184 KiB | 3,060 KiB |
| Istio logfmt | 200,000 | 222.0 ms | 218.6 ms | 8,304 KiB | 8,308 KiB |
| Istio logfmt with `msg` | 200,000 | 204.8 ms | 203.6 ms | 5,872 KiB | 5,876 KiB |

The small proxy timing differences may be noise. The 17 non-Spring
comparisons matched all 892 compressed requests byte for byte. Spring
batch boundaries varied across builds. The decoded entries and stream
labels matched in order.

### Compiled Istio parsing and Loki queue storage

The dev sidecar emits 24 logfmt pairs. On `05807c9`, task-clock samples
attributed 6.6% of agent time to projecting the captured fields and 6.0%
to testing conditions and reading their operands. The scanner can now
pass verified key information to the formatter. The formatter checks
the current field limits and role keys before copying the slices. The
join compiler also shares identical conditions across adjacent probes
and recalculates those groups after expanding includes and exclusions.

For a single Loki destination, complete logfmt lines can share names
across records and keep one copy of each value. The encoder restores the
line and writes the metadata together. This requires an exact match of
the field spans, delimiters and quotes. Edited values, extra separators
and other layouts keep the existing representations. A replacement Loki
sink can take packed records directly. A change to another sink type
expands their messages, which can use more queue bytes during handoff.

Loki batch bookkeeping now uses eight bytes per entry, down from ten.
The Snappy compressor reuses a fifth byte from the previous comparison
to compute the next hash on little-endian hosts. The shared value table
also checks a third slot on collision, which helps Spring worker names.

These are medians for the static Linux ARM64 release binaries against
a local Loki receiver. Each parser ran ten times per binary, interleaved,
with 200,000 lines from one file. Each run delivered 30,737,133 compressed
bytes. A separate comparison matched all 140 compressed requests byte
for byte across seven workloads, including redaction and split CRI lines.

| Parser | CPU on `05807c9` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Dev ConfigMap | 282.6 ms | 253.4 ms | 8,312 KiB | 5,556 KiB |
| Native Istio | 241.7 ms | 233.7 ms | 8,308 KiB | 5,572 KiB |

The dev manifest routes ordinary pods to Loki, Elasticsearch and OTLP.
This keeps a complete message available to all three encoders. With
local receivers and 60,000 Istio lines in each of ten interleaved runs,
median CPU time fell from 239.6 to 232.2 ms. Peak RSS stayed close to
9.5 MiB (9,732 and 9,726 KiB). Across six additional comparisons of
10,000 records each, the decoded entries matched for all three sinks.
OTLP sometimes split the same sequence of records at different points.

Six-run checks with 200,000 lines each gave the following medians.
The short logfmt input has 24 changing six-digit values. On JSON and
bracketed Envoy, Linux reported a higher peak RSS. After draining, the
private dirty pages in `smaps_rollup` fell from 692 to 680 KiB for JSON
and from 1,812 to 1,768 KiB for bracketed Envoy in two follow-up runs.

| Input | CPU on `05807c9` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Dev Istio with `msg` | 263.1 ms | 235.8 ms | 6,008 KiB | 5,940 KiB |
| Dev Istio with diagnostics | 271.0 ms | 242.2 ms | 8,312 KiB | 5,556 KiB |
| Short logfmt | 278.2 ms | 257.0 ms | 8,180 KiB | 5,956 KiB |
| Bracketed Envoy | 217.9 ms | 211.0 ms | 9,592 KiB | 9,652 KiB |
| JSON | 33.9 ms | 33.5 ms | 1,780 KiB | 1,860 KiB |

Across ten runs of 900,000 Spring lines, peak RSS fell from 3,060 to
3,012 KiB. Median CPU time changed from 284.6 to 282.7 ms, within the
run-to-run variation.

A separate paced replay wrote 900 loggen lines and ten Istio access lines
every 10 ms for three seconds. All three local destinations confirmed
273,000 records each. With eight runs per binary, alternating which build
ran first, median CPU time stayed within 0.5% for both inputs. The
logfmt runs used the dev parser. The Spring runs selected `auto` for
the application and kept the proxy rules. Peak RSS varied with batching.

| Loggen input | CPU on `05807c9` | CPU after | Peak RSS before | Peak RSS after |
|---|---:|---:|---:|---:|
| Logfmt | 966.3 ms | 966.0 ms | 3,492 KiB | 3,892 KiB |
| Spring | 902.3 ms | 906.3 ms | 3,172 KiB | 2,996 KiB |

The higher logfmt peak was also visible in four follow-up runs per build.
Sampling anonymous memory every 20 ms during those runs gave medians
of 1,804 and 1,780 KiB. The median of the per-run 95th percentiles fell
from 1,888 to 1,860 KiB.

Sending 180,000 logfmt lines as fast as possible to the three receivers
took 251.2 and 252.8 ms of CPU time in twenty runs per binary. Individual
runs ranged from 238.1 to 265.7 ms before and 238.7 to 260.9 ms after.

With debug symbols enabled, Callgrind counted 455.6 and 419.7 million
instructions on a separate 20,000-line replay with the dev rules.
With a leading `msg` field it counted 428.5 and 370.5 million.

The stalled receiver held 65,536 records from 16 files. Each row gives
the median of three runs per release binary.

| Input | Live record bytes before | Live record bytes after | RSS before | RSS after |
|---|---:|---:|---:|---:|
| Dev Istio, Loki only | 51,980,068 | 23,822,148 | 55,936 KiB | 29,888 KiB |
| Dev Istio, all three sinks | 53,028,644 | 53,028,644 | 71,208 KiB | 71,180 KiB |
| Short logfmt | 29,949,952 | 13,635,124 | 35,912 KiB | 19,532 KiB |
| Spring | 3,305,748 | 3,135,972 | 7,044 KiB | 6,852 KiB |

The configuration loader releases format and join YAML after binding.
It retains scanner definitions for comparisons across reloads. The dev
manifest's configuration arena reserved 24,672 bytes, down from 32,832.
With 64 formats and 65 joins in `config/parser-plan-storage`, the arena
reserved 98,688 bytes, down from 180,576.

To repeat with two binaries that support the same dev configuration, run
these commands from the repository root in the Linux toolchain.

```sh
python3 tools/perf/drills/parser-cpu.py "$before" "$after" --dev
python3 tools/perf/drills/parser-cpu.py "$before" "$after" --dev-fanout --lines 60000
python3 tools/perf/drills/queued.py "$before" "$after" --dev
python3 tools/perf/drills/queued.py "$before" "$after" --dev-fanout
python3 tools/perf/drills/queued.py "$before" "$after" --short-logfmt
python3 tools/perf/drills/queued.py "$before" "$after" --loggen build/arm64/loggen
```

### Repeated logfmt values and pending file offsets

The dev proxy often changes the request ID while repeating service names
and addresses. For a single Loki owner the agent samples the first
compact line and stores values of 8 to 95 bytes in unused slots of the
existing field table. It compares each candidate with the incoming bytes
and stops checking a field when it changes. Below 64 bytes of combined
savings it stops probing altogether. The stored bytes stay immutable
until all records using that table drain. The next group can then learn
different values. A short set of repeated JSON fields can also share an
encoded Loki metadata entry.

Pending file offsets take four bytes each until the file reaches the
reserved offset of 2 GiB minus one byte. Offsets and acknowledgements
then move together into eight-byte slots. A dropped line can extend the
newest pending offset without allocating memory.

These are medians from three runs of the queue drills above with static
Linux ARM64 binaries, 16 files and 65,536 records waiting for a receiver.
The offset slots count toward RSS and are separate from live record bytes.

| Input | Live bytes on `f189acc` | Live bytes after | RSS on `f189acc` | RSS after |
|---|---:|---:|---:|---:|
| Dev Istio, Loki only | 23,822,148 | 14,348,415 | 29,888 KiB | 19,844 KiB |
| Dev Istio, all three sinks | 53,028,644 | 53,028,648 | 71,180 KiB | 70,920 KiB |
| Short logfmt | 13,635,124 | 13,635,128 | 19,532 KiB | 19,304 KiB |
| Spring | 3,135,972 | 3,135,976 | 6,852 KiB | 6,608 KiB |

Across 17 inputs of 20,000 lines each, all 341 compressed Loki requests
matched byte for byte. Six additional comparisons with 10,000 records
each delivered identical ordered entries to Loki, Elasticsearch and
OTLP. Request boundaries sometimes differed.

### Built-in parsing and JSON escape decoding

The shared record and sink optimizations also run without custom format
or join programs. Comparing `f189acc` with `1f99e49` on static Linux ARM64,
the median paired CPU reduction in 12 runs of the built-in `auto` modes
was 3.0% for 1,200,000 Spring lines and 8.0% for 240,000 Istio logfmt
lines. Each Spring record had four fields and each Istio record had 24.
With both modes set to `auto` and 65,536 Istio records waiting for a
stalled sink, median RSS fell from 29,856 to 19,832 KiB in five runs.
Omitting `parse` kept the Istio messages raw. Only the smaller offset
slots helped that queue, bringing RSS from 55,488 to 55,244 KiB.

JSON escapes can decode into unused space in the current arena block.
Only the decoded length plus the terminator is allocated, subject to the
usual alignment. If the remaining input does not fit, the decoder first
counts the bytes it needs. Long strings reuse the checked prefix and copy
ordinary runs together.

These are whole-agent CPU medians from 18 runs per static Linux ARM64
build, with one file and an accepting Loki receiver. Use
`drills/loki-cpu.py BEFORE AFTER --escaped-json --lines N --rounds 9`
with the line count for the row of interest. All 400 compressed requests
in a separate comparison of 20 JSON inputs matched byte for byte.

| Input | Lines | CPU on `1f99e49` | CPU with the new decoder |
|---|---:|---:|---:|
| Stack trace | 310,000 | 409.6 ms | 244.0 ms |
| Late escape | 400,000 | 381.0 ms | 210.6 ms |
| Escaped Unicode | 1,200,000 | 289.3 ms | 238.2 ms |
| Tiny | 2,000,000 | 312.5 ms | 307.5 ms |
| Dense escapes | 720,000 | 355.1 ms | 277.4 ms |

### Mixed Spring queues, raw JSON and file offsets

These are median RSS readings from five runs per Linux ARM64 binary with
`drills/queued.py`, comparing `20caaae` with the changes to record storage.
Each run held 65,536 records from 16 files behind stalled receivers. The
mixed case also held three JSON records from a seventeenth file before
the Spring input arrived. This tests the order in which files occupy
the shared tables. The Spring-only run uses the same generator.

| Input | Static before (KiB) | Static after (KiB) | glibc before (KiB) | glibc after (KiB) |
|---|---:|---:|---:|---:|
| Spring after JSON | 15,880 | 6,004 | 16,720 | 7,640 |
| Spring alone | 5,996 | 5,992 | 7,632 | 7,632 |
| Raw JSON, 12 fields | 35,516 | 29,008 | 32,824 | 26,688 |
| Istio, three sinks | 70,836 | 58,048 | 59,084 | 59,004 |
| Istio, Loki only | 14,704 | 14,700 | 15,452 | 15,452 |

Spring can now share fields and prefixes while JSON occupies the general
table. Live record bytes in the mixed case fell from 11,989,581 to
2,818,365. The raw JSON input has no separate message. Storing offsets
into the retained line reduced live bytes from 28,315,313 to 21,626,880.
The three-sink case saved 12 bytes of origin data per record, 768 KiB in
total. Many records crossed a size class in the static musl build. The
RSS effect depends on line lengths and the allocator.

To reproduce, use the default `queued.py` inputs and then repeat with
`--mixed-spring build/loggen`, `--loggen build/loggen`, `--dev-fanout`
and `--dev`, each with `--rounds 5`.

With an accepting receiver, `drills/loki-cpu.py BEFORE AFTER --field-rows
--verify-output --lines 800000 --files 1 --rounds 5 --parsing omit` gave
median CPU times of 303.5 and 294.6 ms for raw JSON with changing request
IDs over ten runs per static binary. The other three JSON cases changed
by less than 2% in either direction. A separate comparison of seven inputs
with 257 records each matched all 24 compressed request bodies byte for
byte across Loki, Elasticsearch and OTLP.

### Packed logfmt across multiple destinations

The baseline here includes the Spring, JSON and file offset changes above.
The same Istio input went to Loki, Elasticsearch and OTLP. Each sink
could keep a reference to one packed record until delivery or reload.
The earlier implementation only packed the line on a route to Loki alone.

With `drills/queued.py BEFORE AFTER --dev-fanout --rounds 5`, the receivers
stalled with 65,536 records from 16 files. Median Linux ARM64 RSS fell by
70% for static musl and 68% for glibc.

| Measurement | Before | After |
|---|---:|---:|
| Live record bytes | 52,242,240 | 11,066,468 |
| Static RSS (KiB) | 58,048 | 17,132 |
| glibc RSS (KiB) | 59,004 | 18,656 |

With accepting receivers, `drills/parser-cpu.py BEFORE AFTER --dev-fanout
--lines 120000 --rounds 5` alternated the static binaries for ten runs
each. Median peak RSS fell from 8,348 to 4,408 KiB. Median agent CPU time
went from 312.0 to 290.4 ms. CPU ranges overlapped. Reusing the last
line's fixed parts avoids copying shared fields again for a matching layout.

This workload has many repeated columns and changing request IDs.
Escaped values that require decoding still use the original line.
The Loki-only control (`queued.py --dev`) held 10,804,324 live record
bytes in both versions. These are isolated replay results.

### Catching up on compressed rotations

On arm64 Linux 6.12 in a dedicated Podman container, compare the glibc
build at `6dbf115` with the sequential archive reader. Use `spring_log`
from `drills/loki-cpu.py` to generate 900,000 CRI lines, split into three
300,000-line gzip files at level 6 under one container's rotated names.
For each start, reset the positions file to `logagent-positions 2 copies`,
sync and evict just the three test archives with `POSIX_FADV_DONTNEED`,
and check with `mincore` that their pages are cold. Send the agent's stdout
to a pipe. All 900,000 output lines matched byte for byte across runs.

After warming both executables, alternate the order of the builds over
six pairs. The table shows median changes from the pre-start cgroup v2
counters, sampled every 5 ms and again 150 ms after the last line.

| Memory added (MiB) | Before | After |
|---|---:|---:|
| Peak active file cache | 9.78 | 0.00 |
| Peak working set | 16.66 | 4.83 |
| Peak file cache, including temporary files | 197.65 | 197.65 |
| File cache at the post-delivery check | 197.65 | 9.79 |

The decoded files still take space while being read. Closing each at EOF
released 187.87 MiB before the normal rotation linger expired. The archive
pages remained cached and inactive on this kernel. The sequential hint
leaves eviction to Linux. Agent CPU time through shutdown was essentially
unchanged at 299 and 298 ms. These measurements cover a cold restart
with stdout as the only sink.

### Long-running inputs and Spring messages across destinations

These are isolated Linux ARM64 replays against `922ba78`. To cross the
24-bit sequence limit, start the agent with the Spring configuration
from `drills/loki-cpu.py`, one input file, `inflight_per_file: 65536`
and `queue_records: 100000`. Deliver 16,800,000 plain CRI lines to a
local Loki receiver. Pause its responses, append 65,536 lines from
`spring_log` to the same file and sample `logagent_records_live_bytes`
and RSS in `smaps_rollup` once the entire backlog is live.

| Loki after 16.8 million lines | Before | After |
|---|---:|---:|
| Live record bytes | 3,338,081 | 2,813,793 |
| Static musl RSS (KiB) | 7,498 | 6,808 |
| glibc RSS (KiB) | 9,004 | 8,634 |

These are medians of two runs per build, reversing the order on the
second pair. Resuming the receiver confirmed all 16,865,536 records
in every run. Reusing the 24-bit field saves eight bytes per queued
record once records using the previous sequence base have drained.
Before the limit, the single-Loki control with `queued.py --loggen`
held 2,814,496 live record bytes in both builds.
On a fresh file with 1.2 million Spring lines and no stall,
`drills/loki-cpu.py --loggen LOGGEN --lines 1200000 --rounds 3 --verify-output`
measured median CPU times of 283.9 and 285.3 ms for the static builds.
Peak RSS was 2,864 and 2,818 KiB. Both sent 29,642,545 compressed bytes.

With `drills/queued.py BEFORE AFTER --spring-fanout LOGGEN --rounds 3`,
16 files each contribute 4,096 Spring lines while Loki, Elasticsearch
and OTLP are stalled. Each line provides four fields. Sharing message
prefixes saved 3,669,856 bytes. Storing only the offset and original
timestamp hash saved another 524,160 bytes. The table shows medians.

| Three destinations | Before | After |
|---|---:|---:|
| Live record bytes | 7,532,736 | 3,338,720 |
| Static musl RSS (KiB) | 12,904 | 8,360 |
| glibc RSS (KiB) | 14,004 | 9,700 |

For a single 750-record Spring batch, all three compressed requests
matched byte for byte, including 750 distinct Elasticsearch IDs.
During delivery of 100,000 lines to the three local receivers, median
agent CPU time went from 86.3 to 88.1 ms in six runs per static build.
The ranges overlapped. Peak RSS went from 2,380 to 2,252 KiB.

### Sparse writes and raw JSON backlogs

These runs compare `5cc529e` with the watcher, parser and record changes
on Linux arm64 using the same static musl toolchain. With a stalled Loki
receiver, `drills/queued.py BEFORE AFTER --rounds 3` held 65,536 records
from 16 files. The second row adds `--vary-raw-json`. The table shows
median live record bytes and process RSS from `smaps_rollup`.

| Raw JSON input | Live bytes before | Live bytes after | RSS before (KiB) | RSS after (KiB) |
|---|---:|---:|---:|---:|
| Identical lines | 21,626,880 | 2,110,054 | 28,752 | 5,216 |
| Unique request IDs and timestamps | 21,626,880 | 3,158,118 | 28,764 | 6,364 |

Both cases have 12 fields with stable names and widths. The second case
keeps 16 bytes of request ID per record. Lines with changed field positions
fall back to storing the whole message. The plain, five-field and twelve-field
controls kept the same live record bytes and used 4 KiB more RSS.

With an accepting receiver, the medians below use six runs per binary
from `drills/loki-cpu.py BEFORE AFTER --verify-output --rounds 3`.
Use `--lines 60000` and add `--spaced-json` for the first row. The last
row uses `--field-rows --lines 40000`. Each file changes the request ID
on every line in that row. The single-batch output checks compared 257
records for each input. A separate three-sink test compared 36 compressed
requests for 12 inputs across Loki, Elasticsearch and OTLP. All matched.

| Input across 16 files | Records | CPU before (ms) | CPU after (ms) | Peak KiB before | Peak KiB after |
|---|---:|---:|---:|---:|---:|
| Spaces and a skipped null | 960,000 | 385.4 | 260.1 | 1,952 | 1,892 |
| Repeated JSON keys | 960,000 | 165.6 | 156.8 | 1,824 | 1,892 |
| JSON access logs | 960,000 | 299.9 | 298.9 | 1,952 | 2,020 |
| Changing final key | 960,000 | 196.8 | 195.0 | 1,824 | 1,892 |
| Plain text | 960,000 | 169.6 | 162.0 | 1,824 | 1,892 |
| Raw JSON | 640,000 | 253.9 | 191.1 | 2,580 | 1,892 |

With `drills/sparse-writes.py BEFORE AFTER --rounds 2` the median RSS
after reassembly went from 15,148 to 3,280 KiB in two separate runs.
The host was shared and CPU times varied widely. For 6,000 writes to one
of 512 watched files the two sets of medians were 182.9 to 96.7 ms and
94.0 to 89.9 ms. Small timing differences are inconclusive. An additional
run of the streaming benchmark timed out during the JSON access workload
under heavy host load. The timing table uses the complete run.

For a separate instruction count, Callgrind ran each binary on 20,000
lines from one file with the same Loki inputs. Batches held 1,000 records
each or 10,000 for Spring. Each pair sent the same number of compressed
bytes. These whole-process counts include startup and delivery checks.
With the original 10,000-entry Istio setting, requests reached the byte
limit first. Polling during the last partial batch's 30-second timeout
gave 629.18 and 684.92 million instructions. The smaller batches below
avoid that wait.

| Input | Million instructions before | Million instructions after |
|---|---:|---:|
| Spaces and a skipped null | 134.41 | 81.54 |
| Raw JSON | 139.39 | 132.18 |
| JSON access logs | 97.84 | 93.09 |
| Repeated JSON keys | 62.55 | 58.26 |
| Changing final key | 86.20 | 84.39 |
| Plain text | 69.59 | 65.91 |
| Spring | 84.92 | 83.05 |
| Istio | 230.98 | 228.99 |

### Plain text, fragment storage and packed Loki entries

These runs compare `f614947` with the changes to parsing, queue storage
and Loki encoding. Both binaries used `make static-arm64` and the same Linux
VM with local receivers. All runs used synthetic inputs.

The table gives median agent CPU time. Use
`drills/loki-cpu.py BEFORE AFTER --verify-output --lines 40000 --rounds 3`
for the first four inputs. For raw JSON use `--field-rows --lines 30000`
and for Spring use `--loggen build/arm64/loggen --lines 250000`. Each has
six runs per binary. The last three inputs use `--proxy --lines 240000
--rounds 4`, with eight runs per binary. Timed runs can batch records
differently. The 257-record single-push comparisons matched byte for byte.

| Input | Records | CPU before (ms) | CPU after (ms) |
|---|---:|---:|---:|
| Repeated JSON keys | 640,000 | 90.9 | 89.9 |
| JSON access logs | 640,000 | 153.7 | 158.0 |
| Changing final key | 640,000 | 126.6 | 126.1 |
| Plain text | 640,000 | 104.9 | 86.7 |
| Raw JSON with changing request IDs | 480,000 | 138.0 | 106.9 |
| Spring | 250,000 | 62.2 | 64.5 |
| Istio logfmt | 240,000 | 139.7 | 142.5 |
| Istio logfmt with a leading message | 240,000 | 194.7 | 196.4 |
| Positional Envoy | 240,000 | 185.7 | 172.4 |

A separate Callgrind comparison used one file with 10,000 records, batches
of 1,000 and a 30-second timeout. Each pair sent the same number of bytes.
Whole-process instructions fell from 64.34 to 48.54 million for raw JSON,
33.84 to 27.60 million for plain text and 122.55 to 110.04 million for
positional Envoy. Counts for the remaining inputs above changed by less
than 1%. Timings for those inputs varied on the shared host.

With `drills/parser-cpu.py BEFORE AFTER --dev-fanout --lines 180000 --rounds 4`,
median CPU for Istio going to three local receivers rose from 413.2 to 417.5 ms.
Peak RSS went from 4,320 to 4,376 KiB. A separate comparison of 42 compressed
requests across Loki, Elasticsearch and OTLP matched byte for byte. It included
a batch of 7,000 plain messages and timestamps crossing protobuf length boundaries.

With a stalled Loki receiver, `drills/queued.py BEFORE AFTER --plain
--rounds 3` held 65,536 records from 16 files. The table gives medians.

| Plain message | Live record bytes before | Live record bytes after | RSS before (KiB) | RSS after (KiB) |
|---|---:|---:|---:|---:|
| Identical | 3,211,264 | 2,351,374 | 6,296 | 5,264 |
| Changing counter | 4,641,946 | 2,860,465 | 7,432 | 5,704 |
| Long line with changing counter | 11,392,154 | 3,663,378 | 15,452 | 6,888 |

For the JSON inputs, `--vary-raw-json` and `--dev-fanout`, live record bytes
were unchanged and median RSS rose by 4 to 8 KiB. With `--files 512 --lines 4`,
plain text and the three default JSON inputs used 52 to 60 KiB less RSS.

For `drills/sparse-writes.py BEFORE AFTER --rounds 2` with 512 files,
median RSS after reassembly fell from 3,280 to 2,500 KiB. With
`--fragment-kib 1` it fell from 3,916 to 2,696 KiB. CPU time for the
subsequent 6,000 writes to one file changed from 44.1 to 46.3 ms and
49.1 to 45.6 ms respectively.

### Nested JSON, remembered layouts, released pages and a recorded profile

These runs compare `645b41d` with the changes to parsing, record storage,
Loki encoding and the release build. The arm64 numbers come from a Google
Axion VM (C4A, Neoverse V2), the amd64 ones from a C2D VM (AMD EPYC 7B13),
both with Linux 6.12. "Code" is the new code built with `PGO=0` and shows
the change of the code alone. "Release" is the binary with its recorded
profile. All runs used synthetic inputs and local receivers.

`drills/cycles.py BEFORE CODE RELEASE --cores 2,3 --lines 30000 --rounds 3`
counted the agent's user cycles a line on arm64. The C2D VM offers no
hardware counters. There the tool reports processor time, the kernel's part
included (`--cores 12,13 --rounds 5`).

| Input | arm64 before | code | release | amd64 before (ns) | code | release |
|---|---:|---:|---:|---:|---:|---:|
| JSON in Google Cloud's format | 3,215 | −38.0% | −44.0% | 2,114 | −30.0% | −38.5% |
| JSON request log, nested context | 3,860 | −38.8% | −39.9% | 2,454 | −33.7% | −39.6% |
| JSON in ECS format | 1,907 | −25.7% | −36.4% | 1,214 | −32.9% | −41.5% |
| JSON with a password member | 884 | −22.1% | −35.5% | 490 | −15.7% | −30.8% |
| JSON of Python services | 1,880 | −14.3% | −21.1% | 977 | −5.1% | −19.3% |
| JSON of zap services | 1,957 | −9.5% | −14.5% | 1,053 | −4.4% | −16.5% |
| JSON, short line | 748 | −1.5% | −20.5% | 411 | −2.7% | −17.0% |
| JSON access log | 1,401 | −3.9% | −14.0% | 748 | +1.3% | −15.4% |
| JSON without a message | 1,930 | +0.1% | −4.8% | 1,223 | +1.2% | −8.7% |
| Spring console | 1,050 | −0.1% | −15.8% | 708 | +0.4% | −14.7% |
| logfmt | 1,291 | +0.3% | −17.3% | 740 | +0.7% | −19.7% |
| Istio logfmt | 3,185 | +0.2% | −2.1% | 1,807 | +3.7% | −6.1% |
| nginx access log | 1,956 | +0.1% | −15.3% | 1,461 | −1.8% | −14.9% |
| nginx error log | 1,812 | −13.0% | −22.9% | 1,392 | −7.9% | −18.4% |
| PostgreSQL | 1,434 | −3.4% | −23.6% | 867 | +0.9% | −16.5% |
| klog | 727 | +5.4% | −19.1% | 541 | +3.9% | −20.3% |
| Python traceback | 649 | −1.8% | −7.2% | 441 | −2.3% | −15.4% |
| plain text | 630 | −1.4% | −20.2% | 416 | −8.9% | −32.5% |

Over all 44 formats the geometric mean is −6.3% for the code and −19.5% for
the release binary on arm64, or −5.6% and −16.8% with the kernel's cycles.
On amd64 processor time falls by 5.7% and 21.3%. Single rows of the code
column vary by a few percent with where the linker places a function. klog
runs 1% more instructions.

`callgrind/changing-keys.py` and `callgrind/services.py` show what the
remembered layouts cost and save on arm64. Lines with a member whose name
never repeats take 2 to 6% more instructions than with one layout for all
containers. Twenty services with ten statements each take 5% fewer.

With a stalled Loki receiver, `drills/queued.py BEFORE RELEASE --structured
--rounds 3` held 65,536 records from 16 files on arm64. The table gives
medians.

| Queued JSON | Live bytes before | Live bytes after | RSS before (KiB) | RSS after (KiB) |
|---|---:|---:|---:|---:|
| Google Cloud's format | 30,528,666 | 18,735,940 | 35,300 | 24,608 |
| ECS format | 20,556,084 | 10,795,033 | 24,380 | 15,648 |
| Names with capitals | 10,529,076 | 5,682,030 | 15,204 | 8,848 |

With `--plain` the live bytes are the same and RSS is 230 to 300 KiB higher,
because more pages of the larger release binary are in use.

`drills/working-set.py --seconds 130 --step 10` ran each binary on arm64 in
a container of its own, with the logs of 110 containers. From the 70th
second on, the working set was 1,228 KiB instead of 2,704 without new lines,
and 1,376 to 1,916 KiB instead of 2,984 to 3,492 with `--rate 50`. The
resident size was 1,924 KiB instead of 2,236, and 2,496 to 2,540 KiB instead
of 2,504. The peak while reading the backlog rose from 4,428 to 4,856 KiB.

The release binary has 1,785,712 bytes on arm64 and 1,913,200 on amd64,
1,558,880 and 1,637,392 with `PGO=0`, and 1,538,592 and 1,612,784 before.

## experiments/

Changes measured but not taken, each with what it is waiting on.

`inline-short-copy.patch` copies up to sixteen bytes inline in `buf_append`
instead of calling `memcpy`. It waits on a measurement on a real x86-64 node:
musl's x86-64 `memcpy` is a call plus a `rep movs` even for a few bytes, and
the encoders append a few bytes at a time. In arm64 instruction counts
(callgrind, static musl, allocdrill, 400,000 JSON lines, 2026-11-29) it
changed Cloud Logging over TLS by -1.0%, Elasticsearch by +0.46%, Loki by
+0.17% and OTLP by -0.09%, because musl's arm64 `memcpy` is already good
assembly. Apply it with
`git apply tools/perf/experiments/inline-short-copy.patch`.
