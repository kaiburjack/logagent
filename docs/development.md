# Development

## Building

The tree is C2y. `deploy/dev/toolchain/Containerfile` builds every compiler that reads it from
source, each at a pinned commit:

- LLVM's main clang builds, tests and analyses it, and cross-compiles the release binaries.
- GCC runs its analyzer over it, at the pin described below.
- cppcheck's main reads it.

That image is the development builder and the build stage of both `Containerfile`s. So there is
no other minimum toolchain to keep in step: moving the pins moves the minimum.

### The toolchain image

Build it and load it into the kind node:

```sh
podman build -f deploy/dev/toolchain/Containerfile \
    -t localhost/logagent-toolchain:2026-12-14 deploy/dev/toolchain
podman save --format docker-archive localhost/logagent-toolchain:2026-12-14 \
    | podman exec -i <kind node> ctr -n k8s.io images import -
```

The tag is the date of the pins. `deploy/dev/builder.yaml` and both `Containerfile`s name the same
tag, and `scripts/check-version-sync.sh` checks that they and the commands above agree. CI builds
the same file and publishes it as `ghcr.io/<owner>/logagent-toolchain:<tree>`, where `<tree>` is
the git tree hash of `deploy/dev/toolchain`, so any change there makes a new image.

Each tool is pinned to a commit, so two builds of the file are the same build. To move forward,
put the branch heads in the Containerfile and change the date in the tag. The base images are
pinned by digest: a moved tag would miss the cache of every stage built on it, LLVM included.

GCC is the exception. It is there only for its analyzer, and it stays at the newest commit whose
analyzer is silent on `deploy/dev/toolchain/analyzer-probe.c`. That file holds two idioms the
tree is full of: an owned pointer stored in an array that hangs off a struct, and a copy of the
caller's string. From r17-6214 (13 November 2026) on, master reports a leak in `probe_store` and
an uninitialized read in `probe_copy`, and neither is one. The image's last step compiles the
probe, so a pin with a wrong analyzer fails the image build. To try a candidate:
`gcc -std=c2y -fanalyzer -Werror -c -o /dev/null analyzer-probe.c`.

Mbed TLS is vendored in `third_party/` and built at C11, the standard upstream writes against. It
is the TLS and X.509 library, plus the cryptography library under it in `tf-psa-crypto/`. The
Makefile builds both from `third_party/logagent_mbedtls_config.h` and
`third_party/logagent_crypto_config.h`. Each header is a diff against upstream's own defaults, so
an upgrade only replaces the tree. `scripts/vendor-mbedtls.sh` does that from a release tarball.

```sh
make                 # build/logagent
make test            # unit tests
make itest           # integration tests: the real binary against a synthetic pod tree
make ASAN=1 test     # AddressSanitizer + UBSan
make TSAN=1 test     # ThreadSanitizer: the event loop's thread and the thread that looks names up
make static          # stripped static musl binaries for amd64 and arm64, cross-compiled
make TLS=0           # no TLS: https:// urls are refused rather than downgraded
```

A `TSAN=1` build needs the kernel to place the process where ThreadSanitizer has room in the address
space. When it does not, ThreadSanitizer restarts the program with address randomization off. With
`vm.mmap_rnd_bits` at 32, Ubuntu's setting on amd64, that happens most of the time. A container's
default seccomp profile refuses the `personality()` call for that, and the run ends with "unable to
disable ASLR". GitHub's runners are such kernels in such a container, so CI does not run the unit
and integration suites under ThreadSanitizer. `tools/perf/verify.sh` does, in the development
builder.

`make static` cross-compiles both architectures with the toolchain image's clang against each
target's Alpine sysroot. So it runs where that image runs: `scripts/devpod.sh run make static` in
the development builder, or `podman build` with `Containerfile`, which does the same and puts the
result in an empty image.

### Release builds follow a recorded profile

The release binaries are compiled with a profile: how often each branch and call ran while the agent
worked through every log format and destination `tools/perf/pgo/train.py` knows. clang uses it to
decide what to inline and to keep the code that runs for each line together. `src/pgo/arm64.profdata`
and `src/pgo/amd64.profdata` are recorded separately, because the vector code differs. A function
the recording never reached is not in the file, and clang falls back to its own estimates. Mbed TLS
compiles without a profile: with one, clang may turn a choice that has to take the same time either
way into a branch.

`make static-arm64 PGO=0` builds without a profile. So does `make`, the development build.

A profile fits the code it was recorded from. After a function's control flow changes, clang warns
`function control flow change detected (hash mismatch)` and compiles that function without its
profile. When a file is renamed, its static functions lose theirs without a warning. The binary is
as correct as before, only slower. CI and `tools/perf/verify.sh` say how many functions clang warned
about, and neither fails for it. Record both profiles again when that number is not zero, when the
code that runs for each line changes or moves, and when the toolchain moves to another clang:

```sh
for arch in arm64 amd64; do
    podman run --rm --platform "linux/$arch" --ulimit nofile=4096:4096 -v "$PWD:/src" -w /src \
        "ghcr.io/kaiburjack/logagent-toolchain:$(git rev-parse HEAD:deploy/dev/toolchain)" \
        sh tools/perf/pgo/record.sh
done
```

The architecture that is not the workstation's runs under emulation and takes several times as long.
Two recordings of the same code differ slightly, because the agent's timers do not fire at the same
lines, so commit a profile only when there is a reason to record it.

After a toolchain move, record the profiles in a change of their own, once `main` has published the
new image. The jobs of a pull request that moves the toolchain run in the image of the commit it
starts from, and that clang may refuse a profile a newer one wrote.

## Developing without a Linux machine

The code is Linux-only. On another workstation, `scripts/devpod.sh` creates a
[kind](https://kind.sigs.k8s.io) cluster on podman with a builder pod and a disposable Loki, and
compiles there:

```sh
scripts/devpod.sh up             # cluster + builder + Loki, idempotent
scripts/devpod.sh run make test
scripts/devpod.sh check          # unit, integration, smoke, loki/es/otel/tls-check
scripts/devpod.sh down
```

The checkout is bind-mounted all the way down (workstation, VM, kind node, pod), so there is no
copy step. `build/` lands in the working tree as if built natively.

Two of those checks need a real server, not a stub. A stub would get exactly what they test wrong
in the same way the agent does:

```sh
scripts/devpod.sh run scripts/loki-check.sh   # push, then query it back
scripts/devpod.sh run scripts/tls-check.sh    # verify, fail to verify, and skip verification
```

## Against a real application

The checks above use logs this project wrote, which tends to confirm its own assumptions.
`deploy/dev/` also holds a stock Spring Boot application (generated by Spring Initializr, with no
logging configuration), the agent as a DaemonSet reading the kubelet's own files, and a
Prometheus that discovers it by annotation:

```sh
podman build -t localhost/logdemo:dev deploy/dev/springapp
podman save --format docker-archive localhost/logdemo:dev |
    podman exec -i logagent-control-plane ctr -n k8s.io images import -
kubectl apply -f deploy/dev/springapp/logdemo.yaml
kubectl apply -f deploy/dev/agent.yaml           # the agent, at log_level debug
kubectl apply -f deploy/dev/prometheus.yaml
scripts/devpod.sh run scripts/springboot-check.sh
```

`springboot-check.sh` checks what comes back out of Loki: the logs arrived with their labels,
reading began at byte zero, and a Java stack trace arrives as one event. That event is attached to
the line that reported it, `Caused by:` and all.

```sh
kubectl -n monitoring port-forward svc/prometheus 9090:9090   # http://localhost:9090/targets
kubectl -n logagent-dev logs -f ds/logagent                   # the debug narration
```

`loki-check.sh` proves the protobuf field numbers, the snappy framing and the label syntax by
reading the logs back out of Loki. `tls-check.sh` proves the handshake against the apiserver. It
also proves that a certificate which should *not* verify is refused: a TLS client that cannot fail
is not a TLS client.

`scripts/repro.sh` runs one agent against a synthetic tree and prints its log. Use it to see why a
scenario fails.

### Istio access logs in logfmt

The optional dev mesh uses the minimal Istio profile. Only the `logdemo` pod template opts in
to injection. Its Telemetry resource selects a stdout provider for inbound access logs. The
inbound filter escapes quotes and backslashes in a copy of the request fields for logfmt.
The application still receives the original headers. This setup was tested with Istio 1.32.2.

With the Spring application and agent running as above, make sure the `logdemo` image is
available on the workers. Use the dev cluster context for both `kubectl` and `istioctl`.

```sh
istioctl install -f deploy/dev/istio.yaml
kubectl apply -f deploy/dev/springapp/telemetry.yaml
kubectl apply -f deploy/dev/springapp/logdemo.yaml
kubectl -n demo rollout restart deployment/logdemo
kubectl -n demo rollout status deployment/logdemo
scripts/devpod.sh run python3 scripts/istio-check.py
```

The restart injects the proxy into an existing deployment. The check sends three requests from
the builder and verifies separate 200, 404 and 500 entries in Loki, including their paths,
severities, request IDs and a user agent with embedded quotes. In Grafana Explore, query
`{app="logdemo",container="istio-proxy",response_code=~".+"}`.

The [dev agent manifest](../deploy/dev/agent.yaml) defines the parser in the `logagent`
ConfigMap in `logagent-dev`. Inside `data.config.yaml`, the `parse.text.rules` and
`parse.multiline.rules` selectors choose the `istio_proxy` programs only for `istio-proxy`.
Both programs use the `istio_access` pattern in `parse.library`. Each complete logfmt request
is a separate event. The agent keeps the CRI timestamp and lifts all 24 provider fields,
including `start_time`. An explicit level takes precedence over the HTTP status.

The [format rules](format.md) include `builtin.istio` for other lines, including startup
diagnostics, Go logs and bracketed Envoy access logs. The [join rules](join.md#extend-a-preset)
include `builtin.auto` twice. Under `select` it detects the stream's format. Under `rules`
it handles lines that missed the access rule, such as a stack trace following a diagnostic.

## Loading the agents

`deploy/dev/loadgen` calls the Spring Boot application, which logs each call. That load is
realistic but expensive: an application spends far more on a request than on its log line. To see
what the agents do with many lines and little else on their nodes, use `deploy/dev/loggen`. It is
a small program that writes the same lines at a given rate, plus a Deployment that runs it from
the working tree, like the agents.

```sh
scripts/devpod.sh run make                             # build/loggen, beside the agent
kubectl apply -f deploy/dev/loggen/loggen.yaml         # no replicas: nothing is written yet
kubectl -n demo scale deploy/loggen --replicas=5       # a pod a node, 1000 lines a second each
kubectl -n demo set env deploy/loggen RATE=20000       # lines a second, each pod
kubectl -n demo set env deploy/loggen FORMAT=json LINE_BYTES=1024
kubectl -n demo scale deploy/loggen --replicas=0       # quiet again
```

`FORMAT` is `spring`, `json` or `logfmt`. Every line ends in its number, `seq`, counted from 1 by
each pod, so you can compare what arrived with what was written. Once a minute, each pod writes how
many lines it wrote and the processor time that took. `loggen.yaml` shows how to put every replica
on one node, and `loggen.c` lists the other settings.

## A new metric

Register a metric where it is counted, with `metrics_define` and the help text a scrape shows for
it. Three things must then agree with the source, and one script checks them:

```sh
scripts/metrics-doc.py            # writes docs/metrics.md from the registrations
scripts/metrics-doc.py --check    # what the Lint workflow and tools/perf/lint.sh run
```

`--check` fails when:

- `docs/metrics.md` differs from what the source says;
- a counter's name does not end in `_total`, or another name does;
- a name is registered with more than one type, help text or set of labels;
- a metric is on no panel of the dashboards under `charts/logagent/files/dashboards`;
- a dashboard, the alert rules or the documentation name a metric, label or label value that the
  source does not have (a name followed by `*` must start one);
- a counter is read without `rate()` or `increase()`, or a gauge with one;
- a query groups, joins or names a legend by a label that its series do not have;
- a query does not filter by the dashboard's Node variable (the control plane's own families,
  which are not per node, excepted);
- a sum of `logagent_sink_dropped_total` over its reasons includes `shutdown`, whose records are
  read again at the next start;
- two panels with the same title in two dashboards use different queries;
- a counter that the agent counts before the first scrape is read through `rate()`;
- a loss series that appears with its first count is summed without its starting value;
- a total over the time range is drawn as a line, or not queried at the end of the range;
- a panel filters some of its lines by Level, App or Container, but not all;
- a word in *emphasis* in a panel description names no panel, row, variable or line;
- a panel that draws several lines hides its legend;
- the families no longer fit the registry (`METRICS_MAX_FAMILIES` in `src/metrics.c`).

`sh tools/perf/rules-test.sh` has promtool
parse every dashboard query. `tools/perf/live/dashboard-live.py` runs them against the development
cluster's Prometheus.

## Layout

```
src/          loop, util, log, metrics, server      the runtime
              watcher, tailer, cri, source          reading files into entries
              multiline, parse, json, text, redact  turning entries into records
              yaml, config, route, expr             deciding what happens to them
              pipeline, record, queue, sink         getting them out again
              conn, http, h2, grpc, proto, snappy   the wire
              gcemeta, cacerts                      who we are, and who we trust
              k8s, podcache                         pod labels, from a watch
              cpserver, cpclient, cpstore           the control plane's fan-out
              lcstore                               LogConfig resources, compiled
              sink_stdout, sink_loki, sink_gcp,     the destinations
              sink_es, eswire, httplog,
              sink_otlp, otlpwire, deflate, lz4
              checkpoint, memstat, cpustat, phase   remembering, and accounting
              sandbox                               Landlock and seccomp
third_party/  mbedtls/ with logagent's two configuration headers, nghttp2/
tests/        unit/         one suite per module
              integration/  the real binary against real files, plus stub servers
              fuzz/         the parsers under a fuzzer, with a regression corpus
              cbmc/         bounded proofs of a few functions, for every input up to a size
docs/         config.md, design.md, development.md, repository-setup.md, and
              metrics.md, which scripts/metrics-doc.py writes from the source
deploy/       dev/          the kind cluster, the builder and its toolchain image, the
                            agent and control plane, Loki, Elasticsearch, Prometheus,
                            Grafana, an OTel collector, and workloads to read the logs of
              gke/          the DaemonSet on a real cluster, and its monitoring
scripts/      devpod.sh, the end-to-end checks (*-check.sh), the drills (*drill.sh),
              repro.sh, soak.sh and helpers
tools/perf/   benches, callgrind helpers, drills and profiling, see its README
```

`make` and `make static` build the project's own sources without warnings under the Makefile's
`WARNINGS`: `-Wall -Wextra -Wconversion` and more. `make analyze` keeps them clean under GCC's
analyzer, clang's analyzer, clang-tidy and cppcheck. The vendored mbedTLS builds with its own,
gentler set. Turning a third-party library's style choices into build errors would mean patching
it at every upgrade.

The editor may report every system header as missing. The code is Linux-only (`epoll`, `inotify`,
`signalfd`), so `.clangd` suppresses diagnostics when the editor host has no Linux headers. The
compilers are the authority.
