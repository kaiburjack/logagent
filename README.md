# logagent

A lightweight, Kubernetes-native log agent in C. It runs as a DaemonSet on GKE, tails the
container log files the kubelet writes, and ships them to Grafana Loki, Elasticsearch,
Google Cloud Logging and/or anything that speaks OpenTelemetry.

It exists because the usual agents bring a runtime, a plugin system and a dependency tree far
larger than the job needs. logagent is one statically linked binary — **1.3 MB**, of which
450 KB is the vendored TLS library — with no libc on the host and nothing to CVE-scan but
itself. It is
designed to hold ~32 MB RSS while moving ~10 MB/s per node.

## Status

| Milestone | | |
|---|---|---|
| M0 | event loop, metrics, health endpoints, signals | ✅ done |
| M1 | discovery, tailing, CRI parsing, checkpoints, stdout sink | ✅ done |
| M2 | YAML config, routing, filters, multiline, JSON lifting, reload | ✅ done |
| M3 | non-blocking TLS, HTTP client, Loki sink (protobuf + snappy) | ✅ done |
| M4 | Cloud Logging sink, Workload Identity | ✅ done |
| M5 | pod labels/annotations from the apiserver, or from a control plane | ✅ done |
| M5.1 | control-plane web interface: routing overrides pushed to the fleet | ✅ done |
| M6 | image, manifests, soak and perf against the budget | |
| M7 | Elasticsearch sink: ECS documents, `_bulk`, per-document settling | ✅ done |
| M8 | OTLP sink: resource grouping, both transports, gzip | ✅ done |

What works end to end today: the agent discovers every container log file under
`/var/log/pods`, applies include/exclude filters, tails what is left, parses the CRI format,
reassembles partial lines, joins multiline events, lifts structure out of JSON payloads, routes
each record by an ordered rule list, enriches it with the pod's labels from an apiserver watch,
batches it into a Loki push (protobuf, snappy, over HTTP or TLS), an Elasticsearch `_bulk` (ECS
field names, one verdict per document) or a Cloud Logging write (JSON, TLS, Workload Identity) or
writes it as NDJSON, retries what fails, and resumes exactly where it left off across restarts — reloading its configuration on SIGHUP or a ConfigMap change without
dropping a position.

See [docs/config.md](docs/config.md) for the configuration reference.

## Design

One process, one thread, one `epoll` loop. inotify, timers, signals, the metrics listener and
every sink socket hang off it.

Regular files are the exception: a file with unread bytes is *always* readable, so tailing
cannot be driven by readiness without spinning. The tailer is instead a **work function** the
loop calls once per iteration with a byte budget; it reads round-robin across files and says
whether more is pending. One chatty container cannot starve the others, or the sockets.

```
watcher ──> tailer ──> pipeline ──> queue ──> sink_loki ──> http ──> conn ──> TLS
  │           │           │            │        │                        ↑
  │           │           │            │        ├─ group by stream labels │
  │           │           │            │        ├─ protobuf, then snappy  │
  │           │           │            │        └─ retry until acknowledged
  │           │           │            ├──────> sink_es   ──> http ───────┤
  │           │           │            │          │                       │
  │           │           │            │          ├─ ECS fields, NDJSON   │
  │           │           │            │          └─ settle each document │
  │           │           │            ├──────> sink_gcp  ──> http ───────┤
  │           │           │            │          │                       │
  │           │           │            │          ├─ one JSON entry each  │
  │           │           │            │          └─ gcemeta: oauth token │
  │           │           │            └──────> sink_otlp ──> http ───────┘
  │           │           │                       │           or grpc
  │           │           │                       ├─ group by resource
  │           │           │                       ├─ protobuf, then gzip
  │           │           │                       └─ semconv attribute names
  │           │           ├─ parse    JSON → timestamp, severity, fields
  │           │           └─ route    ordered rules, first match wins
  │           ├─ cri      CRI P/F tags → one entry per application write
  │           └─ multiline           → one entry per logical event
  └─ filter   include/exclude, before a descriptor is ever opened
```

Five things are worth understanding before changing anything:

**Files are identified by (device, inode), never by path.** A path is reused by every rotation;
an inode is not. When the kubelet renames `0.log` aside and creates a new one, the old inode
keeps draining through the fd we already hold — even after it is unlinked — while the new inode
becomes a separate source. Rotated names (`0.log.20260821-120000`, `*.gz`) are never opened by
name.

**At-least-once is enforced by an in-flight ring per file.** Records leave a file in increasing
offset order but are acknowledged out of order, because one record can go to two sinks that
drain at different speeds. Each record takes a ring slot; the *safe offset* — the only thing
ever written to the position file — is the end of the longest fully acknowledged prefix. A
restart replays from the last byte every sink confirmed: it can duplicate, it cannot lose.

**Backpressure is a refusal, not a buffer.** When a sink queue or the in-flight ring is full,
the pipeline refuses the record; the tailer stops mid-file and leaves the read offset alone.
The kubelet's own log files become the buffer, which is the one buffer on the node that is
already sized, already rotated, and not our memory.

**Lines held in a multiline group are safe.** They are consumed from the file before being
emitted, which looks like a hole in the rule above — it is not. A group's bytes always sit
*after* the end offset of every record that has been acknowledged, so the safe offset can never
advance past them. A crash re-reads the group from its first line.

**The network never blocks, and never buffers without a bound.** A sink hands its batch to a
non-blocking connection and is told "not now" until epoll says otherwise; a TLS handshake that
needs to read in the middle of a write suspends itself rather than spinning. Failed batches are
retried indefinitely with backoff, which is only safe *because* of the rule above: the queue
fills, the pipeline refuses, the tailer stops, and the data waits on disk rather than in memory.
The one call that can still block the loop is `getaddrinfo`, so answers are cached for a minute,
failures for ten seconds -- a resolver that is down is the lookup that blocks longest, and a sink
reconnecting on its backoff must not pay it on every attempt -- and `logagent_dns_block_ms_total`
measures exactly what it costs.

**Enrichment is an enhancement, never a dependency.** Pod labels come from a LIST and then a
WATCH against the apiserver — one connection per node, not a poll per pod — or, on a cluster
where one watcher per node is one too many, from a control plane that watches the whole cluster
once and streams each node its own slice. It is the same binary in both roles, and the agent
cannot tell the two apart: they fill the same cache and answer the same four questions. When
either is unavailable the records still ship, carrying what the file's path said; nothing waits
and nothing is buffered on its behalf. The one place that does wait is a *filter* that asks about a label,
because "do not collect this pod" and "we cannot tell yet" are different answers and only one of
them is safe to guess.

**A change can be made without a rollout, and cannot be made quietly.** The control plane serves
a page that pushes routing *overrides* — rules every agent evaluates before its own table — so
that stopping a flood or diverting one workload's logs is a click rather than a pull request and
a rollout across every node. Three properties keep that from being a foot-gun: an override is
looked up first and falls *through* to the ConfigMap when nothing matches, so it can only
redirect what it names; no rule may match everything, because such a rule would shadow the
configured table entirely; and a document an agent cannot apply leaves the rules it is already
running alone rather than dropping them. It is stored in a ConfigMap, which is what makes it
survive a rolling restart, keep both control-plane replicas agreeing without either talking to
the other, and remain readable with kubectl by somebody who cannot reach the page at all. The
page itself does not authenticate: reaching the port is authority to change what the cluster
collects, and the NetworkPolicy in front of it is the whole of the access control.

**Credentials are asked for, never assumed.** The Cloud Logging sink gets its access token from
the GCE metadata server and refreshes it at 80% of its lifetime — driven by its own timer, so an
idle node does not wake up an hour later with expired credentials. While there is no token it
holds its records instead of dropping them: a cluster where Workload Identity is not set up yet
backs up, and says so, rather than losing data quietly. Every entry carries an `insertId` built
from the node, the file's inode and the record's byte offset, so a record replayed after a
restart is deduplicated by the server rather than billed twice.

**"I don't know yet" is a real answer.** A filter that asks about a pod label cannot be
evaluated before the apiserver watch has seen that pod. Rather than guess, the watcher defers
the file and records the offset it *would* have started from, so waiting costs nothing: the
file still begins in the right place whenever the answer arrives. Routing makes the opposite
choice and never waits — see [docs/config.md](docs/config.md#metadata-that-is-not-known-yet).

## Building

The tree is C2y, and every compiler that reads it is built from source at a pinned commit by
`deploy/dev/toolchain/Containerfile`: LLVM's main clang builds and tests it, analyses it and
cross-compiles the release binaries; GCC's master runs its analyzer over it; cppcheck's main
reads it. That image is the development builder and the build stage of both `Containerfile`s,
so there is no other floor to keep in step; moving the pins is how the floor moves.

Mbed TLS is vendored in `third_party/` and built at C11, the standard upstream writes against:
the TLS and X.509 library, and under `tf-psa-crypto/` the cryptography library it sits on. The
Makefile builds both from `third_party/logagent_mbedtls_config.h` and
`third_party/logagent_crypto_config.h` — each written as a diff against upstream's own
defaults, so upgrading means replacing the tree and nothing else, which
`scripts/vendor-mbedtls.sh` does from a release tarball.

```sh
make                 # build/logagent
make test            # unit tests
make itest           # integration tests: the real binary against a synthetic pod tree
make ASAN=1 test     # AddressSanitizer + UBSan
make static          # stripped static musl binaries for amd64 and arm64, cross-compiled
make TLS=0           # no TLS: 830 KB, and https:// urls are refused rather than downgraded
```

`make static` cross-compiles both architectures with the toolchain image's clang against each
target's Alpine sysroot, so it runs where that image runs: `scripts/devpod.sh run make static`
in the development builder, or `podman build` with `Containerfile`, which does the same and
puts the result in an empty image.

### Developing without a Linux machine

This is Linux-only code, which is inconvenient when the workstation is not. `scripts/devpod.sh`
stands up a single-node [kind](https://kind.sigs.k8s.io) cluster — on Docker or podman — with a
builder pod and a disposable Loki in it, and compiles there:

```sh
scripts/devpod.sh up             # cluster + builder + Loki, idempotent
scripts/devpod.sh run make test
scripts/devpod.sh check          # unit, integration, smoke, loki/es/otel/tls-check
scripts/devpod.sh down
```

The checkout is bind-mounted the whole way down — workstation, VM, kind node, pod — so there is
no copy step and `build/` lands in the working tree as if it had been built natively.

Two of those checks need a real server rather than a stub, because what they test is exactly
what a stub would get wrong in the same way the agent does:

```sh
scripts/devpod.sh run scripts/loki-check.sh   # push, then query it back
scripts/devpod.sh run scripts/tls-check.sh    # verify, fail to verify, and skip verification
```

### Against a real application

The checks above use logs this project wrote, which is a good way to keep believing your own
assumptions. `deploy/dev/` also holds a stock Spring Boot application — generated by Spring
Initializr, with no logging configuration at all — the agent as a DaemonSet reading the
kubelet's own files, and a Prometheus that discovers it by annotation:

```sh
podman build -t localhost/logdemo:dev deploy/dev/springapp
podman save --format docker-archive localhost/logdemo:dev |
    podman exec -i logagent-control-plane ctr -n k8s.io images import -
kubectl apply -f deploy/dev/springapp/logdemo.yaml
kubectl apply -f deploy/dev/agent.yaml           # the agent, at log_level debug
kubectl apply -f deploy/dev/prometheus.yaml
scripts/devpod.sh run scripts/springboot-check.sh
```

`springboot-check.sh` asserts on what comes back out of Loki: that the logs arrived with their
labels, that reading began at byte zero, and that a Java stack trace arrives as the single event
it is — attached to the line that reported it, `Caused by:` and all. That last assertion is
there because the first run of this exercise found the opposite.

```sh
kubectl -n monitoring port-forward svc/prometheus 9090:9090   # http://localhost:9090/targets
kubectl -n logagent-dev logs -f ds/logagent                   # the debug narration
```

`loki-check.sh` proves the protobuf field numbers, the snappy framing and the label syntax by
reading the logs back out of Loki. `tls-check.sh` proves the handshake against the apiserver —
including that a certificate which should *not* verify is refused, since a TLS client that
cannot fail is not a TLS client.

`scripts/repro.sh` runs one agent against a synthetic tree and prints its log, for when a
scenario fails and you want to see why.

## Running

```sh
build/logagent -c /etc/logagent/config.yaml
build/logagent -t -c ./config.yaml          # check the configuration and exit
```

Every setting has a working default, so the agent runs with no configuration file at all.
Flags override the file and survive reloads: `-d` pods directory, `-p` position file, `-o`
output file, `-b end|beginning`, `-a` listen address, `-l` log level. `GET /metrics`
(Prometheus), `/healthz` and `/readyz` are served on the telemetry address.

## Layout

```
src/     loop, util, log, metrics, server      the runtime
         watcher, tailer, cri, source          reading files into entries
         multiline, parse, json, text, redact  turning entries into records
         yaml, config, route, expr             deciding what happens to them
         pipeline, record, queue, sink         getting them out again
         conn, http, h2, grpc, proto, snappy   the wire
         gcemeta, cacerts                      who we are, and who we trust
         k8s, podcache                         pod labels, from a watch
         cpserver, cpclient, cpstore           the control plane's fan-out
         lcstore                               LogConfig resources, compiled
         cpui                                  the web interface
         sink_stdout, sink_loki, sink_gcp,     the destinations
         sink_es, eswire, httplog,
         sink_otlp, otlpwire, deflate
         checkpoint, memstat, cpustat, phase   remembering, and accounting
third_party/ mbedtls/ + logagent_mbedtls_config.h
tests/   unit/        parsers, ring, queue, config, routing, protobuf, snappy
         integration/ the real binary against real files, plus a stub server
         fuzz/        the parsers under a fuzzer, with a regression corpus
docs/    config.md
deploy/  dev/  kind.yaml, builder.yaml, loki.yaml, elasticsearch.yaml
               otelcol.yaml
               kibana.yaml + kibana-dashboards.ndjson, prometheus.yaml
               agent.yaml
               controlplane.yaml + controlplane-networkpolicy.yaml (not applied)
               crds.yaml, logconfig-examples.yaml
               grafana.yaml + dashboards/, metrics-server.yaml, istio.yaml
               probes.yaml, chaos-mesh.yaml + chaos/    fault injection
               nginx.yaml, haproxy.yaml, traefik.yaml, varnish.yaml
               springapp/, springnoise/, nodeapp/, nextapp/, loadgen/
                                                   workloads to read the logs of
         gke/  agent.yaml                          the DaemonSet on a real cluster
               demo.yaml, istio.yaml, prometheus.yaml, grafana.yaml
scripts/ devpod.sh, repro.sh, mkcacerts.sh, soak.sh
         loki-check.sh, es-check.sh, otel-check.sh, tls-check.sh
         springboot-check.sh, gcp-stub.py
         kibana-load.sh, grafana-lan.sh, gcp-token.sh
         memdrill.sh, allocdrill.sh, leakdrill.sh, churndrill.sh
```

`make` and `make static` build our own sources warning-free under `-Wall -Wextra` and a further
six warning flags. The vendored mbedTLS is built with its own, gentler set: turning a
third-party library's style choices into build errors just means patching it on every upgrade.

The editor may report every system header as missing: this is Linux-only code (`epoll`,
`inotify`, `signalfd`), so `.clangd` suppresses diagnostics when the editor host has no Linux
headers. The compilers are the authority.

## License

MIT.
