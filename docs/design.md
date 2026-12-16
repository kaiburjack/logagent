# Design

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

A few things are worth understanding before changing anything:

**Files are identified by (device, inode), never by path.** A path is reused by every rotation;
an inode is not. When the kubelet renames `0.log` aside and creates a new one, the old inode
keeps draining through the fd we already hold — even after it is unlinked — while the new inode
becomes a separate source. Rotated names (`0.log.20260821-120000`, `*.gz`) are opened by name
only for what a position says they still owe: a rotation that was not read to its end when the
agent stopped, and the kubelet's compressed copy of one (`*.gz`), which it makes of the previous
rotation at each rotation before deleting the plain file. A copy that was read keeps a mark
among the positions while it is on the node, so a start can take a copy no entry names for what
it is: one written while the agent was down, read from its first byte. A copy is decompressed
into an unlinked file beside the positions and read from there.

**A container's files go out in the order they were written.** Over its life, a container
writes one `N.log` per instance and that instance's rotations, and a destination that keys
streams on the workload sees them all as one stream. A file is not read until the one its
container wrote before it has been read to its end and every record of it acknowledged. That way,
what an earlier instance still owed after an outage is not overtaken by the next instance's
first lines, which in Loki would leave the backlog refused as too far behind.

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
The one call that blocks is `getaddrinfo`, and it is made on a thread of its own: a connection
whose name is being looked up is connecting, against its connect timeout, while the loop goes on,
and every connection to one name waits on the one lookup. A node that comes up before the
cluster's DNS answers costs ten seconds a name, and on the loop that was ten seconds of nothing
read, nothing sent and no probe answered. Answers are cached for a minute, failures for ten
seconds -- a resolver that is down is the lookup that takes longest, and a sink reconnecting on
its backoff must not pay it on every attempt. Where the thread cannot run the lookup is made on
the loop, and `logagent_dns_block_ms_total` measures what that costs. An answer keeps every address it gives, and a connection goes
through them: one refused at an address goes straight on to the next, one that times out sends
the next attempt to the next, and the address last connected to is tried first. `localhost` is
`::1` and then `127.0.0.1` wherever IPv6 is configured, and a server bound to `0.0.0.0` refuses
the first.

A connection is kept between requests, and the agent is the side that ends it: one that has
carried nothing for a sink's `idle_timeout` -- 30 seconds unless set, and shorter when an
HTTP/1.1 server's `Keep-Alive` header says it keeps connections for less -- is closed by the
agent, an HTTP/2 session with a GOAWAY first. Servers and the load balancers in front of them
close idle connections on their own schedules, and a close of theirs can cross a request on the
wire; closing first, below the usual schedules, keeps that from happening. A request in flight
is quiet only while the server works on it, and TCP keepalive probes the connection from 30
seconds of quiet, 10 seconds apart, so that a NAT or a load balancer that forgets quiet
connections does not forget it, and one whose other end is gone is dropped within a minute. A
request that loses a kept connection before any of an answer anyway -- a server whose idle
timeout is shorter than the agent's and unannounced -- goes again at once on a new one, counted
as nothing; any other loss is the destination's, retried with backoff.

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
choice and never waits — see [config.md](config.md#metadata-that-is-not-known-yet).

**Once it runs, it can do only what it needs.** The agent applies Landlock and a seccomp filter
to itself after startup, when everything it opens up front is open and every listener is bound.
After that it can read the pods directory, write only beside its position file, re-read its
configuration, secrets and trust anchors, and nothing else. It cannot execute anything, start a
process or thread, bind or listen, or use a handful of kernel interfaces it has no use for. When
the agent starts opening something new at run time, the policy in `src/sandbox.c` has to grow
with it — see [config.md](config.md#sandbox).
