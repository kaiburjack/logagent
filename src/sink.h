/* sink.h -- the destination interface.
 *
 * Each sink owns a bounded queue and is driven by tick() from the event loop.
 * A tick never blocks, so a stalled destination holds up neither the other
 * sinks nor the tailer. */
#ifndef LOGAGENT_SINK_H
#define LOGAGENT_SINK_H

#include <stdint.h>

#include "config.h"
#include "conn.h"
#include "loop.h"
#include "metrics.h"
#include "queue.h"
#include "record.h"

static constexpr int SINK_NAME_MAX = 32;

typedef struct sink sink;

/* Why a record was discarded: the `reason` label of
 * logagent_sink_dropped_total, the same on every sink. */
typedef enum {
    /* Refused for good: a 4xx, a mapping conflict, a partial refusal. */
    SINK_DROP_REJECTED,
    /* Too large for any request (the destination's request or entry limit). */
    SINK_DROP_TOO_LARGE,
    /* A Loki stream label set past the cap; shorten labels or label_fields. */
    SINK_DROP_LABELS_TOO_LONG,
    /* The request body could not be built (memory, in practice). */
    SINK_DROP_UNENCODABLE,
    /* A local write or flush failed. */
    SINK_DROP_UNWRITABLE,
    /* Still queued at teardown. Not checkpointed: the next start reads them. */
    SINK_DROP_SHUTDOWN,
    /* Held by a sink a reload removed or replaced (without room for them),
     * whose destination took nothing for shutdown.drain_timeout; settled. */
    SINK_DROP_REMOVED,
    SINK_DROP_REASONS
} sink_drop_reason;

/* Why a send attempt failed: the `kind` label of logagent_sink_errors_total,
 * the same on every sink, HTTP and gRPC alike. The first five got no
 * response, the next four classify the response, the last two are neither. */
typedef enum {
    /* The name did not resolve, or not in time. */
    SINK_ERR_RESOLVE,
    /* No TCP connection: refused, unreachable, or not in time. */
    SINK_ERR_CONNECT,
    /* No TLS session: CA, certificate, protocol, or handshake timeout. */
    SINK_ERR_TLS,
    /* Connected, but no full response within the sink's `timeout`. */
    SINK_ERR_TIMEOUT,
    /* Connection lost before the full response: closed, reset, stream ended. */
    SINK_ERR_CONNECTION,
    /* 401, 403 or 407; UNAUTHENTICATED or PERMISSION_DENIED. */
    SINK_ERR_AUTH,
    /* 429; RESOURCE_EXHAUSTED. */
    SINK_ERR_THROTTLED,
    /* 5xx; UNAVAILABLE, INTERNAL, UNKNOWN, DEADLINE_EXCEEDED, ABORTED,
     * CANCELLED, DATA_LOSS. */
    SINK_ERR_SERVER,
    /* Any other non-success, and records refused within a success. */
    SINK_ERR_REJECTED,
    /* An unusable response: not the protocol, too long, or not matching. */
    SINK_ERR_ANSWER,
    /* Local: the request could not be built or started (memory, or a batch
     * past what the API takes at all), or a local file write failed. */
    SINK_ERR_LOCAL,
    SINK_ERR_KINDS
} sink_error_kind;

/* What a sink holding records waits for: the `cause` label of
 * logagent_sink_wait_ms_total, which counts every millisecond it holds any.
 * From SINK_WAIT_FAILED on, the causes are the sink_error_kind values in
 * order: a failed batch stays under its last failure's kind until taken. */
typedef enum {
    /* Holds nothing. Not counted. */
    SINK_WAIT_NOTHING,
    /* Queued or batched, not sent yet. */
    SINK_WAIT_BATCH,
    /* A first attempt, with no response yet. */
    SINK_WAIT_REQUEST,
    /* Credentials the sink fetches itself: Cloud Logging's access token. */
    SINK_WAIT_TOKEN,
    SINK_WAIT_FAILED
} sink_wait;
/* All causes: these, plus one per failure kind. */
static constexpr unsigned SINK_WAITS = (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_KINDS;

/* The kind for a network failure, an HTTP status, or a gRPC code. */
sink_error_kind sink_error_of_net(net_failure where);
sink_error_kind sink_error_of_status(int http_status);
sink_error_kind sink_error_of_grpc(int code);

typedef struct {
    const char *type;
    /* Returns true if there is more to do right now. */
    bool (*tick)(sink *s, uint64_t now_ms);
    /* Puts down (sink_put_down) what it holds besides its queue. Called before
     * the queue, which holds newer records, to keep read order. Optional. */
    void (*put_down)(sink *s);
    void (*destroy)(sink *s);
    /* The fd of a local file this sink writes to. Optional. */
    int (*local_fd)(const sink *s);
    /* Whether all it was given is delivered. Optional; the default (an empty
     * queue) suits only a sink that hands each record on before returning. */
    bool (*quiet)(const sink *s);
    /* Send what you have, now. Optional. See sink_request_flush(). */
    void (*flush)(sink *s);
    /* Called once a second when gauges are sampled: adds the records waiting
     * beyond the queue, and sets the sink's own gauges. Optional. */
    void (*sample)(sink *s, uint64_t now_ms, uint32_t *records, uint64_t *bytes);
    /* Zeroes what `sample` set, for a sink that is gone. Optional. */
    void (*zero)(sink *s);
    /* Whether the batch in hand failed and is being retried. Optional. */
    bool (*retrying)(const sink *s);
    /* What the records in hand wait for: a sink_wait, or sink_wait_failed().
     * Optional: a sink without it holds nothing between ticks. */
    unsigned (*waits)(const sink *s);
    /* Whether what is in hand is held for its own records' sake (refused for
     * them alone while others were taken), not the destination's. Optional. */
    bool (*holds_aside)(const sink *s);
    /* For a copy made after `first`: take over what they can share (a token,
     * a learned limit). `first` outlives `s`. Optional. */
    void (*adopt)(sink *s, sink *first);
    /* The oldest read_ms held outside the queue; false if none. Optional. */
    bool (*oldest)(const sink *s, uint32_t *read_ms);
    /* Checks invariants, naming the first broken one in `why`; tests and fuzz
     * targets call it after every step. Optional. */
    bool (*check)(const sink *s, char *why, size_t why_len);
    /* Records taken, for a sink whose own count is not all of it. Optional. */
    uint64_t (*taken)(const sink *s);
} sink_vtable;

/* Bounds of logagent_sink_slow_requests_total{over}: an average hides the one
 * slow request in a hundred, which holds a batch. */
static constexpr uint64_t SINK_SLOW_MS[] = { 100, 1000, 10000 };

struct sink {
    const sink_vtable *vt;
    char               name[SINK_NAME_MAX];
    rqueue             q;

    struct {
        /* Per level: only at submission does the sink know the severity. */
        metric *submitted[LOG_SEV_FATAL + 1];
        metric *sent;
        /* Of those, taken with a response not read in full (http.h). */
        metric *unverified;
        /* One series per reason, all resolved at init; see sink_dropped(). */
        metric *dropped[SINK_DROP_REASONS];
        /* One series per kind, all resolved at init; see sink_failed(). */
        metric *errors[SINK_ERR_KINDS];
        /* Ended attempts and their summed ms: see sink_attempt_done(). */
        metric *requests;
        metric *request_ms;
        /* And those over each of SINK_SLOW_MS. */
        metric *slow[_Countof(SINK_SLOW_MS)];
        /* Labels and fields cut or left out for the destination's limits. */
        metric *fields_cut;
        /* Too-large requests resent as smaller ones: see sink_ceiling. */
        metric *split;
        /* Time holding records, by cause, and time the queue was full. */
        metric *wait[SINK_WAITS];
        metric *full_ms;
        metric *queue_bytes;
        metric *queue_len;
        metric *delay;
    } m;

    /* Nothing to send, and since when: see sink_rest_left(). */
    bool     resting;
    uint64_t resting_since_ms;

    /* Refusals counted but not yet logged: see sink_refused(). */
    struct {
        bool     said;
        uint64_t said_ms;
        uint32_t pushes;
        uint64_t records;
    } refused;

    /* Records this sink object's destination took: see sink_taken(). */
    uint64_t taken;

    /* The cause and full-queue state at the last look, and when: the time to
     * the next look counts under them. `failed`: the last failure's kind.
     * `lane`: a lane whose parent counts for it (sink_lanes.c). `kin`: a sink
     * whose time another of its name counts; that one keeps the others' worst
     * cause and full state in `kin_on`/`kin_full` (sink_sample_name). */
    struct {
        unsigned        on;
        bool            full;
        bool            looked;
        bool            lane;
        bool            kin;
        unsigned        kin_on;
        bool            kin_full;
        uint64_t        at_ms;
        sink_error_kind failed;
    } wait;

    /* The request in flight, if any, and when it left. */
    struct {
        bool     out;
        uint64_t at_ms;
    } attempt;

    /* What becomes of records still held at teardown (sink_put_down()). Set
     * by whoever tears it down; zero abandons them, as a shutdown does. */
    struct {
        /* The sink that replaced this one; it takes what it has room for. */
        sink *to;
        /* Settle the rest as dropped (removed) instead of abandoning it: in a
         * running agent an abandoned record's position never moves again. */
        bool settle;
    } leaving;
};

/* A sink keeps room for its next batch (twice the last) so steady traffic
 * never reallocates. A tick with nothing to send calls this and frees those
 * buffers (half a megabyte or more) at zero. Returns the ms left until
 * SINK_REST_RELEASE_MS since the first idle tick, for the caller's timer. */
static constexpr uint64_t SINK_REST_RELEASE_MS = 5000;

static inline uint64_t sink_rest_left(sink *s, uint64_t now_ms)
{
    if (!s->resting) {
        s->resting          = true;
        s->resting_since_ms = now_ms;
    }
    uint64_t rested = now_ms - s->resting_since_ms;
    return rested >= SINK_REST_RELEASE_MS ? 0 : SINK_REST_RELEASE_MS - rested;
}

/* Called from a tick that holds records. */
static inline void sink_stirred(sink *s)
{
    s->resting = false;
}

bool sink_init(sink *s, const char *name, const sink_vtable *vt, uint32_t cap, uint64_t max_bytes);

/* The read_ms of the oldest unacknowledged record held: the queue head, or
 * older in a batch being sent. False when it holds none. */
bool sink_oldest(const sink *s, uint32_t *read_ms);

/* Runs the vtable's check; true, with `why` empty, when there is none. */
bool sink_check(const sink *s, char *why, size_t why_len);

/* Logs a permanent refusal of `records`: in full the first time and once a
 * minute, else counted (the count is logged with the next full line or by
 * sink_tick()). A refused backlog comes a batch at a time, many per second. */
LA_PRINTF(4, 5)
void sink_refused(sink *s, uint64_t now_ms, uint64_t records, const char *fmt, ...);

/* A request size limit, for when something on the way (a proxy, a gateway)
 * refuses large requests without naming its limit. A refusal lowers it to
 * half the refused request; requests taken double it back, once per
 * SINK_CEILING_CLIMB_MS, up to `top`. */
typedef struct {
    uint64_t bytes;      /* what requests are held to now */
    uint64_t top;        /* where it starts, and climbs back to */
    uint64_t refused_ms; /* when a request was last refused as too large */
    uint64_t climbed_ms; /* when it last doubled back */
} sink_ceiling;

/* Short enough that a burst of refusals costs minutes, long enough that an
 * unknown limit costs a refused request every few seconds, not every one. */
static constexpr uint64_t SINK_CEILING_CLIMB_MS = 5000;

void sink_ceiling_init(sink_ceiling *c, uint64_t top);
/* A request of `was` bytes was too large: lower to half of it, if lower. */
void sink_ceiling_refused(sink_ceiling *c, uint64_t was, uint64_t now_ms);
/* Doubles a lowered ceiling, up to `target`, if no request was refused as
 * too large and the ceiling did not climb in the last SINK_CEILING_CLIMB_MS.
 * Returns true if it climbed. */
bool sink_ceiling_climb(sink_ceiling *c, uint64_t target, uint64_t now_ms);
/* A request was taken: a lowered ceiling climbs back at its pace and logs it.
 * Returns whether it climbed. */
bool sink_ceiling_taken(sink_ceiling *c, const char *sink_name, uint64_t now_ms);

/* The buffers a request goes out from. The request is written uncompressed
 * into body, or compressed into packed. raw_len is its uncompressed length.
 * sent and raw_recent hold the wire length and raw_len of the last requests.
 * The transport borrows the buffer while the request is in flight. */
typedef struct {
    buf        body;
    buf        packed;
    size_t     raw_len;
    buf_recent sent;
    buf_recent raw_recent;
} sink_wire;

/* Returns the buffer a request goes out from: packed when `codec`
 * compresses, body when it does not. */
static inline buf *sink_wire_out(sink_wire *w, sink_compression codec)
{
    return codec != SINK_COMPRESS_NONE ? &w->packed : &w->body;
}

/* Empties both buffers after a request was delivered and returns memory from
 * the buffer it went out from. That buffer keeps twice the most that the last
 * four requests needed (buf_recent), because a buffer grows by doubling to the
 * first power of two that holds what it is asked for. A compressed request
 * also asks for the room its stream needs past the output (gzip_stream_slack,
 * lz4_stream_slack). Without that slack the buffer is freed after every
 * request and made again for the next. A large batch, such as a backlog after
 * an outage, is forgotten a few requests later instead of pinning its memory.
 * Call this only once the transport has given the buffer back, never on a
 * retry path, because a retry sends the buffer again. */
void sink_wire_trim(sink_wire *w, sink_compression codec);

/* Frees both buffers and returns the capacity they held, in bytes. */
size_t sink_wire_free(sink_wire *w);

/* Transfers the caller's reference into the sink's queue. Returns false when
 * the queue is full, leaving the caller's reference untouched. */
bool sink_submit(sink *s, record *r);

/* Whether a submit would succeed. The pipeline asks every sink first, so no
 * sink takes a record another refuses (the retry would duplicate it). */
static inline bool sink_accepts(const sink *s)
{
    return !rqueue_full(&s->q);
}

/* How many more records this sink would take right now. */
static inline uint32_t sink_room(const sink *s)
{
    return rqueue_room(&s->q);
}

bool sink_tick(sink *s, uint64_t now_ms);

/* Counts n records dropped for `why`: the only way a drop is counted. */
void sink_dropped(sink *s, sink_drop_reason why, uint64_t n);

/* Counts one failed attempt of `kind`: the only way a failure is counted. */
void sink_failed(sink *s, sink_error_kind kind);

/* A request goes to the transport. Returns the clock time that starts its
 * timer: the tick's now_ms would include this turn's reading and encoding. */
uint64_t sink_attempt_started(sink *s);

/* The transport did not take it: nothing is in flight. */
void sink_attempt_unsent(sink *s);

/* The request in flight ended at `now_ms`, with or without a response:
 * counted in logagent_sink_requests_total and _request_ms_total, whose rate
 * ratio is the latency. Does nothing with no request in flight. */
void sink_attempt_done(sink *s, uint64_t now_ms);

/* Tells a batching sink to stop waiting for its batch to fill. The pipeline
 * calls it when it refuses a record: nothing more comes until this sink
 * drains, so waiting for batch_timeout would be idle time. */
void sink_request_flush(sink *s);

/* Whether nothing is left in hand. The shutdown drain waits on this: a posted
 * batch is unacknowledged, and abandoning it would replay it. */
bool sink_quiet(const sink *s);

/* Whether the batch in hand failed at least once and awaits or is in a retry.
 * A sink holding several batches checks it before committing another. */
bool sink_retrying(const sink *s);
/* SINK_WAIT_NOTHING when no record is held, else what the records in hand
 * wait for, else SINK_WAIT_BATCH for queued ones. */
unsigned sink_waits(const sink *s);

/* For a sink's `waits`: its batch failed and is to go again. */
static inline unsigned sink_wait_failed(const sink *s)
{
    return (unsigned)SINK_WAIT_FAILED + (unsigned)s->wait.failed;
}

/* For records resent without a failed attempt (a response that took only
 * some): sets the kind they wait under, as sink_failed() does. */
static inline void sink_held_for(sink *s, sink_error_kind kind)
{
    s->wait.failed = kind;
}

/* Records held aside (vtable) do not mean the destination refuses batches,
 * whatever sink_retrying() says: sink_lanes.c treats such a lane as quiet. */
bool sink_holds_aside(const sink *s);

/* n records the destination took, for logagent_sink_sent_total and `taken`. */
void sink_count_sent(sink *s, uint64_t n);

/* Records taken since this sink object was made, its lanes' included. If it
 * moved, the destination is taking records, whatever the batch in hand says. */
uint64_t sink_taken(const sink *s);

/* The local file this sink writes to, or -1, so the watcher never tails the
 * agent's own output (an unbounded feedback loop). */
int sink_local_fd(const sink *s);

/* Tears the sink down. What it still holds (in hand, then queued) goes to its
 * replacement while that has room, else is settled as removed if
 * leaving.settle is set, else abandoned so the next start reads it again. */
void sink_destroy(sink *s);

/* What sink_destroy does with what the sink holds, without tearing it down:
 * a sink made of others puts theirs down before its own queue. */
void sink_put_down_all(sink *s);

/* Moves `from`'s queue into `to`'s, oldest first, while `to` has room: a
 * reloaded sink hands on what it had not started. Returns how many moved. */
uint32_t sink_pass_queue(sink *from, sink *to);

/* Zeroes the queue, delay and kind-specific gauges of a sink that is gone,
 * whose series remain until swept. */
void sink_zero_gauges(sink *s);

/* What sink_destroy does with the queue, for `n` records held outside it; for
 * a put_down. `where` ("in flight", "set aside") is for the log line. */
void sink_put_down(sink *s, record *const *recs, uint32_t n, const char *where);

/* What the queue and delay gauges show: records held, queued and in hand, and
 * how long the oldest has waited. All sinks of one name (the active one and
 * retired ones still delivering) share its series: each adds its part, and
 * the sum is set. */
typedef struct {
    uint32_t records;
    uint64_t bytes;
    uint32_t waited_ms;
} sink_gauges;
void sink_gauges_add(sink *s, uint64_t now_ms, sink_gauges *g);
void sink_gauges_set(sink *s, const sink_gauges *g);

/* Adds and sets the gauges for every sink of one name: the active one, if
 * any, and those a reload retired. The series are set on the active sink, or
 * the first retired one if none is active. That sink also counts the name's
 * wait time once, under the worst cause among them. The others count none. */
void sink_sample_name(sink *in_force, sink *const *retired, unsigned n, uint64_t now_ms);

/* The file and stream that a sink's per-file memo was built for. A memo
 * holds for a record of the same source struct, inode, serial and stream. */
typedef struct {
    const source *src;
    ino_t         ino;
    uint32_t      serial;
    log_stream    stream;
} sink_memo;

static inline bool sink_memo_holds(const sink_memo *m, const record *r)
{
    return m->src == r->src && m->ino == r->src->ino && m->serial == r->src->serial &&
           m->stream == r->stream;
}

static inline void sink_memo_set(sink_memo *m, const record *r)
{
    *m = (sink_memo){ .src = r->src, .ino = r->src->ino, .serial = r->src->serial,
                      .stream = r->stream };
}

static inline const char *sink_or_empty(const char *s)
{
    return s ? s : "";
}

/* ------------------------------------------------------- network sinks --
 *
 * The shared core of the Loki, Elasticsearch, Cloud Logging and OTLP sinks.
 * Each of these sinks takes a batch from its queue and sends it in one
 * request at a time. The sink is idle, has a request in flight, or waits to
 * retry. The timer has no callback. It only sets a deadline for the event
 * loop, so that the loop wakes up for a batch timeout or a retry. The work
 * happens in tick().
 *
 * A batch that fails with a retryable error is kept and retried with
 * backoff, with no limit on attempts. While it waits, the queue fills, the
 * tailer stops reading, and the log files on the node act as the buffer.
 * Each network sink struct starts with a netsink. */
typedef enum {
    NETSINK_IDLE = 0, /* collecting records */
    NETSINK_INFLIGHT, /* a request is waiting for its response */
    NETSINK_BACKOFF,  /* the request failed and is retried after a wait */
} netsink_state;

/* The settings that differ between network sinks: log wording and backoff. */
typedef struct {
    const char *request; /* "push" in "could not start the push" */
    const char *items;   /* "record(s)" in "attempt 2 for 40 record(s) failed" */
    const char *taken;   /* "delivered" in "40 record(s) delivered" */
    const char *h2;      /* the protocol in "this build cannot speak gRPC" */
    uint64_t    backoff_max_ms;
    /* Moves each backoff by up to a quarter in either direction, so that
     * the agents in a cluster do not all retry at the same moment and
     * overload a destination that is just recovering. */
    bool        jitter;
} netsink_kind;

typedef struct {
    sink                base;
    const netsink_kind *kind;
    evloop             *loop;
    /* Exactly one of the two is set, for the life of the sink. */
    struct http_client *http;
    struct grpc_client *grpc;
    loop_timer         *timer;
    netsink_state       state;

    /* The batch. It holds one reference per record until the destination
     * accepts or refuses the record. Releasing the reference is what lets
     * the checkpoint move past the record. */
    record **recs;
    uint32_t rec_count;
    uint32_t batch_entries;
    uint64_t rec_bytes;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;
    uint64_t first_added_ms;
    /* Set when upstream is blocked on this sink. The batch is sent without
     * waiting for it to fill. */
    bool     flush_now;
    /* Set after the credential warning, so that it is logged once per
     * outage. */
    bool     auth_complained;

    uint32_t attempt;
    uint64_t sent_at; /* when the request in flight was sent */
    uint64_t next_try_ms;
    uint64_t batch_started_ms;
    metric  *m_retries;
} netsink;

/* A parsed destination url. */
typedef struct {
    char     host[256];
    char     path[512];
    uint16_t port;
    bool     tls;
} netsink_url;

/* Parses `url` for the sink `name`. On a bad url, logs an error that ends
 * with `expect` and returns false. If the url has no path and `bare` is not
 * nullptr, uses `bare` as the path. Also returns false for an https url when
 * this build has no TLS. */
bool netsink_parse_url(netsink_url *u, const char *name, const char *url, const char *expect,
                       const char *bare);

/* Sets the kind, the loop and the configured batch limits. The sink may
 * lower the limits afterwards. The sink allocates recs itself. */
void netsink_init(netsink *ns, const netsink_kind *kind, evloop *l, const sink_config *sc);

/* Creates the timer and the client for `u`: a gRPC client if `grpc` is
 * true, otherwise an HTTP client. Returns false if either cannot be made. */
bool netsink_open(netsink *ns, const sink_config *sc, const netsink_url *u,
                  uint32_t max_response, const char *ca_pem, bool grpc);

/* Frees what netsink_open made, and recs. */
void netsink_free(netsink *ns);

static inline void netsink_arm(netsink *ns, uint64_t delay_ms)
{
    loop_timer_set(ns->loop, ns->timer, delay_ms);
}

/* Runs the client's tick, which enforces its timeouts. Returns the delay
 * until the client next needs a tick, or UINT64_MAX if it does not say. */
uint64_t netsink_tick_transport(netsink *ns, uint64_t now_ms);

/* Runs the client's tick. If a request is in flight, or a retry is still
 * waiting, sets the timer and returns true: the tick has nothing else to
 * do. */
bool netsink_busy(netsink *ns, uint64_t now_ms);

/* Moves records from the queue into the batch, up to the batch limits. */
void netsink_take(netsink *ns, uint64_t now_ms);

/* Called when a tick finds no records. Clears flush_now, because the flush
 * has happened. If the sink is `holding` batch buffers, they are kept while
 * the sink is recently active (sink_rest_left), and the timer is set for
 * the end of that time. Returns true when the buffers should be freed now.
 * The sink then logs their size with netsink_returned and frees them. */
bool netsink_rested(netsink *ns, uint64_t now_ms, bool holding);
void netsink_returned(const netsink *ns, size_t bytes);

/* Whether the batch has reached its limits, or a flush was requested. */
static inline bool netsink_full(const netsink *ns)
{
    return ns->rec_count >= ns->batch_entries || ns->rec_bytes >= ns->batch_bytes ||
           ns->flush_now;
}

/* Returns true if the batch should be sent now: because `full` is true,
 * netsink_full is true, or the batch is batch_timeout_ms old. Otherwise
 * sets the timer for the timeout, or for `wake_ms` if that is sooner, and
 * returns false. */
bool netsink_due(netsink *ns, uint64_t now_ms, bool full, uint64_t wake_ms);

/* Starts the first attempt of a new batch. Clears flush_now here, and not
 * only when the queue is empty, because a busy sink's queue is never empty
 * at a tick. If flush_now stayed set, every batch would be sent with its
 * first record. */
static inline void netsink_begin(netsink *ns, uint64_t now_ms)
{
    ns->attempt          = 0;
    ns->batch_started_ms = now_ms;
    ns->flush_now        = false;
}

/* Marks a request as sent: sets the state, records the start time
 * (sink_attempt_started), and sets the timer to 1 s. The timer keeps the
 * tick running while the request is in flight, so that the client can time
 * out a server that never responds. */
void netsink_sending(netsink *ns);

/* Sends the request over HTTP or gRPC. If the client cannot start it, logs
 * a warning and calls `done` with a local failure. These are declared only
 * for a file that includes http.h or grpc.h before this header. main.c
 * includes this header and server.h, which defines a different
 * http_request. */
#ifdef LOGAGENT_HTTP_H
void netsink_post(netsink *ns, const char *path, const http_header *hdrs, size_t nh,
                  const char *body, size_t len, http_done_fn done);
/* Returns true if the response body contains `needle`. If `any_case` is
 * true, ASCII letters match in either case. */
bool netsink_mentions(const http_response *r, const char *needle, bool any_case);
#endif
#ifdef LOGAGENT_GRPC_H
void netsink_call(netsink *ns, const char *method, const char *bearer, const char *msg,
                  size_t len, grpc_done_fn done);
#endif

/* Schedules a retry after an attempt for `count` items failed with `why`.
 * Waits retry_after_ms from the server, or the backoff if that is 0. Logs a
 * warning on the first attempt and every tenth, and a debug line on the
 * others. */
void netsink_retry(netsink *ns, uint64_t now_ms, uint64_t retry_after_ms, const char *why,
                   uint32_t count);

/* Logs that `count` items were delivered, if it took more than one
 * attempt. */
void netsink_recovered(const netsink *ns, uint32_t count);

/* Moves recs[from, rec_count) down to follow the first `kept` records, and
 * sets rec_count. If `beside` is not nullptr, moves its byte for each record
 * the same way. The Elasticsearch and Cloud Logging sinks use this for the
 * records a request did not carry, which lead the next request. */
void netsink_carry(netsink *ns, uint32_t kept, uint32_t from, uint8_t *beside);

/* Sets rec_bytes to the footprint of the records in recs. */
void netsink_recount(netsink *ns);

/* Returns to idle after the batch in flight is finished. */
static inline void netsink_idle(netsink *ns)
{
    ns->state   = NETSINK_IDLE;
    ns->attempt = 0;
}

/* vtable entries for a sink whose whole batch is recs[0, rec_count). */
void     netsink_put_down(sink *s);
void     netsink_flush(sink *s);
bool     netsink_quiet(const sink *s);
bool     netsink_retrying(const sink *s);
unsigned netsink_waits(const sink *s);
bool     netsink_oldest(const sink *s, uint32_t *read_ms);

/* Concrete sinks. */
sink *sink_stdout_new(const char *name, const char *path, uint32_t cap, uint64_t max_bytes);

/* Up to sc->batches_in_flight copies of one sink behind one queue (see
 * sink_lanes.c). `make` builds one from sink_lane_config(); it may run days
 * and reloads later, so it must read the current configuration. */
typedef sink *(*sink_lane_fn)(void *ud);
sink       *sink_lanes_new(const sink_config *sc, evloop *l, sink_lane_fn make, void *ud);
sink_config sink_lane_config(const sink_config *sc);

/* node is the "node" stream label, normally $NODE_NAME from the Downward API;
 * empty or missing leaves the label out. */
sink *sink_loki_new(const sink_config *sc, evloop *l, const char *node);

/* node is part of every entry's insertId. Without it the metadata server's
 * instance name is used; without that the id is unique per file only. */
sink *sink_gcp_new(const sink_config *sc, evloop *l, const char *node);

/* node becomes host.name and kubernetes.node.name on every document, and
 * %{node} in the index template. Empty or missing leaves those fields out. */
sink *sink_es_new(const sink_config *sc, evloop *l, const char *node);

/* node becomes the k8s.node.name resource attribute on every record. Empty or
 * missing leaves it out. */
sink *sink_otlp_new(const sink_config *sc, evloop *l, const char *node);

#endif /* LOGAGENT_SINK_H */
