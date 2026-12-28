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

typedef enum {
    SINK_DROP_REJECTED,
    SINK_DROP_TOO_LARGE,
    SINK_DROP_LABELS_TOO_LONG,
    SINK_DROP_UNENCODABLE,
    SINK_DROP_UNWRITABLE,
    SINK_DROP_SHUTDOWN,
    SINK_DROP_REMOVED,
    SINK_DROP_REASONS
} sink_drop_reason;

typedef enum {
    SINK_ERR_RESOLVE,
    SINK_ERR_CONNECT,
    SINK_ERR_TLS,
    SINK_ERR_TIMEOUT,
    SINK_ERR_CONNECTION,
    SINK_ERR_AUTH,
    SINK_ERR_THROTTLED,
    SINK_ERR_SERVER,
    SINK_ERR_REJECTED,
    SINK_ERR_ANSWER,
    SINK_ERR_LOCAL,
    SINK_ERR_KINDS
} sink_error_kind;

typedef enum {
    SINK_WAIT_NOTHING,
    SINK_WAIT_BATCH,
    SINK_WAIT_REQUEST,
    SINK_WAIT_TOKEN,
    SINK_WAIT_FAILED
} sink_wait;
static constexpr unsigned SINK_WAITS = (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_KINDS;

sink_error_kind sink_error_of_net(net_failure where);
sink_error_kind sink_error_of_status(int http_status);
sink_error_kind sink_error_of_grpc(int code);

typedef struct {
    const char *type;
    bool (*tick)(sink *s, uint64_t now_ms);
    void (*put_down)(sink *s);
    void (*destroy)(sink *s);
    int (*local_fd)(const sink *s);
    bool (*quiet)(const sink *s);
    void (*flush)(sink *s);
    void (*hurry)(sink *s);
    void (*sample)(sink *s, uint64_t now_ms, uint32_t *records, uint64_t *bytes);
    void (*zero)(sink *s);
    bool (*retrying)(const sink *s);
    unsigned (*waits)(const sink *s);
    bool (*holds_aside)(const sink *s);
    void (*adopt)(sink *s, sink *first);
    bool (*oldest)(const sink *s, uint32_t *read_ms);
    bool (*check)(const sink *s, char *why, size_t why_len);
    uint64_t (*taken)(const sink *s);
} sink_vtable;

static constexpr uint64_t SINK_SLOW_MS[] = { 100, 1000, 10000 };

struct sink {
    const sink_vtable *vt;
    char               name[SINK_NAME_MAX];
    rqueue             q;

    struct {
        metric *submitted[LOG_SEV_FATAL + 1];
        metric *sent;
        metric *unverified;
        metric *dropped[SINK_DROP_REASONS];
        metric *errors[SINK_ERR_KINDS];
        metric *requests;
        metric *request_ms;
        metric *slow[_Countof(SINK_SLOW_MS)];
        metric *fields_cut;
        metric *split;
        metric *wait[SINK_WAITS];
        metric *full_ms;
        metric *queue_bytes;
        metric *queue_len;
        metric *delay;
    } m;

    bool     accepts_compact;
    bool     early;
    bool     resting;
    uint64_t resting_since_ms;

    struct {
        bool     said;
        uint64_t said_ms;
        uint32_t pushes;
        uint64_t records;
    } refused;

    uint64_t taken;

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

    struct {
        bool     out;
        uint64_t at_ms;
    } attempt;

    struct {
        sink *to;
        bool settle;
    } leaving;
};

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

static inline void sink_stirred(sink *s)
{
    s->resting = false;
}

bool sink_init(sink *s, const char *name, const sink_vtable *vt, uint32_t cap, uint64_t max_bytes);

bool sink_oldest(const sink *s, uint32_t *read_ms);

bool sink_check(const sink *s, char *why, size_t why_len);

LA_PRINTF(4, 5)
void sink_refused(sink *s, uint64_t now_ms, uint64_t records, const char *fmt, ...);

typedef struct {
    uint64_t bytes;
    uint64_t top;
    uint64_t refused_ms;
    uint64_t climbed_ms;
} sink_ceiling;

static constexpr uint64_t SINK_CEILING_CLIMB_MS = 5000;

void sink_ceiling_init(sink_ceiling *c, uint64_t top);
void sink_ceiling_refused(sink_ceiling *c, uint64_t was, uint64_t now_ms);
bool sink_ceiling_climb(sink_ceiling *c, uint64_t target, uint64_t now_ms);
bool sink_ceiling_taken(sink_ceiling *c, const char *sink_name, uint64_t now_ms);

typedef struct {
    buf        body;
    buf        packed;
    size_t     raw_len;
    buf_recent sent;
    buf_recent raw_recent;
} sink_wire;

static inline buf *sink_wire_out(sink_wire *w, sink_compression codec)
{
    return codec != SINK_COMPRESS_NONE ? &w->packed : &w->body;
}

void sink_wire_trim(sink_wire *w, sink_compression codec);

size_t sink_wire_free(sink_wire *w);

bool sink_submit(sink *s, record *r);

static inline bool sink_accepts(const sink *s)
{
    return !rqueue_full(&s->q);
}

static inline uint32_t sink_room(const sink *s)
{
    return rqueue_room(&s->q);
}

bool sink_tick(sink *s, uint64_t now_ms);

void sink_dropped(sink *s, sink_drop_reason why, uint64_t n);

void sink_failed(sink *s, sink_error_kind kind);

uint64_t sink_attempt_started(sink *s);

void sink_attempt_unsent(sink *s);

void sink_attempt_done(sink *s, uint64_t now_ms);

void sink_request_flush(sink *s);

void sink_hurry(sink *s);

bool sink_quiet(const sink *s);

bool sink_retrying(const sink *s);
unsigned sink_waits(const sink *s);

static inline unsigned sink_wait_failed(const sink *s)
{
    return (unsigned)SINK_WAIT_FAILED + (unsigned)s->wait.failed;
}

static inline void sink_held_for(sink *s, sink_error_kind kind)
{
    s->wait.failed = kind;
}

bool sink_holds_aside(const sink *s);

void sink_count_sent(sink *s, uint64_t n);

uint64_t sink_taken(const sink *s);

int sink_local_fd(const sink *s);

void sink_destroy(sink *s);

void sink_put_down_all(sink *s);

uint32_t sink_pass_queue(sink *from, sink *to);

void sink_zero_gauges(sink *s);

void sink_put_down(sink *s, record *const *recs, uint32_t n, const char *where);

typedef struct {
    uint32_t records;
    uint64_t bytes;
    uint32_t waited_ms;
} sink_gauges;
void sink_gauges_add(sink *s, uint64_t now_ms, sink_gauges *g);
void sink_gauges_set(sink *s, const sink_gauges *g);

void sink_sample_name(sink *in_force, sink *const *retired, unsigned n, uint64_t now_ms);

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

typedef enum {
    NETSINK_IDLE = 0,
    NETSINK_INFLIGHT,
    NETSINK_BACKOFF,
} netsink_state;

typedef struct {
    const char *request;
    const char *items;
    const char *taken;
    const char *h2;
    uint64_t    backoff_max_ms;
    bool        jitter;
} netsink_kind;

typedef struct {
    sink                base;
    const netsink_kind *kind;
    evloop             *loop;
    struct http_client *http;
    struct grpc_client *grpc;
    loop_timer         *timer;
    netsink_state       state;

    record **recs;
    uint32_t rec_count;
    uint32_t batch_entries;
    uint64_t rec_bytes;
    uint64_t batch_bytes;
    uint64_t batch_timeout_ms;
    uint64_t first_added_ms;
    bool     flush_now;
    bool     auth_complained;
    bool     unverified_said;

    uint32_t attempt;
    bool     hurried;
    bool     pause_named;
    uint64_t sent_at;
    uint64_t next_try_ms;
    uint64_t batch_started_ms;
    metric  *m_retries;
} netsink;

typedef struct {
    char     host[256];
    char     path[512];
    uint16_t port;
    bool     tls;
} netsink_url;

bool netsink_parse_url(netsink_url *u, const char *name, const char *url, const char *expect,
                       const char *bare);

void netsink_init(netsink *ns, const netsink_kind *kind, evloop *l, const sink_config *sc);

bool netsink_open(netsink *ns, const sink_config *sc, const netsink_url *u,
                  uint32_t max_response, const char *ca_pem, bool grpc);

void netsink_free(netsink *ns);

static inline void netsink_arm(netsink *ns, uint64_t delay_ms)
{
    loop_timer_set(ns->loop, ns->timer, delay_ms);
}

uint64_t netsink_tick_transport(netsink *ns, uint64_t now_ms);

bool netsink_busy(netsink *ns, uint64_t now_ms);

static inline size_t netsink_batch_cost(const record *r)
{
    size_t bytes = record_footprint(r);
    if (record_compact_logfmt(r)) {
        size_t restored = sizeof(*r) + record_message_len(r);
        if (restored > bytes)
            bytes = restored;
    }
    return bytes + record_prefix_len(r);
}

void netsink_take(netsink *ns, uint64_t now_ms);

bool netsink_rested(netsink *ns, uint64_t now_ms, bool holding);
void netsink_returned(const netsink *ns, size_t bytes);

static inline bool netsink_full(const netsink *ns)
{
    return ns->rec_count >= ns->batch_entries || ns->rec_bytes >= ns->batch_bytes ||
           ns->flush_now || ns->base.early;
}

bool netsink_due(netsink *ns, uint64_t now_ms, bool full, uint64_t wake_ms);

static inline void netsink_begin(netsink *ns, uint64_t now_ms)
{
    ns->attempt          = 0;
    ns->batch_started_ms = now_ms;
    ns->flush_now        = false;
}

void netsink_sending(netsink *ns);

#ifdef LOGAGENT_HTTP_H
void netsink_post(netsink *ns, const char *path, const http_header *hdrs, size_t nh,
                  const char *body, size_t len, http_done_fn done);
bool netsink_mentions(const http_response *r, const char *needle, bool any_case);
const char *netsink_excerpt(const http_response *r, char *out, size_t cap);
char netsink_body_opens(const http_response *r);
bool netsink_web_page(netsink *ns, uint64_t now_ms, const http_response *r, uint32_t count);
void netsink_unverified(netsink *ns, const http_response *r, uint32_t count);
#endif
#ifdef LOGAGENT_GRPC_H
uint64_t netsink_named_pause(const grpc_response *r);
void netsink_call(netsink *ns, const char *method, const char *bearer, const char *msg,
                  size_t len, grpc_done_fn done);
#endif

void netsink_retry(netsink *ns, uint64_t now_ms, uint64_t retry_after_ms, const char *why,
                   uint32_t count);

void netsink_recovered(const netsink *ns, uint32_t count);

void netsink_carry(netsink *ns, uint32_t kept, uint32_t from, uint8_t *beside);

void netsink_recount(netsink *ns);

static inline void netsink_idle(netsink *ns)
{
    ns->state   = NETSINK_IDLE;
    ns->attempt = 0;
}

void     netsink_put_down(sink *s);
void     netsink_flush(sink *s);
void     netsink_hurry(sink *s);
bool     netsink_quiet(const sink *s);
bool     netsink_retrying(const sink *s);
unsigned netsink_waits(const sink *s);
bool     netsink_oldest(const sink *s, uint32_t *read_ms);

sink *sink_stdout_new(const char *name, const char *path, uint32_t cap, uint64_t max_bytes);

typedef sink *(*sink_lane_fn)(void *ud);
sink       *sink_lanes_new(const sink_config *sc, evloop *l, sink_lane_fn make, void *ud);
sink_config sink_lane_config(const sink_config *sc);

sink *sink_loki_new(const sink_config *sc, evloop *l, const char *node);

sink *sink_gcp_new(const sink_config *sc, evloop *l, const char *node);

sink *sink_es_new(const sink_config *sc, evloop *l, const char *node);

sink *sink_otlp_new(const sink_config *sc, evloop *l, const char *node);

#endif
