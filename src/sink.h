/* sink.h -- the destination interface.
 *
 * Every sink owns a bounded queue and is driven from the event loop by tick().
 * Sinks never block: a tick does as much as it can without waiting and says
 * whether it wants to run again immediately. That is what keeps one stalled
 * destination from holding up the other, and the tailer from being held up by
 * either.
 */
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

/* Why a record was discarded. Every drop a sink counts names one of these,
 * and the vocabulary is the same on every sink, so "what is being lost, and
 * why" is one query whatever the destination. The reason is the second label
 * on logagent_sink_dropped_total; the first is the sink. */
typedef enum {
    /* The destination said no, for good: a 4xx about the batch, a mapping
     * conflict, the refusals in a partial success. The log has its words. */
    SINK_DROP_REJECTED,
    /* A record, or a batch, that no request can carry: past Loki's
     * max_push_bytes, Elasticsearch's document ceiling, Cloud Logging's entry
     * ceiling, OTLP's record ceiling. */
    SINK_DROP_TOO_LARGE,
    /* A Loki stream label set past the cap; shorten labels or label_fields. */
    SINK_DROP_LABELS_TOO_LONG,
    /* The request body could not be built -- memory, in practice. */
    SINK_DROP_UNENCODABLE,
    /* A local write or flush failed. */
    SINK_DROP_UNWRITABLE,
    /* Still queued when the sink was torn down. Not acknowledged, so not
     * checkpointed: the next start reads these lines again. */
    SINK_DROP_SHUTDOWN,
    /* Held by a sink a reload removed, or replaced with one that had no room
     * for them, whose destination then took nothing for
     * shutdown.drain_timeout: settled undelivered, so that the files they
     * came from are not held up behind a sink that is gone. */
    SINK_DROP_REMOVED,
    SINK_DROP_REASONS
} sink_drop_reason;

/* Why a send attempt failed. Every failure a sink counts names one of these,
 * the same on every sink and over HTTP and gRPC alike, so that "why is
 * nothing getting through" is one query whatever the destination. The kind
 * is the second label on logagent_sink_errors_total; the first is the sink.
 *
 * The first five got no answer and say how far the attempt came. The next
 * four are the destination's answer, by what there is to do about it. The
 * last two are neither. */
typedef enum {
    /* The destination's name gave no address, or none in time. */
    SINK_ERR_RESOLVE,
    /* No TCP connection: refused, unreachable, not made in time. */
    SINK_ERR_CONNECT,
    /* No TLS session: no CA, a certificate refused, no protocol agreed, a
     * handshake not finished in time. */
    SINK_ERR_TLS,
    /* Connected, and no answer, or not all of one, within the sink's
     * `timeout`. */
    SINK_ERR_TIMEOUT,
    /* Connected, and the connection was lost before the answer was whole:
     * closed, reset, a stream the server ended. */
    SINK_ERR_CONNECTION,
    /* The credential: 401, 403 or 407; UNAUTHENTICATED or PERMISSION_DENIED. */
    SINK_ERR_AUTH,
    /* Told to slow down: 429; RESOURCE_EXHAUSTED. */
    SINK_ERR_THROTTLED,
    /* The destination failing: 5xx; UNAVAILABLE, INTERNAL, UNKNOWN,
     * DEADLINE_EXCEEDED, ABORTED, CANCELLED, DATA_LOSS. */
    SINK_ERR_SERVER,
    /* Any other answer that is not a success -- a 400, a 404, a redirect --
     * and records refused within an answer that is one. */
    SINK_ERR_REJECTED,
    /* An answer that could not be used: not the protocol, longer than is
     * read, a success that does not match what was sent. */
    SINK_ERR_ANSWER,
    /* Nothing of a remote destination's doing. The request could not be
     * built or started -- memory, in practice, or a batch past what the
     * destination's API takes at all -- or a write to a local file failed. */
    SINK_ERR_LOCAL,
    SINK_ERR_KINDS
} sink_error_kind;

/* What a sink that holds records is waiting for. Every millisecond it holds
 * any is counted under one of these in logagent_sink_wait_ms_total, whose
 * second label is the cause -- the first is the sink -- so that "why are
 * this destination's records late" is one query, whatever the destination:
 * where its time went.
 *
 * The causes from SINK_WAIT_FAILED on are the kinds of sink_error_kind, in
 * its order: a batch that failed that way is waiting to be sent again, or
 * for the answer to having been, and stays under the kind of its last
 * failure until the destination takes it. */
typedef enum {
    /* Holds nothing. Not counted. */
    SINK_WAIT_NOTHING,
    /* Records queued, or gathered into a batch that has not been sent: for
     * the batch to fill, for batch_timeout, or for the loop's next turn. */
    SINK_WAIT_BATCH,
    /* A request sent for the first time and not answered yet. */
    SINK_WAIT_REQUEST,
    /* Credentials the sink fetches for itself and does not have: Cloud
     * Logging's access token. */
    SINK_WAIT_TOKEN,
    SINK_WAIT_FAILED
} sink_wait;
/* How many causes there are: these, and a kind of failure for each. */
static constexpr unsigned SINK_WAITS = (unsigned)SINK_WAIT_FAILED + (unsigned)SINK_ERR_KINDS;

/* The kind of an attempt that got no answer, of an HTTP answer by its
 * status, and of a gRPC one by its code. */
sink_error_kind sink_error_of_net(net_failure where);
sink_error_kind sink_error_of_status(int http_status);
sink_error_kind sink_error_of_grpc(int code);

typedef struct {
    const char *type;
    /* Returns true if there is more to do right now. */
    bool (*tick)(sink *s, uint64_t now_ms);
    /* Puts down, with sink_put_down, what it holds besides its queue: the
     * batch in flight, the records set aside. Called before the queue is,
     * which holds newer records, so that the sink taking over -- see
     * sink.leaving -- is handed them in the order they were read. Optional;
     * a sink with nothing of the kind has none. */
    void (*put_down)(sink *s);
    void (*destroy)(sink *s);
    /* The descriptor of a local file this sink writes to, if any. Optional. */
    int (*local_fd)(const sink *s);
    /* Whether everything this sink was given has been delivered. Optional;
     * without it an empty queue counts as delivered, which is true only for a
     * sink that hands each record on before returning. Optional. */
    bool (*quiet)(const sink *s);
    /* "Send what you have, now." Optional; ignored by a sink that does not
     * batch. See sink_request_flush(). */
    void (*flush)(sink *s);
    /* Called when the gauges are sampled, once a second. Adds what is
     * waiting to be sent beyond the sink's own queue -- for a sink that
     * keeps queues of its own behind that one, so that the queue gauges say
     * what is waiting and not where -- and sets whatever gauges the sink
     * keeps for itself. Optional. */
    void (*sample)(sink *s, uint64_t now_ms, uint32_t *records, uint64_t *bytes);
    /* Sets to zero the gauges `sample` sets for the sink itself: called for
     * a sink that is gone, see sink_zero_gauges(). Optional. */
    void (*zero)(sink *s);
    /* Whether the batch in hand has failed or been refused and is being
     * tried again. Optional. See sink_retrying(). */
    bool (*retrying)(const sink *s);
    /* What the records the sink has in hand -- outside its queue -- are
     * waiting for: a sink_wait, with sink_wait_failed() for a batch that is
     * to go again. Optional: a sink without it has nothing in hand between
     * two ticks. See sink_waits(). */
    unsigned (*waits)(const sink *s);
    /* Whether what the sink has in hand is held for its own records' sake
     * rather than the destination's: refused for something about them alone
     * while others beside them were taken, and sent again with whatever the
     * sink takes next. Optional. See sink_holds_aside(). */
    bool (*holds_aside)(const sink *s);
    /* For a sink that is one of several of the same sink, made after
     * `first`: take over what `first` holds or has learned that the two can
     * share -- credentials it already fetched, a limit the destination has
     * already taught it -- instead of starting from nothing and finding out
     * again, with a batch in hand, while the others wait. `first` outlives
     * `s`. Optional. */
    void (*adopt)(sink *s, sink *first);
    /* The oldest record this sink holds outside its queue -- in the batch it
     * is sending, or set aside for the next one -- by its read_ms. False when
     * it holds none there. Optional: a sink without it hands each record on
     * as it takes it. See sink_oldest(). */
    bool (*oldest)(const sink *s, uint32_t *read_ms);
    /* What must hold between the sink's own fields, the first that does not
     * said in `why`: for the tests and the fuzz targets, which call it after
     * every step, so that a field left stale fails at the step that left it
     * rather than as a wrong answer later on. The agent never calls it.
     * Optional. See sink_check(). */
    bool (*check)(const sink *s, char *why, size_t why_len);
    /* How many records this sink's destination has taken, for a sink whose
     * own count is not the whole of it. Optional. See sink_taken(). */
    uint64_t (*taken)(const sink *s);
} sink_vtable;

/* The bounds a request's time is held against, each counted in
 * logagent_sink_slow_requests_total{over} by the requests that took longer;
 * one past a longer bound is counted under each shorter one too. The time
 * summed is an average, and an average hides the one request in a hundred
 * that waits ten seconds while the rest take twenty milliseconds -- which
 * is the one that holds a batch, and what a destination in trouble looks
 * like before it fails. Three counters a destination, where a histogram's
 * buckets would be a dozen. */
static constexpr uint64_t SINK_SLOW_MS[] = { 100, 1000, 10000 };

struct sink {
    const sink_vtable *vt;
    char               name[SINK_NAME_MAX];
    rqueue             q;

    struct {
        /* Per (sink, level), resolved lazily: submission is the one moment a
         * sink still holds the record, so it is the one sink counter that can
         * carry the severity. The acknowledged and dropped counts arrive per
         * batch, after the records are gone. */
        metric *submitted[LOG_SEV_FATAL + 1];
        metric *sent;
        /* Of those, the ones taken with an answer not read in full: any it
         * refused are not known (http.h). */
        metric *unverified;
        /* One series per reason, all resolved at init; see sink_dropped(). */
        metric *dropped[SINK_DROP_REASONS];
        /* One series per kind, all resolved at init; see sink_failed(). */
        metric *errors[SINK_ERR_KINDS];
        /* Attempts that ended, answered or not, and the milliseconds from
         * each one's start to its end: see sink_attempt_done(). */
        metric *requests;
        metric *request_ms;
        /* And those that took longer than each of SINK_SLOW_MS. */
        metric *slow[_Countof(SINK_SLOW_MS)];
        /* Labels, attributes and fields the destination's limits cut short
         * or left out, as records were written into a request. */
        metric *fields_cut;
        /* Requests refused as too large whose records went again in
         * smaller ones: see sink_ceiling. */
        metric *split;
        /* The time it held records, by what it was waiting for -- one
         * series per cause, all resolved at init, none for
         * SINK_WAIT_NOTHING -- and the time its queue was full. See
         * sink_wait. */
        metric *wait[SINK_WAITS];
        metric *full_ms;
        metric *queue_bytes;
        metric *queue_len;
        metric *delay;
    } m;

    /* Nothing to send, and since when: see sink_rest_left(). */
    bool     resting;
    uint64_t resting_since_ms;

    /* The refusals sink_refused() has counted and not said, and when it last
     * said one in full. */
    struct {
        bool     said;
        uint64_t said_ms;
        uint32_t pushes;
        uint64_t records;
    } refused;

    /* Records this sink object's destination has taken: what it counted in
     * logagent_sink_sent_total, which a sink that took its place under its
     * name counts into too. See sink_taken(). */
    uint64_t taken;

    /* What it was waiting for when it was last looked at, whether its queue
     * was full then, and when that was: the time from then to the next look
     * is counted under what was found. `failed` is the kind of its last
     * failed attempt. `lane` is set on one of several behind a sink that
     * counts for all of them (sink_lanes.c): it counts nothing itself.
     * `kin` is set on a sink whose time another sink of its name counts
     * (sink_sample_name), and `kin_on` and `kin_full` on that one: what the
     * others were found waiting for at the last sample, and whether one of
     * their queues was full, which it counts as its own. */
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

    /* The request that is out, if one is, and when it left: see
     * sink_attempt_started(). */
    struct {
        bool     out;
        uint64_t at_ms;
    } attempt;

    /* What becomes of the records it still holds when it is torn down: see
     * sink_put_down(). Set by whoever tears it down; zero is abandoning
     * them, which is what a shutdown does. */
    struct {
        /* The sink that took this one's place under its name, which takes
         * what it has room for. */
        sink *to;
        /* What it has no room for, or all of it without one, is settled and
         * counted as dropped (removed) rather than abandoned: for a running
         * agent, where a record abandoned is a position that never moves
         * again. */
        bool settle;
    } leaving;
};

/* A sink keeps room for its next batch -- twice the size of the last one --
 * so that steady traffic never reallocates. When the traffic stops, that is
 * room for a batch that is not coming: the last batch of a burst is as large
 * as any, and its buffers would stay resident, half a megabyte or more, for
 * as long as the node stays quiet. So a tick that finds nothing to send asks
 * here how much longer to hold them, and frees them at zero; the first batch
 * afterwards grows them again, which is a few reallocations once per quiet
 * spell.
 *
 * Milliseconds until SINK_REST_RELEASE_MS of having nothing to send are up,
 * counted from the first tick that found nothing: zero from then on. The
 * caller sets its timer by it, so the release does not wait on whatever
 * wakes the loop next. */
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

/* From a tick that holds records. */
static inline void sink_stirred(sink *s)
{
    s->resting = false;
}

bool sink_init(sink *s, const char *name, const sink_vtable *vt, uint32_t cap, uint64_t max_bytes);

/* The read_ms of the oldest record the sink holds and has not had
 * acknowledged -- its queue's head, or older in a batch it is sending.
 * False when it holds nothing. */
bool sink_oldest(const sink *s, uint32_t *read_ms);

/* The sink's own consistency, by its vtable's check: true, with nothing said,
 * for a sink without one. For tests and fuzz targets; see sink_vtable. */
bool sink_check(const sink *s, char *why, size_t why_len);

/* Says that the destination refused a push of `records` for good, in the
 * words of `fmt`: in full for the first of them, and for the first after
 * each minute; in between, it is counted, and the count is said before the
 * next full line, or by sink_tick() once the minute is up. A backlog the
 * destination will not take -- entries too far behind a stream, a mapping
 * that refuses every document -- is refused a batch at a time, many a
 * second, and a line for each buried everything else the agent had to say.
 * logagent_sink_dropped_total counts every one either way. */
LA_PRINTF(4, 5)
void sink_refused(sink *s, uint64_t now_ms, uint64_t records, const char *fmt, ...);

/* What a sink holds its requests to, in bytes, when something on the way to
 * the destination -- a proxy, an ingress, an egress gateway -- takes less
 * than the sink sends and says so only by refusing a request as too large.
 * A refusal lowers it to half the refused request. Requests taken with none
 * refused for size raise it again, one doubling per SINK_CEILING_CLIMB_MS,
 * back to where it started: a proxy's passing refusals would otherwise hold
 * every request small for the life of the process. One that climbs past
 * what the proxy takes costs a refused request and comes down again. */
typedef struct {
    uint64_t bytes;      /* what requests are held to now */
    uint64_t top;        /* where it starts, and climbs back to */
    uint64_t refused_ms; /* when a request was last refused as too large */
    uint64_t climbed_ms; /* when it last doubled back */
} sink_ceiling;

/* How long requests must go taken, with none refused as too large, before a
 * lowered ceiling doubles once. Short enough that a passing storm of
 * refusals costs minutes and not the life of the process; long enough that
 * a proxy whose limit is never named costs a refused request every few
 * seconds, not every request. */
static constexpr uint64_t SINK_CEILING_CLIMB_MS = 5000;

void sink_ceiling_init(sink_ceiling *c, uint64_t top);
/* A request of `was` bytes was refused as too large: the ceiling comes down
 * to half of it, unless it is lower already. */
void sink_ceiling_refused(sink_ceiling *c, uint64_t was, uint64_t now_ms);
/* A request was taken: a lowered ceiling climbs back, at its pace, and says
 * so on the sink's behalf. Whether it climbed. */
bool sink_ceiling_taken(sink_ceiling *c, const char *sink_name, uint64_t now_ms);

/* Transfers the caller's reference into the sink's queue. Returns false when
 * the queue is full, leaving the caller's reference untouched. */
bool sink_submit(sink *s, record *r);

/* Whether a submit would succeed. The pipeline asks every sink this *before*
 * building a record, so a record is never accepted by one sink and refused by
 * another -- a partial submission would be re-emitted on retry and duplicate
 * into whichever sink already had it. */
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

/* Counts n records discarded for the given reason. The one way a drop is
 * counted, so that every drop carries a reason. */
void sink_dropped(sink *s, sink_drop_reason why, uint64_t n);

/* Counts one failed send attempt, of the given kind. The one way a failure
 * is counted, so that every failure carries a kind. */
void sink_failed(sink *s, sink_error_kind kind);

/* A request leaves: called where it is handed to the transport, with the
 * batch read, encoded and compressed. Its time runs from the clock's own
 * time here, which is returned, and not from the time the sink was ticked
 * at: that is the loop's, taken at the top of a turn, before the turn read
 * and parsed what the files held and before this sink encoded anything, and
 * a request timed from it is charged the agent's own work. */
uint64_t sink_attempt_started(sink *s);

/* The transport did not take it: nothing left, and nothing will end. */
void sink_attempt_unsent(sink *s);

/* The request that left has ended at `now_ms`: with an answer, whatever the
 * answer, or without one. Counted in logagent_sink_requests_total, and its
 * time in logagent_sink_request_ms_total: the two rates divided are how
 * long the destination takes, a connect and a handshake included when the
 * request needed them. The end is where the loop read the answer, so what
 * the agent did between the answer's arriving and its turn coming to it is
 * in that time: a turn's work, at most. With no request out it counts
 * nothing. */
void sink_attempt_done(sink *s, uint64_t now_ms);

/* Tells a batching sink to stop waiting for its batch to fill.
 *
 * The pipeline calls this the moment it has to refuse a record, because a
 * refusal means the thing the sink is waiting for cannot arrive: no more
 * records will be produced until this sink drains, so a batch timeout that
 * still has half a second to run is half a second of doing nothing. Without
 * it, a batch_entries larger than the number of records that can be in flight
 * at once turns every push into a timeout, and throughput collapses to one
 * batch per batch_timeout.
 */
void sink_request_flush(sink *s);

/* Whether the sink has nothing left in hand. The shutdown drain waits on this
 * rather than on the queue alone: a batch that has been taken out of the queue
 * and posted is still unacknowledged, and giving up on it would replay those
 * offsets on the next start. */
bool sink_quiet(const sink *s);

/* Whether the destination is not taking what this sink sends: the batch in
 * hand has failed at least once and is waiting to be tried again, or is being
 * tried again now. A sink that holds several batches asks this before it
 * commits another one to a destination that is refusing them. */
bool sink_retrying(const sink *s);
/* What the sink is waiting for: SINK_WAIT_NOTHING when it holds no record,
 * else what the records it has in hand wait for, and SINK_WAIT_BATCH for
 * what is only queued. */
unsigned sink_waits(const sink *s);

/* For a sink's `waits`: its batch failed and is to go again. */
static inline unsigned sink_wait_failed(const sink *s)
{
    return (unsigned)SINK_WAIT_FAILED + (unsigned)s->wait.failed;
}

/* For records that are to go again without an attempt having failed as a
 * whole -- an answer that took some and asked for the rest again: the kind
 * they wait under, as sink_failed() leaves it for a failed attempt. */
static inline void sink_held_for(sink *s, sink_error_kind kind)
{
    s->wait.failed = kind;
}

/* What a sink holds aside (vtable) does not say the destination is refusing
 * batches, whatever sink_retrying() says, and records handed to the sink go
 * out beside it: sink_lanes.c hands a lane that holds aside batches as it
 * would a quiet one. */
bool sink_holds_aside(const sink *s);

/* n records the destination took: counted in logagent_sink_sent_total and in
 * this sink object's own tally. */
void sink_count_sent(sink *s, uint64_t n);

/* How many records this sink object's destination has taken since it was
 * made, its lanes' included. Whether it moved is whether the destination is
 * taking anything, whatever the sink says of the batch in hand. */
uint64_t sink_taken(const sink *s);

/* The file this sink writes to, when it writes to a local file at all, or -1.
 * The watcher needs it so that pointing a sink at a file inside the log tree
 * cannot make the agent tail its own output -- which with any file sink is an
 * unbounded feedback loop, not merely duplicate data. */
int sink_local_fd(const sink *s);

/* Tears the sink down. What it still holds -- in hand, then queued -- goes as
 * s->leaving says: to the sink that took its place while that has room,
 * else settled and counted as removed when leaving.settle is set, else
 * abandoned, so that the next start reads those lines again. */
void sink_destroy(sink *s);

/* What sink_destroy does with what the sink holds, without tearing it down:
 * for a sink made of others, putting theirs down before its own queue. */
void sink_put_down_all(sink *s);

/* Moves what `from` has queued into `to`'s queue, oldest first, as far as
 * `to` has room: for a sink a reload replaced, so that the new settings take
 * what the old sink had not yet started on. Returns how many moved. */
uint32_t sink_pass_queue(sink *from, sink *to);

/* Sets the queue and delay gauges to zero, and those its kind keeps for
 * itself: for a sink that is gone, whose series stay until they are swept
 * and must not go on saying it holds something or has something out. */
void sink_zero_gauges(sink *s);

/* The same for `n` records a sink holds outside its queue, for its put_down:
 * `where` is where they were -- "in flight", "set aside" -- for the line
 * that says what became of them. */
void sink_put_down(sink *s, record *const *recs, uint32_t n, const char *where);

/* What a sink's queue and delay gauges say: what it holds, queued and in
 * hand, and how long the oldest of it has waited. Every sink of one name --
 * the one in force and those a reload retired, still delivering what they
 * took -- shares the name's series, which say what all of them hold
 * together: each is added, and the sum set. */
typedef struct {
    uint32_t records;
    uint64_t bytes;
    uint32_t waited_ms;
} sink_gauges;
void sink_gauges_add(sink *s, uint64_t now_ms, sink_gauges *g);
void sink_gauges_set(sink *s, const sink_gauges *g);

/* Both, for a sink alone under its name. */
void sink_sample_gauges(sink *s, uint64_t now_ms);

/* Both, for every sink of one name: the one in force under it, if there is
 * one, and those a reload retired under it, which are added first -- a
 * lanes sink's in-flight gauge is its own. The series are set on the one in
 * force, or on the first retired one when none is. That one also counts the
 * name's time, once, under the worse of what it and the others wait for:
 * the others count none, as a sink's lanes do not. */
void sink_sample_name(sink *in_force, sink *const *retired, unsigned n, uint64_t now_ms);

/* Concrete sinks. */
sink *sink_stdout_new(const char *name, const char *path, uint32_t cap, uint64_t max_bytes);

/* Up to sc->batches_in_flight of one sink behind one queue: see sink_lanes.c.
 *
 * `make` makes one of them, from sink_lane_config() of the sink's settings.
 * It is called here, for the first, and again whenever the load wants a lane
 * that is not there -- which may be days and several reloads later, so it
 * reads the configuration that is current when it is called and never one
 * it was shown before. */
typedef sink *(*sink_lane_fn)(void *ud);
sink       *sink_lanes_new(const sink_config *sc, evloop *l, sink_lane_fn make, void *ud);
sink_config sink_lane_config(const sink_config *sc);

/* node is the value of the "node" stream label, normally $NODE_NAME from the
 * Downward API; an empty or missing one simply leaves the label out. */
sink *sink_loki_new(const sink_config *sc, evloop *l, const char *node);

/* node names the Kubernetes node, which becomes part of every entry's
 * insertId. Without one the metadata server's instance name is used, and
 * without that either the identifier is still unique per file -- just not
 * across nodes writing the same inode number, which cannot happen anyway. */
sink *sink_gcp_new(const sink_config *sc, evloop *l, const char *node);

/* node becomes host.name and kubernetes.node.name on every document, and is
 * available to the index template as %{node}. An empty or missing one simply
 * leaves those fields out. */
sink *sink_es_new(const sink_config *sc, evloop *l, const char *node);

/* node becomes the k8s.node.name resource attribute on every record. An empty
 * or missing one simply leaves it out. */
sink *sink_otlp_new(const sink_config *sc, evloop *l, const char *node);

#endif /* LOGAGENT_SINK_H */
