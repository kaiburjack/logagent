/* itlib.h -- support code for the integration scenarios.
 *
 * The integration tests drive the real logagent binary against a synthetic
 * /var/log/pods tree on a real filesystem, because the bugs worth catching
 * here -- rotation, truncation, unlinked-but-open files, resuming from a
 * position file -- only exist at the boundary with the kernel. Nothing is
 * mocked.
 */
#ifndef LOGAGENT_ITLIB_H
#define LOGAGENT_ITLIB_H

#include <stddef.h>
#include <sys/types.h>

/* ------------------------------------------------------------ scratch -- */

/* Creates a private directory under TMPDIR. Caller frees the returned path. */
char *it_tmpdir(void);
void  it_rmtree(const char *path);
int   it_mkdirs(const char *path);

/* Builds "<root>/pods/<ns>_<pod>_<uid>/<container>" and returns the path of
 * the log file inside it. Caller frees. */
char *it_make_container_dir(const char *root, const char *ns, const char *pod, const char *uid,
                            const char *container, const char *filename);

/* --------------------------------------------------------------- files -- */

int    it_append(const char *path, const void *data, size_t len);
/* The file holding exactly `text`, made or replaced whole: written beside
 * and renamed over, so that a process reading it meanwhile -- the agent, a
 * stub -- finds the old text or the new and never an empty file. */
int    it_write_file(const char *path, const char *text);
/* The whole of a file, NUL-terminated, to free(); nullptr if it cannot be read. */
char  *it_read_file(const char *path);
int    it_truncate(const char *path, off_t len);
size_t it_file_size(const char *path);

/* Appends one CRI-formatted line. ts may be nullptr for a generated timestamp. */
int it_append_cri(const char *path, const char *ts, const char *stream, const char *tag,
                  const char *msg);

/* ------------------------------------------------------------- process -- */

typedef struct {
    pid_t pid;
    char *stderr_path;
} it_proc;

/* argv must be nullptr-terminated. stderr goes to stderr_path for diagnosis. */
int  it_spawn(it_proc *p, char *const argv[], const char *stderr_path);
/* The next it_spawn()'s child starts with this many descriptors allowed, soft
 * and hard, and no later one does. Set in the child: a hard limit lowered in
 * the runner would stay lowered for every scenario after. */
void it_next_spawn_nofile(unsigned long soft, unsigned long hard);
int  it_signal(const it_proc *p, int sig);
/* Waits for exit; returns the exit code, or -1 on timeout. */
int  it_wait(it_proc *p, int timeout_ms);
void it_kill(it_proc *p);

/* --------------------------------------------------------------- output -- */

typedef struct {
    char **line;
    size_t count;
} it_lines;

it_lines it_read_lines(const char *path);
void     it_free_lines(it_lines *l);
size_t   it_count_lines(const char *path);
/* Polls until the file has at least `want` lines. Returns true if it got there. */
bool it_wait_lines(const char *path, size_t want, int timeout_ms);
/* Polls until the file stops growing for `quiet_ms`. */
void it_wait_settled(const char *path, int quiet_ms, int timeout_ms);

/* Extracts a JSON string field from one output line. Caller frees. */
char *it_json_str(const char *line, const char *key);
/* True if the line has "key":true. */
bool it_json_true(const char *line, const char *key);

/* Waits until something is listening on 127.0.0.1:port. The agent starts its
 * telemetry listener only after the initial directory scan, so this doubles as
 * "the agent is up and has decided where each existing file starts". */
bool it_wait_port(int port, int timeout_ms);

/* Whether what listens on TCP `port` is process `pid`'s own socket. A port
 * that answers is not yet the process a scenario started: another case's
 * agent or stub, or something outside the suite, may hold it -- and every
 * metric read off it is then that process's, so checks pass that never saw
 * the agent under test. From /proc/net/tcp{,6} and /proc/<pid>/fd. */
bool it_port_is_pids(int port, pid_t pid);

/* Waits until /readyz on the telemetry port answers 200. A listening port
 * says the process is up; this says it has what it needs to be asked things
 * -- for a control plane, the pod list and both pushed documents, read. */
bool it_wait_ready(int port, int timeout_ms);

void it_sleep_ms(int ms);

/* Milliseconds on the monotonic clock, for a case that bounds what it sees by
 * how long it actually took. */
long long it_now_ms(void);

/* -------------------------------------------------------------- metrics -- */

/* Reads one counter or gauge from the agent's /metrics endpoint. `name` is
 * the full series name including labels, e.g.
 * logagent_sink_sent_total{sink="loki"}. Returns false if it is not there. */
bool it_metric(int port, const char *name, unsigned long long *out);

/* Polls until a metric reaches `want` (or more). */
bool it_wait_metric(int port, const char *name, unsigned long long want, int timeout_ms);

/* And the other direction, for a gauge that is supposed to come back down --
 * a staleness that recovers, a queue that drains. Polls until the metric is
 * below `want`. */
bool it_wait_metric_below(int port, const char *name, unsigned long long want, int timeout_ms);

/* One GET against the telemetry server. Returns the whole response including
 * its status line, or nullptr if the connection failed; caller frees. */
char *it_http_get(int port, const char *path);

/* A request that carries a body, which is what the web interface's save path
 * needs. Returns the whole response -- headers included -- and writes the
 * status line's code into *out_status. Caller frees. */
char *it_http_send(int port, const char *method, const char *path, const char *body,
                   int *out_status);

/* Sends exactly these bytes and returns the whole response. For the requests a
 * well-behaved client cannot produce -- a repeated header, a length that does
 * not match the body -- which is where a server's assumptions live. */
char *it_http_raw(int port, const char *request, size_t len, int *out_status);

/* A connected socket and nothing else: for the cases about what the listener
 * does with a peer that is not going to send a request. The caller closes it. */
int it_dial(int port);

/* Writes one byte and waits for `gap_ms`, until the far end closes or the
 * budget runs out. Returns the milliseconds it took for the close to arrive,
 * or -1 if the connection was still open when the budget ran out. */
int it_dribble_until_closed(int fd, int gap_ms, int budget_ms);

/* ------------------------------------------------------------ stub sink --
 *
 * A minimal HTTP server in a forked child, for the failure paths a real Loki
 * will not produce on demand: a server that says 503 for a while, one that
 * says 400 forever, one that accepts the request and then never answers.
 *
 * It does not decode the payload -- that is what scripts/loki-check.sh does
 * against a real Loki. What it proves is how the agent behaves when the far
 * end misbehaves, which is the part no real server will reliably reproduce.
 */

/* What the stub pretends to be. IT_STUB_HTTP answers everything the same way;
 * IT_STUB_METADATA answers the GCE metadata server's paths, which is the only
 * way to exercise the Cloud Logging sink without a Google project. */
typedef enum {
    IT_STUB_HTTP = 0,
    IT_STUB_METADATA,
    /* Answers /api/v1/pods with whatever it_stub_set_pods() was given, and the
     * watch form of the same path with whatever it_stub_set_watch() was given
     * before closing the connection -- which is what a real apiserver does on
     * its own schedule anyway. */
    IT_STUB_APISERVER,
    /* Speaks HTTP/2 and gRPC, for the Cloud Logging sink's other transport.
     * Built on the same nghttp2 the agent uses, from the server side -- which
     * means the client is answered by a real HPACK encoder and a real frame
     * layer rather than by bytes a test hand-wrote to look like some.
     *
     * Plaintext h2 with no upgrade dance, which is what the agent does when a
     * gRPC endpoint is configured with an http:// url. */
    IT_STUB_GRPC,
    /* Takes any number of connections at once and holds each request for
     * it_stub_answer_after() before answering it -- what a destination a
     * network away does and the serial stub cannot: several requests being
     * waited on at the same moment. Answers what it_stub_respond() last
     * said, 200 with "{}" or 204 with nothing or a refusal, and keeps the
     * connection open; a 200 carries what it_stub_set_reply() gave, with
     * "(nothing)" for an empty body. It counts what a scenario needs to know:
     * the most requests it held at once, and how often a needle occurred in
     * the bodies it accepted. */
    IT_STUB_PARALLEL,
} it_stub_mode;

typedef struct {
    pid_t pid;
    int   port;
    char  dir[256];
    char  ctl[512];
    char  log[512];
    char  body[512];
    it_stub_mode mode;
    int          status; /* what it_stub_respond was last told */
    int          ttl;    /* metadata mode: token lifetime, seconds */
} it_stub;

/* Status codes with a meaning of their own when handed to it_stub_respond. */
#define IT_STUB_HANG  0  /* read the request, then never answer */
#define IT_STUB_RESET (-1) /* close the connection without answering */
#define IT_STUB_INTERIM (-2) /* say 100 Continue first, then answer 204 */
#define IT_STUB_EARLY (-3) /* answer 413 off the headers, never read the body */
/* Take the body a read every ten milliseconds, each no more than a receive
 * window set small enough that the client has to wait for it -- under two
 * megabytes a second -- then answer 200: an upload that outlasts a short
 * request timeout while never once going quiet. The ten milliseconds are the clock's: a stub kept off the
 * processor takes what came due meanwhile at once, so the upload takes as
 * long on a starved runner as on an idle one. Only as the status a stub is *started* with, because the
 * window is set on the listening socket. The client's own kernel still
 * absorbs a few megabytes before its writes block, so a body that is meant
 * to be seen uploading slowly has to be well past that. */
#define IT_STUB_SLOW (-4)
/* Answer 503 off the headers of the first request, without reading its body
 * and without saying the connection is to close -- then hold it open,
 * reading nothing, until the client hangs up; and answer 200 from then on.
 * Behind the same small receive window as IT_STUB_SLOW, and for the same
 * reason only as the status a stub is started with: a body large enough is
 * still being written when the verdict lands, and the client is left with a
 * connection that has half a request on it. */
#define IT_STUB_EARLY_HELD (-5)

bool it_stub_start(it_stub *s, int port, const char *dir, int status);

/* As above, in a particular mode. `dir` must differ between concurrent stubs:
 * they keep their control and log files in it. */
bool it_stub_start_mode(it_stub *s, int port, const char *dir, int status, it_stub_mode mode);

/* The body of the most recent request the stub finished reading, truncated to
 * cap and NUL-terminated. Returns the number of bytes written. */
size_t it_stub_last_body(const it_stub *s, char *out, size_t cap);

/* One header out of that same request, by name and case-insensitively, with
 * the whitespace around the value trimmed. False when it was not sent. */
bool it_stub_last_header(const it_stub *s, const char *name, char *out, size_t cap);

/* gRPC mode: whether that request sent the header `name` (lower case, as
 * HTTP/2 has it) never-indexed, which HPACK keeps no copy of. */
bool it_stub_last_never_indexed(const it_stub *s, const char *name);

/* And its path, query string included. False when nothing has arrived yet. */
bool it_stub_last_path(const it_stub *s, char *out, size_t cap);

/* Metadata mode: how long the access tokens it hands out claim to be good for.
 * Small values are how a refresh is tested without waiting an hour. */
void it_stub_token_ttl(it_stub *s, int seconds);

/* Metadata mode: the access tokens it hands out from the `from`th on carry a
 * line break and a header after it -- a token no request may carry. Zero,
 * the default, hands out good ones. */
void it_stub_token_break(it_stub *s, unsigned from);

/* Metadata mode: the access tokens it hands out from now on carry `bytes`
 * more characters, for a token longer than a header holds. */
void it_stub_token_pad(it_stub *s, unsigned bytes);

/* Metadata mode: how many access tokens have been handed out. */
unsigned it_stub_tokens_issued(const it_stub *s);

/* Apiserver mode: the body of the next LIST, and the newline-delimited watch
 * events served after it. Both may be changed while the stub is running. */
/* What a response carries, for a case that cares about the body coming back
 * -- a Cloud Logging partialSuccess report is a 200 whose body is the whole
 * point. Unset means the stub's own placeholder. In gRPC mode it is the
 * response message, framed by the stub; unset, the message is empty.
 *
 * "reply", not "body": stub.body is where the stub records the *request* it
 * received, for it_stub_last_body. */
void it_stub_set_reply(const it_stub *s, const char *json);
/* A _bulk request is answered document by document: `status` and an error
 * of `type` for each one whose action line or document contains `needle`,
 * 201 for the others. A status of 0 goes back to the usual reply. The stub
 * itself must be answering 200. */
void it_stub_bulk_rule(const it_stub *s, int status, const char *type, const char *needle);

/* A response body of this many bytes and no particular content, for a case
 * about an answer longer than its reader will take; in gRPC mode, the
 * response message. 0 for the usual reply. */
void it_stub_reply_bytes(const it_stub *s, unsigned long long n);

/* HTTP mode: answers cut short, after their head and a hundred bytes of a
 * body, each way a client has to tell apart from a whole one. */
typedef enum {
    IT_CUT_NONE,
    IT_CUT_CLOSE,   /* the body has a Content-Length; the connection closes */
    IT_CUT_CHUNKED, /* the body is chunked; the connection closes in a chunk */
    IT_CUT_RESET,   /* the body ends with the connection, which is reset */
    IT_CUT_HOLD,    /* the body has a Content-Length; nothing more is sent
                     * until the client hangs up */
} it_cut;
void it_stub_cut_answer(it_stub *s, it_cut how);

void it_stub_set_pods(const it_stub *s, const char *json);

/* The pages either side of the one above, for a case that cares which path a
 * LIST took. `next` answers a request carrying a continue token; `cached`
 * answers one carrying resourceVersion=0, which a real apiserver serves from
 * its watch cache whole, ignoring `limit`. Both fall back to it_stub_set_pods
 * when unset. */
void it_stub_set_pods_next(const it_stub *s, const char *json);
void it_stub_set_pods_cached(const it_stub *s, const char *json);

/* Seeds the one ConfigMap the stub apiserver serves, as the `data` entry
 * `overrides.yaml`. nullptr means the object does not exist, which is what the
 * control plane has to treat as "nothing is overridden" rather than as an
 * error.
 *
 * The stub answers GET, PUT and POST on it and keeps a resourceVersion that
 * increments on every write -- which is what makes the compare-and-set path,
 * and the 409 an operator sees when somebody else saved first, reachable from
 * a test at all. */
void it_stub_set_configmap(it_stub *s, const char *overrides_yaml);
/* The resourceVersion the ConfigMap is served at from now on; every write
 * moves it on by one, as before. */
void it_stub_set_configmap_version(it_stub *s, unsigned long rv);

/* What the stub currently holds for that key, or an empty string. */
size_t it_stub_configmap(const it_stub *s, char *out, size_t cap);

/* Answers a ConfigMap write with 200 and a body that is not the object -- the
 * write lands, the echo cannot be read. A real apiserver does not do this; a
 * proxy or a service mesh in front of one can, and the agent has to decide
 * what to tell the operator about a save whose result it cannot see. */
void it_stub_configmap_echo_unreadable(const it_stub *s, bool yes);

/* A slow apiserver, for the ConfigMap's reads only: each GET is answered `ms`
 * after it arrives, and it_stub_configmap_reads counts them as they arrive.
 * Between the count moving and the pause running out, whoever sent that GET
 * is waiting for it. */
void     it_stub_configmap_read_pause(const it_stub *s, int ms);
unsigned it_stub_configmap_reads(const it_stub *s);
void it_stub_set_watch(const it_stub *s, const char *ndjson);

/* Apiserver mode: whether the last write to an existing ConfigMap replaced
 * the object (a PUT) rather than patching it. A replacement drops whatever
 * the object held that the request did not repeat. */
bool it_stub_configmap_replaced(const it_stub *s);

/* Apiserver mode: answer every watch with this status while lists are still
 * served, which is what a role granting `list` without `watch` looks like.
 * Zero, the default, serves the watch. */
void it_stub_refuse_watch(const it_stub *s, int status);

/* Apiserver mode: `count` pods with an annotation of `annotation_bytes`
 * each, served as the apiserver serves a list -- a page of `limit` and a
 * continue token for a consistent read, all of them at once for
 * resourceVersion=0. */
void it_stub_set_fat_pods(const it_stub *s, unsigned count, unsigned annotation_bytes);

/* Apiserver mode: every page of a pod LIST but the first answered with this
 * status -- a list that fails part of the way through. */
void it_stub_refuse_continued_lists(const it_stub *s, int status);
/* Apiserver mode: a pod watch carries only the events newer than the
 * resourceVersion it was opened at, as the apiserver's does. Off unless
 * asked for, because most cases set events without minding versions. */
void it_stub_watch_by_version(const it_stub *s);

/* Apiserver mode: the pod LIST answered with this status while the watch
 * is still served -- an apiserver failing its lists and not its watches.
 * Zero, the default, serves the list. */
void it_stub_refuse_lists(const it_stub *s, int status);

/* Apiserver mode: every LogConfig list and watch answered with this status,
 * the pods and the ConfigMap still served -- a role whose rights on the
 * resource were taken away. Zero serves them again. */
void it_stub_refuse_logconfigs(const it_stub *s, int status);

/* Apiserver mode: how many watch requests have been served. */
unsigned it_stub_watches(const it_stub *s);

/* Connections the stub accepted (HTTP, gRPC and parallel modes).
 * it_stub_requests counts answered streams,
 * which a client that reconnects for every call produces just as many of, so
 * this is what a claim about connection reuse has to be made against. */
unsigned it_stub_connections(const it_stub *s);

/* The namespaces at /api/v1/namespaces: a NamespaceList JSON for the LIST,
 * which is empty until one is given, and how many LISTs were answered with
 * one. A watch ends as soon as it starts, so a list given later is seen at
 * the client's next resync. Refused, list and watch alike answer `status`
 * -- a role without the resource -- and zero serves them again. */
void     it_stub_set_namespaces(const it_stub *s, const char *json);
void     it_stub_refuse_namespaces(const it_stub *s, int status);
unsigned it_stub_namespace_lists(const it_stub *s);

/* The LogConfig API at /apis/logagent.dev/. An unseeded LIST answers 404 --
 * the CRD-not-installed case; seed a LogConfigList JSON to install it. Status
 * patches are captured verbatim (one per line) and counted. */
void     it_stub_set_logconfigs(const it_stub *s, const char *json);
/* The LogConfig LIST answered with this status whatever is seeded -- a role
 * that has lost the verb, say; zero serves it again. And how many LogConfig
 * LISTs were asked for, however they were answered. */
void     it_stub_refuse_logconfig_list(const it_stub *s, int status);
unsigned it_stub_logconfig_lists(const it_stub *s);
/* The same for the first `times` LISTs the stub is asked for and no more:
 * the ones after are served. For a refusal that has to end between two
 * particular requests, which a case cannot time from outside. */
void     it_stub_refuse_first_logconfig_lists(const it_stub *s, int status, unsigned times);
/* The LIST with this number, counted from one, is left unanswered until the
 * hold is taken away with zero: the client stays where the answers before it
 * left it, for a case to look at it there. it_stub_logconfig_lists() counts
 * the LIST as soon as it is held. The stub answers nothing else meanwhile. */
void     it_stub_hold_logconfig_list(const it_stub *s, unsigned nth);
/* The fast lane for a mid-run change: the client rewatches within 250ms of
 * a stream ending, where a relist waits for the resync timer. Events are
 * served once and consumed. Keep the list in agreement -- a resync can
 * still land, and the list is what it reads. */
void     it_stub_set_logconfig_watch(const it_stub *s, const char *ndjson);
unsigned it_stub_logconfig_statuses(const it_stub *s);
/* Apiserver mode: every LogConfig status write answered with this status,
 * as a role without patch on logconfigs/status answers. Zero, the default,
 * takes them. */
void     it_stub_logconfig_status_refuse(const it_stub *s, int status);
size_t   it_stub_logconfig_status_body(const it_stub *s, char *out, size_t cap);

/* gRPC mode: the status to answer with, and an optional google.rpc.Status to
 * attach as grpc-status-details-bin -- which is how Cloud Logging reports the
 * individual entries it refused, and the only way to reach that path from a
 * test. Pass nullptr details to send none.
 *
 * This is the gRPC status, not the HTTP one. it_stub_respond still sets the
 * HTTP status, and setting it to anything but 200 in this mode is how the
 * "a proxy answered instead of the service" path is reached. */
void it_stub_grpc_reply(it_stub *s, int grpc_status, const void *details, size_t details_len);
/* The most details it_stub_grpc_reply sends: past it, the call fails. */
static constexpr size_t IT_GRPC_DETAILS_MAX = 1024 * 1024;

/* gRPC mode: a call is answered on the first piece of its message, before
 * the rest has come, and once the answer is out the connection is hung up
 * on with the rest unread. No window is granted past the first 64 KB, so a
 * longer request is still going out when the answer comes. */
void it_stub_grpc_early(it_stub *s, bool on);

/* gRPC mode: answer with a Trailers-Only response -- one HEADERS frame
 * carrying :status, grpc-status and nothing else, no body at all. It is what a
 * server sends when it refuses a call outright, and it is a different code
 * path in the client from a status that arrives after a message. */
void it_stub_grpc_trailers_only(it_stub *s, bool yes);

/* gRPC mode: one response header, x-long, whose value is `bytes` long on the
 * wire as well as off it. Zero sends none. */
static constexpr size_t IT_GRPC_LONG_HEADER_MAX = 2 * 1024 * 1024;
void it_stub_grpc_long_header(it_stub *s, size_t bytes);

/* Sends `headers` filler response headers ahead of the body, so the trailers
 * that carry grpc-status arrive behind them. What a proxy that adds its own
 * headers does to a client with a fixed header table. */
void it_stub_grpc_header_pad(it_stub *s, int headers);

/* gRPC mode: a grpc-retry-pushback-ms trailer on every answer, verbatim --
 * the text is the server's, so a scenario can send one that does not fit in
 * any integer. Empty or nullptr sends none. */
void it_stub_grpc_pushback(it_stub *s, const char *ms_text);

/* gRPC mode: answer the stream with RST_STREAM(REFUSED_STREAM) instead of a
 * response, which is what a server does after sending GOAWAY -- the stream
 * ends inside the client's receive callback, with nothing decided. */
void it_stub_grpc_reset_stream(it_stub *s, bool yes);

/* gRPC mode: the same with NO_ERROR, which a server may say only once its
 * answer is whole -- here before any of it, as a server or proxy that breaks
 * RFC 9113 does. */
void it_stub_grpc_end_unanswered(it_stub *s, bool yes);

/* gRPC mode: takes every call whole and never answers it, and sends the
 * client a PING every `every_ms` while it waits -- a server that keeps the
 * connection lively and says nothing about the call. Zero answers again. */
void it_stub_grpc_hold_pinging(it_stub *s, int every_ms);

/* gRPC mode: takes the call whole and, instead of an answer, sends a frame
 * the protocol forbids -- a WINDOW_UPDATE of nothing for the connection --
 * then holds the connection open, reading, until the client hangs up. */
void it_stub_grpc_bad_frame(it_stub *s, bool yes);

/* Changes what the stub says to *subsequent* requests. A request already
 * being held by IT_STUB_HANG stays held. */
void it_stub_respond(it_stub *s, int status);

/* Refuses any request whose body is larger than `bytes` with `status`, the
 * way Loki refuses a push over its message limit: with 500 the body is
 * Loki's own sentence naming the limit, "grpc: received message larger than
 * max (N vs. M)"; with any other status it is the stub's usual placeholder,
 * which names nothing. Smaller requests get the ordinary answer. Zero turns
 * it off. */
void it_stub_max_body(it_stub *s, unsigned long long bytes, int status);

/* HTTP mode: answers carry one more header of `bytes` bytes, and the head
 * arrives in two parts a moment apart, so that a client reading it has more
 * than a head's worth in hand and not yet its end. Zero turns it off. */
void it_stub_header_bytes(it_stub *s, unsigned long bytes);

/* HTTP mode: the next `n` requests that arrive on a connection that has
 * already carried an answer are read, and the connection is closed without
 * one -- a server whose idle timeout closed a kept connection as the
 * client's next request crossed it on the wire. Until then a 204 does not
 * say Connection: close, as every other answer of this stub does, so that a
 * client keeps the connection. it_stub_kept_dropped() says how many were. */
void     it_stub_drop_kept(it_stub *s, unsigned long n);
unsigned it_stub_kept_dropped(const it_stub *s);

/* HTTP mode: a 204 keeps its connection, as a server does, and a kept
 * connection that carries nothing for `idle_ms` is closed by the stub --
 * saying so beforehand in a Keep-Alive header when `say` is set, in whole
 * seconds. Which side ended each kept connection is counted:
 * it_stub_client_closed() and it_stub_server_closed(). Zero turns it off. */
void     it_stub_keep_conns(it_stub *s, unsigned long idle_ms, bool say);
/* HTTP mode: a 429 or 503 says Retry-After: `seconds` from now on. Zero says
 * nothing, which is where a stub starts. */
void     it_stub_retry_after(it_stub *s, unsigned long seconds);
unsigned it_stub_client_closed(const it_stub *s);
unsigned it_stub_server_closed(const it_stub *s);

/* IT_STUB_PARALLEL only. How long a request is held before it is answered,
 * applied to requests that arrive from now on. */
void it_stub_answer_after(const it_stub *s, int ms);
/* The most requests that were being held at the same moment. */
unsigned it_stub_most_at_once(const it_stub *s);
/* Counts occurrences of `needle` in the body of every request answered with
 * a 2xx from now on; it_stub_counted() is the total. For a body that says
 * something once per entry, that is how many entries the destination took
 * -- twice for an entry it was sent twice. */
void          it_stub_count(const it_stub *s, const char *needle);
unsigned long it_stub_counted(const it_stub *s);

/* IT_STUB_PARALLEL only. The first request the stub receives is held this
 * long, whatever the others are: the oldest batch still out while later
 * ones are answered, which is the order a position on disk must survive. */
void it_stub_first_takes(const it_stub *s, int ms);
/* Keeps the body of every request answered with a 2xx from now on, one after
 * another; it_stub_kept() returns all of them, NUL-terminated, for the caller
 * to free, and their length. The parallel stub and the plain one do. */
void  it_stub_keep(const it_stub *s);
char *it_stub_kept(const it_stub *s, size_t *len);
/* The nth body it kept (from 0), alone, in the order they were taken; for
 * the caller to free. nullptr past the last. */
char *it_stub_kept_body(const it_stub *s, unsigned n, size_t *len);
/* One header of the request that body came in, as it_stub_last_header
 * reads the last one's. The plain stub only. */
bool it_stub_kept_header(const it_stub *s, unsigned n, const char *name, char *out, size_t cap);

/* Requests fully received so far, and the total body bytes in them. */
unsigned it_stub_requests(const it_stub *s);
unsigned long long it_stub_body_bytes(const it_stub *s);
bool     it_stub_wait_requests(const it_stub *s, unsigned want, int timeout_ms);

void it_stub_stop(it_stub *s);

#endif /* LOGAGENT_ITLIB_H */
