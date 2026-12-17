/* itlib.h: helpers for the integration scenarios.
 *
 * The integration tests run the real logagent binary against a synthetic
 * /var/log/pods tree on a real filesystem. The bugs these tests look for,
 * such as rotation, truncation, unlinked but open files and resuming from a
 * position file, only show up with a real kernel. The filesystem is not
 * mocked.
 */
#ifndef LOGAGENT_ITLIB_H
#define LOGAGENT_ITLIB_H

#include <stddef.h>
#include <sys/types.h>

/* ------------------------------------------------------------ scratch -- */

/* Creates a private directory under TMPDIR, or /tmp if TMPDIR is unset.
 * Returns its path, which the caller frees, or nullptr on failure. */
char *it_tmpdir(void);
void  it_rmtree(const char *path);
int   it_mkdirs(const char *path);

/* Creates the directory "<root>/pods/<ns>_<pod>_<uid>/<container>" and
 * returns the path of `filename` in it, or nullptr on failure. Does not create
 * the file. The caller frees the path. */
char *it_make_container_dir(const char *root, const char *ns, const char *pod, const char *uid,
                            const char *container, const char *filename);

/* --------------------------------------------------------------- files -- */

int    it_append(const char *path, const void *data, size_t len);
/* Creates or replaces the file so that it holds exactly `text`. Writes a
 * temporary file next to it and renames it over `path`. So another process,
 * such as the agent or a stub, that reads the file at the same time sees the
 * old text or the new text, never an empty file. Returns 0, or -1 on error. */
int    it_write_file(const char *path, const char *text);
/* Returns the whole file, NUL-terminated, or nullptr if it cannot be read.
 * The caller frees it. */
char  *it_read_file(const char *path);
int    it_truncate(const char *path, off_t len);
size_t it_file_size(const char *path);

/* Appends one CRI-formatted line. If ts is nullptr, uses the fixed timestamp
 * 2026-08-21T09:00:00.000000000Z. */
int it_append_cri(const char *path, const char *ts, const char *stream, const char *tag,
                  const char *msg);

/* ------------------------------------------------------------- process -- */

typedef struct {
    pid_t pid;
    char *stderr_path;
} it_proc;

/* Starts argv[0] with the arguments argv, which must end with nullptr. If
 * stderr_path is set, the child's stderr goes to that file, which is
 * truncated first. Returns 0, or -1 if fork fails. The child exits with 126
 * if its setup fails and with 127 if exec fails. */
int  it_spawn(it_proc *p, char *const argv[], const char *stderr_path);
/* Sets the soft and hard RLIMIT_NOFILE for the child of the next it_spawn()
 * call only. The limit is set in the child, because a hard limit lowered in
 * the runner would stay lowered for every later scenario. */
void it_next_spawn_nofile(unsigned long soft, unsigned long hard);
int  it_signal(const it_proc *p, int sig);
/* Waits up to timeout_ms for the process to exit. Returns its exit code, 128
 * plus the signal number if a signal killed it, or -1 on timeout. */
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
/* Polls until the file has at least `want` lines. Returns false if the count
 * stays unchanged for timeout_ms (see wait_for_progress in itlib.c). */
bool it_wait_lines(const char *path, size_t want, int timeout_ms);
/* Polls until the file's line count stays the same for `quiet_ms`, or until
 * timeout_ms passes. */
void it_wait_settled(const char *path, int quiet_ms, int timeout_ms);

/* Returns the unescaped value of the string field `key` in one output line,
 * or nullptr if there is none. The caller frees it. */
char *it_json_str(const char *line, const char *key);
/* Returns true if the line contains "key":true. */
bool it_json_true(const char *line, const char *key);

/* Waits until something accepts connections on 127.0.0.1:port. The agent
 * opens its telemetry listener only after the initial directory scan. So once
 * the port is open, the agent has also chosen the start position of every
 * existing file. */
bool it_wait_port(int port, int timeout_ms);

/* Returns whether the socket listening on TCP `port` belongs to process
 * `pid`. A port that accepts connections may belong to another process:
 * another case's agent or stub, or a program outside the suite. Metrics read
 * from that port would then come from that process, and checks could pass
 * without ever reaching the agent under test. Reads /proc/net/tcp,
 * /proc/net/tcp6 and /proc/<pid>/fd. */
bool it_port_is_pids(int port, pid_t pid);

/* Waits until GET /readyz on the telemetry port returns 200. A listening port
 * only shows that the process runs. A 200 from /readyz shows that it is ready
 * to serve requests. For a control plane, that means it has read the pod list
 * and both pushed documents. */
bool it_wait_ready(int port, int timeout_ms);

void it_sleep_ms(int ms);

/* Returns milliseconds on the monotonic clock, for a case that compares a
 * result with how long the run actually took. */
long long it_now_ms(void);

/* -------------------------------------------------------------- metrics -- */

/* Reads a counter or gauge from the agent's /metrics endpoint into *out.
 * `name` is a family name with optional labels, for example
 * logagent_sink_sent_total{sink="loki"}. Every series of the family that has
 * all the given labels matches, and their values are summed. Returns false if
 * no series matches or the scrape fails. */
bool it_metric(int port, const char *name, unsigned long long *out);

/* Polls until the metric is at least `want`. Returns false if the value stays
 * unchanged for timeout_ms. A `want` of 0 always fails, because such a check
 * could never fail. */
bool it_wait_metric(int port, const char *name, unsigned long long want, int timeout_ms);

/* Polls every 100 ms until the metric exists and is below `want`. For a gauge
 * that should come back down, such as a staleness that recovers or a queue
 * that drains. Unlike the waits above, timeout_ms is a fixed deadline that
 * LOGAGENT_ITEST_TIMEOUT_SCALE does not stretch. */
bool it_wait_metric_below(int port, const char *name, unsigned long long want, int timeout_ms);

/* Sends one HTTP/1.0 GET to the telemetry server. Returns the whole response,
 * status line included, or nullptr if the connection fails. The caller frees
 * it. */
char *it_http_get(int port, const char *path);

/* Returns the status code of a GET, or 0 if no response arrived. */
int it_http_status(int port, const char *path);

/* Sends exactly these bytes and returns the whole response, or nullptr if the
 * connection fails. Stores the status code in *out_status, or 0 if there is
 * none. For requests that a well-behaved client would not send. The caller
 * frees the response. */
char *it_http_raw(int port, const char *request, size_t len, int *out_status);

/* Returns a socket connected to 127.0.0.1:port, or -1. Sends nothing. For
 * cases that test how the listener handles a client that never sends a
 * request. The caller closes it. */
int it_dial(int port);

/* Writes one byte every `gap_ms` until the server closes the connection or
 * `budget_ms` runs out. Returns about how many milliseconds passed before the
 * close, or -1 if the connection was still open at the end. */
int it_dribble_until_closed(int fd, int gap_ms, int budget_ms);

/* ------------------------------------------------------------ stub sink --
 *
 * A minimal HTTP server in a forked child. It produces failures that a real
 * Loki does not produce on demand: a server that returns 503 for a while, one
 * that returns 400 forever, one that reads the request and never responds.
 *
 * It does not decode the payload. scripts/loki-check.sh checks the payload
 * against a real Loki. The stub tests how the agent behaves when the server
 * misbehaves, which no real server reproduces reliably.
 */

/* The kind of server the stub imitates. IT_STUB_HTTP responds to every
 * request in the same way. IT_STUB_METADATA serves the GCE metadata server's
 * paths, which is the only way to test the Cloud Logging sink without a
 * Google project. */
typedef enum {
    IT_STUB_HTTP = 0,
    IT_STUB_METADATA,
    /* Serves the pod LIST from it_stub_set_pods() and the pod watch from
     * it_stub_set_watch(). After the watch events, the stub closes the
     * connection. A real apiserver also closes watches, at times of its own
     * choosing. */
    IT_STUB_APISERVER,
    /* Serves HTTP/2 and gRPC, for the gRPC transport of the Cloud Logging and
     * OTLP sinks. It uses the server side of the same nghttp2 library as the
     * agent. So the client gets responses from a real HPACK encoder and frame
     * layer, not from bytes written by hand.
     *
     * It speaks plaintext h2 without an Upgrade, as the agent does when a gRPC
     * endpoint has an http:// url. */
    IT_STUB_GRPC,
    /* Accepts up to 32 connections at once and holds each request for
     * it_stub_answer_after() before it responds. This imitates a remote
     * server with several requests pending at the same time, which the
     * serial stubs cannot do. Responds with the status from
     * it_stub_respond(): 200 with "{}", 204 with no body, or an error. Keeps
     * the connection open. A 200 carries the body from it_stub_set_reply()
     * instead, or no body if that is "(nothing)". The stub records the most
     * requests it held at once, and how often a needle occurs in the bodies
     * it accepted. */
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
    int          status; /* last status passed to it_stub_respond */
    int          ttl;    /* metadata mode: token lifetime, seconds */
} it_stub;

/* Special status values for it_stub_respond. */
#define IT_STUB_HANG  0  /* read the request, never respond */
#define IT_STUB_RESET (-1) /* close the connection without a response */
#define IT_STUB_INTERIM (-2) /* send 100 Continue, then 204 */
#define IT_STUB_EARLY (-3) /* send 413 after the headers, never read the body */
/* Reads the body in reads 10 ms apart, through a receive window small enough
 * that the client has to wait (under 2 MB/s), then responds 200. The upload
 * outlasts a short request timeout but never goes quiet. The 10 ms steps
 * follow the clock. If the stub is kept off the CPU, it then does the reads
 * that came due at once. So the upload takes as long on a busy runner as on
 * an idle one. Valid only as the status a stub is started with, because the
 * window is set on the listening socket. The client's kernel still buffers a
 * few megabytes before its writes block, so a body meant to upload slowly
 * must be well past that size. */
#define IT_STUB_SLOW (-4)
/* Responds 503 to the first request as soon as its headers arrive, without
 * reading the body and without Connection: close. Then keeps the connection
 * open without reading from it until the client closes it or 15 s pass, and
 * responds 200 from then on. Uses the same small receive window as
 * IT_STUB_SLOW, so it is likewise valid only as the status a stub is started
 * with. A large enough body is still being written when the 503 arrives, so
 * the client is left with a connection that carries half a request. */
#define IT_STUB_EARLY_HELD (-5)

bool it_stub_start(it_stub *s, int port, const char *dir, int status);

/* Starts a stub in the given mode on 127.0.0.1:port, with the initial
 * `status`. it_stub_start() does the same in IT_STUB_HTTP mode. `dir` must
 * differ between stubs that run at the same time, because each stub keeps
 * its control and log files there. Returns false if the port cannot be bound
 * or fork fails. */
bool it_stub_start_mode(it_stub *s, int port, const char *dir, int status, it_stub_mode mode);

/* Copies the body of the last request the stub finished reading into `out`,
 * truncated to cap - 1 bytes and NUL-terminated. Returns the number of bytes
 * copied. */
size_t it_stub_last_body(const it_stub *s, char *out, size_t cap);

/* Copies the value of header `name` from the same request into `out`, with
 * the surrounding whitespace trimmed. `name` is matched case-insensitively.
 * Returns false if the request did not have the header. */
bool it_stub_last_header(const it_stub *s, const char *name, char *out, size_t cap);

/* gRPC mode: returns whether the same request sent header `name` as
 * never-indexed, so that HPACK keeps no copy of it. `name` is lower case, as
 * in HTTP/2. */
bool it_stub_last_never_indexed(const it_stub *s, const char *name);

/* Copies the path of the same request, query string included, into `out`.
 * Returns false if no request has arrived yet or the path does not fit. */
bool it_stub_last_path(const it_stub *s, char *out, size_t cap);

/* Metadata mode: sets the lifetime (expires_in) of the access tokens the stub
 * issues. A small value lets a test check token refresh without waiting an
 * hour. */
void it_stub_token_ttl(it_stub *s, int seconds);

/* Metadata mode: from token number `from` on, each access token contains a
 * line break followed by a header, which no request may carry. 0, the
 * default, issues valid tokens. */
void it_stub_token_break(it_stub *s, unsigned from);

/* Metadata mode: adds `bytes` characters to every access token issued from
 * now on, to make a token longer than a header can hold. */
void it_stub_token_pad(it_stub *s, unsigned bytes);

/* Metadata mode: returns how many access tokens the stub has issued. */
unsigned it_stub_tokens_issued(const it_stub *s);

/* Sets the response body, for a case that checks the body that comes back.
 * For example, a Cloud Logging partialSuccess report is a 200 whose body
 * carries the result. When unset, the stub sends its own placeholder. In gRPC
 * mode this is the response message, which the stub frames. When unset, the
 * gRPC message is empty.
 *
 * The name is "reply", not "body", because stub.body is the file where the
 * stub records the request body for it_stub_last_body(). */
void it_stub_set_reply(const it_stub *s, const char *json);
/* Makes the stub respond to a _bulk request per document. A document whose
 * action line or source contains `needle` gets `status` and an error of
 * `type`. The others get 201. A status of 0 turns this off. Applies only
 * while the stub responds 200. */
void it_stub_bulk_rule(const it_stub *s, int status, const char *type, const char *needle);

/* Makes the response body `n` bytes of filler, for a case about a response
 * longer than the client accepts. In gRPC mode this is the length of the
 * response message. 0 restores the usual response. */
void it_stub_reply_bytes(const it_stub *s, unsigned long long n);

/* HTTP mode: ways to cut a response short after its head and 100 bytes of
 * body. A client must tell each of them apart from a complete response. */
typedef enum {
    IT_CUT_NONE,
    IT_CUT_CLOSE,   /* Content-Length set, then the connection closes */
    IT_CUT_CHUNKED, /* chunked body, the connection closes inside a chunk */
    IT_CUT_RESET,   /* no length, the body ends with a connection reset */
    IT_CUT_HOLD,    /* Content-Length set, then nothing more until the
                     * client closes the connection */
} it_cut;
void it_stub_cut_answer(it_stub *s, it_cut how);

/* Apiserver mode: sets the body of every pod LIST. It can be changed while
 * the stub runs. */
void it_stub_set_pods(const it_stub *s, const char *json);

/* Apiserver mode: set other LIST pages, for a case that checks which path a
 * LIST took. `next` is served to a request with a continue token. `cached` is
 * served to a request with resourceVersion=0, which a real apiserver serves
 * whole from its watch cache, ignoring `limit`. Both fall back to the
 * it_stub_set_pods() body when unset. */
void it_stub_set_pods_next(const it_stub *s, const char *json);
void it_stub_set_pods_cached(const it_stub *s, const char *json);

/* Apiserver mode: sets the single ConfigMap the stub serves, with
 * `overrides_yaml` as its `data` entry `overrides.yaml`. nullptr deletes it.
 * The stub accepts only GET for it. Each call increases the object's
 * resourceVersion by one. */
void it_stub_set_configmap(it_stub *s, const char *overrides_yaml);
/* Sets the resourceVersion that the ConfigMap is served with from now on. */
void it_stub_set_configmap_version(it_stub *s, unsigned long rv);

/* Apiserver mode: sets the newline-delimited events that a pod watch
 * returns before the stub closes it. They can be changed while the stub
 * runs. */
void it_stub_set_watch(const it_stub *s, const char *ndjson);

/* Apiserver mode: responds to every pod watch with `status`, while lists are
 * still served. This is how a role with `list` but not `watch` behaves. 0,
 * the default, serves the watch. */
void it_stub_refuse_watch(const it_stub *s, int status);

/* Apiserver mode: serves `count` generated pods, each with an annotation of
 * `annotation_bytes` bytes. Pages them like the apiserver. A consistent read
 * gets `limit` pods and a continue token. A resourceVersion=0 read gets all
 * of them at once. */
void it_stub_set_fat_pods(const it_stub *s, unsigned count, unsigned annotation_bytes);

/* Apiserver mode: responds with `status` to every page of a pod LIST after
 * the first, so the list fails part way through. */
void it_stub_refuse_continued_lists(const it_stub *s, int status);
/* Apiserver mode: a pod watch returns only the events newer than the
 * resourceVersion it was opened at, as the real apiserver does. Off by
 * default, because most cases set events without caring about versions. */
void it_stub_watch_by_version(const it_stub *s);

/* Apiserver mode: responds to the pod LIST with `status` while the watch is
 * still served, like an apiserver whose lists fail but whose watches work.
 * 0, the default, serves the list. */
void it_stub_refuse_lists(const it_stub *s, int status);

/* Apiserver mode: responds with `status` to every LogConfig list and watch,
 * while pods and the ConfigMap are still served. This is how a role that lost
 * its rights on the resource behaves. 0 serves them again. */
void it_stub_refuse_logconfigs(const it_stub *s, int status);

/* Apiserver mode: returns how many pod watch requests the stub received,
 * refused ones included. */
unsigned it_stub_watches(const it_stub *s);

/* Returns how many connections the stub accepted (HTTP, gRPC and parallel
 * modes). Use it to check connection reuse. it_stub_requests() cannot show
 * reuse, because a client that reconnects for every call makes just as many
 * requests. */
unsigned it_stub_connections(const it_stub *s);

/* Apiserver mode: namespaces at /api/v1/namespaces. it_stub_set_namespaces()
 * sets the NamespaceList JSON for the LIST, which is empty until one is set.
 * A watch ends as soon as it starts, so a list set later is seen at the
 * client's next resync. it_stub_refuse_namespaces() makes list and watch
 * respond with `status`, like a role without access to the resource. 0
 * serves them again. it_stub_namespace_lists() returns how many LISTs were
 * served. */
void     it_stub_set_namespaces(const it_stub *s, const char *json);
void     it_stub_refuse_namespaces(const it_stub *s, int status);
unsigned it_stub_namespace_lists(const it_stub *s);

/* Apiserver mode: the LogConfig API at /apis/logagent.dev/. Until a
 * LogConfigList JSON is set, a LIST returns 404, as when the CRD is not
 * installed. Status patches are recorded verbatim, one per line, and
 * counted. */
void     it_stub_set_logconfigs(const it_stub *s, const char *json);
/* Responds to the LogConfig LIST with `status`, whatever is set, as for a
 * role that lost the verb. 0 serves it again. it_stub_logconfig_lists()
 * returns how many LogConfig LISTs were received, whatever the response. */
void     it_stub_refuse_logconfig_list(const it_stub *s, int status);
unsigned it_stub_logconfig_lists(const it_stub *s);
/* Like it_stub_refuse_logconfig_list(), but only for the first `times`
 * LISTs the stub receives. Later ones are served. For a refusal that must end
 * between two specific requests, which a case cannot time from outside. */
void     it_stub_refuse_first_logconfig_lists(const it_stub *s, int status, unsigned times);
/* Holds LogConfig LIST number `nth`, counted from 1, without a response
 * until the case calls this again with 0. The client stays in the state the
 * earlier responses left it in, so the case can inspect it there.
 * it_stub_logconfig_lists() counts the LIST as soon as it is held. The stub
 * serves nothing else meanwhile. */
void     it_stub_hold_logconfig_list(const it_stub *s, unsigned nth);
/* Sets newline-delimited LogConfig watch events. This is the fast way to
 * change LogConfigs during a run, because the client opens a new watch
 * within 250 ms of a stream ending, while a relist waits for the resync
 * timer. Each event is served once, then removed. Keep the list consistent
 * with the events, because a resync can still happen, and it reads the
 * list. */
void     it_stub_set_logconfig_watch(const it_stub *s, const char *ndjson);
unsigned it_stub_logconfig_statuses(const it_stub *s);
/* Apiserver mode: responds with `status` to every LogConfig status write, as
 * for a role without patch on logconfigs/status. 0, the default, accepts
 * them. */
void     it_stub_logconfig_status_refuse(const it_stub *s, int status);
size_t   it_stub_logconfig_status_body(const it_stub *s, char *out, size_t cap);

/* gRPC mode: sets the gRPC status of the response, and an optional
 * serialized google.rpc.Status to send as grpc-status-details-bin. Cloud
 * Logging reports the individual entries it rejected this way, and this is
 * the only way a test can reach that code path. Pass nullptr details to send
 * none. A negative status sends no grpc-status.
 *
 * This is the gRPC status, not the HTTP status. it_stub_respond() still sets
 * the HTTP status. Setting it to anything but 200 in this mode tests the path
 * where a proxy responded instead of the service. */
void it_stub_grpc_reply(it_stub *s, int grpc_status, const void *details, size_t details_len);
/* The largest details it_stub_grpc_reply() accepts. More fails the test. */
static constexpr size_t IT_GRPC_DETAILS_MAX = 1024 * 1024;

/* gRPC mode: responds to a call when the first part of its message arrives,
 * before the rest. After the response is sent, the stub closes its side of
 * the connection without reading the rest. It grants no flow-control window
 * past the first 64 KB, so a longer request is still being sent when the
 * response arrives. */
void it_stub_grpc_early(it_stub *s, bool on);

/* gRPC mode: sends a Trailers-Only response. That is a single HEADERS frame
 * with :status, content-type, grpc-status and any status details, and no
 * body. A server sends this when it rejects a call outright. The client
 * handles it on a different code path than a status that arrives after a
 * message. */
void it_stub_grpc_trailers_only(it_stub *s, bool yes);

/* gRPC mode: adds one response header, x-long, whose value is `bytes` long
 * both on the wire and after decoding. 0 sends none. */
static constexpr size_t IT_GRPC_LONG_HEADER_MAX = 2 * 1024 * 1024;
void it_stub_grpc_long_header(it_stub *s, size_t bytes);

/* gRPC mode: sends `headers` filler response headers before the body, so
 * that the trailers with grpc-status arrive after them. This imitates a proxy
 * that adds its own headers, for a client with a fixed-size header table. */
void it_stub_grpc_header_pad(it_stub *s, int headers);

/* gRPC mode: adds a grpc-retry-pushback-ms trailer with `ms_text` to every
 * response. The text is sent as is, so a scenario can send a value that does
 * not fit in any integer. Empty or nullptr sends none. */
void it_stub_grpc_pushback(it_stub *s, const char *ms_text);

/* gRPC mode: ends the stream with RST_STREAM(REFUSED_STREAM) instead of a
 * response, as a server does after it sent GOAWAY. The stream ends inside
 * the client's receive callback, without a result. */
void it_stub_grpc_reset_stream(it_stub *s, bool yes);

/* gRPC mode: the same with NO_ERROR. A server may send that only after a
 * complete response. Here it comes before any response, as from a server or
 * proxy that violates RFC 9113. */
void it_stub_grpc_end_unanswered(it_stub *s, bool yes);

/* gRPC mode: reads every call completely and never responds, but sends the
 * client a PING whenever the connection was idle for `every_ms`. This
 * imitates a server that keeps the connection alive but never finishes the
 * call. 0 responds again. */
void it_stub_grpc_hold_pinging(it_stub *s, int every_ms);

/* gRPC mode: reads the whole call and, instead of a response, sends a frame
 * the protocol forbids, a connection-level WINDOW_UPDATE with an increment
 * of 0. Then keeps the connection open and reads until the client closes
 * it. */
void it_stub_grpc_bad_frame(it_stub *s, bool yes);

/* Sets the status the stub sends to later requests. A request already held
 * by IT_STUB_HANG stays held. */
void it_stub_respond(it_stub *s, int status);

/* Rejects every request with a body larger than `bytes` with `status`, as
 * Loki rejects a push over its message size limit. With 500, the body is
 * Loki's own message with the limit, "grpc: received message larger than max
 * (N vs. M)". With any other status, the body is the stub's usual
 * placeholder, without the limit. Smaller requests get the usual response. 0
 * turns this off. */
void it_stub_max_body(it_stub *s, unsigned long long bytes, int status);

/* HTTP mode: adds one header of `bytes` bytes to responses, and sends the
 * head in two parts 200 ms apart. A client then holds more than a head's
 * worth of bytes, but not yet the end of the head. 0 turns this off. */
void it_stub_header_bytes(it_stub *s, unsigned long bytes);

/* HTTP mode: for the next `n` requests that arrive on a connection that
 * already carried a response, reads the request and closes the connection
 * without a response. This imitates a server whose idle timeout closed a
 * kept connection while the client's next request was on the wire. While
 * this is active, a 204 response omits the Connection: close that the
 * stub's other responses send, so that the client keeps the connection.
 * it_stub_kept_dropped() returns how many requests were dropped. */
void     it_stub_drop_kept(it_stub *s, unsigned long n);
unsigned it_stub_kept_dropped(const it_stub *s);

/* HTTP mode: a 204 keeps its connection open, as a real server does. The
 * stub closes a kept connection that is idle for `idle_ms`. If `say` is set,
 * the response announces this in a Keep-Alive header, in whole seconds.
 * it_stub_client_closed() and it_stub_server_closed() count which side
 * closed each kept connection. 0 turns this off. */
void     it_stub_keep_conns(it_stub *s, unsigned long idle_ms, bool say);
/* HTTP mode: from now on, a 429 or 503 response carries Retry-After:
 * `seconds`. 0, the default, sends no Retry-After. */
void     it_stub_retry_after(it_stub *s, unsigned long seconds);
unsigned it_stub_client_closed(const it_stub *s);
unsigned it_stub_server_closed(const it_stub *s);

/* IT_STUB_PARALLEL only. Sets how long a request is held before the stub
 * responds, for requests that arrive from now on. */
void it_stub_answer_after(const it_stub *s, int ms);
/* Returns the largest number of requests held at the same time. */
unsigned it_stub_most_at_once(const it_stub *s);
/* IT_STUB_PARALLEL only. Counts the occurrences of `needle` in the body of
 * every request answered with a 2xx from now on. it_stub_counted() returns
 * the total. If the needle occurs once per entry, the total is the number of
 * entries the server accepted, and an entry sent twice counts twice. */
void          it_stub_count(const it_stub *s, const char *needle);
unsigned long it_stub_counted(const it_stub *s);

/* IT_STUB_PARALLEL only. Holds the first request the stub receives for `ms`,
 * whatever the delay for the others. The oldest batch is then still pending
 * while later ones get responses. The position the agent saves on disk must
 * stay correct when responses arrive in this order. */
void it_stub_first_takes(const it_stub *s, int ms);
/* Saves the body of every request answered with a 2xx from now on, in order.
 * it_stub_kept() returns all of them, each followed by a newline, as one
 * NUL-terminated string with its length in *len. The caller frees it. Works
 * in the parallel stub and in the HTTP, metadata and apiserver modes. */
void  it_stub_keep(const it_stub *s);
char *it_stub_kept(const it_stub *s, size_t *len);
/* Returns kept body number `n` (from 0) alone, with its length in *len, or
 * nullptr past the last one. The caller frees it. */
char *it_stub_kept_body(const it_stub *s, unsigned n, size_t *len);
/* Copies one header of the request that carried kept body `n`, as
 * it_stub_last_header() does for the last request. Not in the parallel
 * stub. */
bool it_stub_kept_header(const it_stub *s, unsigned n, const char *name, char *out, size_t cap);

/* These return the number of requests fully received so far, and the total
 * body bytes in them. it_stub_wait_requests() polls until at least `want`
 * have arrived, and fails if the count stays unchanged for timeout_ms. */
unsigned it_stub_requests(const it_stub *s);
unsigned long long it_stub_body_bytes(const it_stub *s);
bool     it_stub_wait_requests(const it_stub *s, unsigned want, int timeout_ms);

void it_stub_stop(it_stub *s);

#endif /* LOGAGENT_ITLIB_H */
