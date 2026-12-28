#ifndef LOGAGENT_ITLIB_H
#define LOGAGENT_ITLIB_H

#include <stddef.h>
#include <sys/types.h>

char *it_tmpdir(void);
void  it_rmtree(const char *path);
int   it_mkdirs(const char *path);

char *it_make_container_dir(const char *root, const char *ns, const char *pod, const char *uid,
                            const char *container, const char *filename);

int    it_append(const char *path, const void *data, size_t len);
int    it_write_file(const char *path, const char *text);
char  *it_read_file(const char *path);
int    it_truncate(const char *path, off_t len);
size_t it_file_size(const char *path);

int it_append_cri(const char *path, const char *ts, const char *stream, const char *tag,
                  const char *msg);

typedef struct {
    pid_t pid;
    char *stderr_path;
} it_proc;

int  it_spawn(it_proc *p, char *const argv[], const char *stderr_path);
void it_next_spawn_nofile(unsigned long soft, unsigned long hard);
int  it_signal(const it_proc *p, int sig);
int  it_wait(it_proc *p, int timeout_ms);
void it_kill(it_proc *p);

typedef struct {
    char **line;
    size_t count;
} it_lines;

it_lines it_read_lines(const char *path);
void     it_free_lines(it_lines *l);
size_t   it_count_lines(const char *path);
bool it_wait_lines(const char *path, size_t want, int timeout_ms);
void it_wait_settled(const char *path, int quiet_ms, int timeout_ms);

char *it_json_str(const char *line, const char *key);
bool it_json_true(const char *line, const char *key);

bool it_wait_port(int port, int timeout_ms);

bool it_port_is_pids(int port, pid_t pid);

bool it_wait_ready(int port, int timeout_ms);

void it_sleep_ms(int ms);

long long it_now_ms(void);

bool it_metric(int port, const char *name, unsigned long long *out);

bool it_wait_metric(int port, const char *name, unsigned long long want, int timeout_ms);

bool it_wait_metric_below(int port, const char *name, unsigned long long want, int timeout_ms);

char *it_http_get(int port, const char *path);

int it_http_status(int port, const char *path);

char *it_http_raw(int port, const char *request, size_t len, int *out_status);

int it_dial(int port);

int it_dribble_until_closed(int fd, int gap_ms, int budget_ms);

typedef enum {
    IT_STUB_HTTP = 0,
    IT_STUB_METADATA,
    IT_STUB_APISERVER,
    IT_STUB_GRPC,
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
    int          status;
    int          ttl;
} it_stub;

#define IT_STUB_HANG  0
#define IT_STUB_RESET (-1)
#define IT_STUB_INTERIM (-2)
#define IT_STUB_EARLY (-3)
#define IT_STUB_SLOW (-4)
#define IT_STUB_EARLY_HELD (-5)

bool it_stub_start(it_stub *s, int port, const char *dir, int status);

bool it_stub_start_mode(it_stub *s, int port, const char *dir, int status, it_stub_mode mode);

size_t it_stub_last_body(const it_stub *s, char *out, size_t cap);

bool it_stub_last_header(const it_stub *s, const char *name, char *out, size_t cap);

bool it_stub_last_never_indexed(const it_stub *s, const char *name);

bool it_stub_last_path(const it_stub *s, char *out, size_t cap);

void it_stub_token_ttl(it_stub *s, int seconds);

void it_stub_token_break(it_stub *s, unsigned from);

void it_stub_token_pad(it_stub *s, unsigned bytes);

unsigned it_stub_tokens_issued(const it_stub *s);

void it_stub_set_reply(const it_stub *s, const char *json);
void it_stub_bulk_rule(const it_stub *s, int status, const char *type, const char *needle);

void it_stub_reply_bytes(const it_stub *s, unsigned long long n);

typedef enum {
    IT_CUT_NONE,
    IT_CUT_CLOSE,
    IT_CUT_CHUNKED,
    IT_CUT_RESET,
    IT_CUT_HOLD,
} it_cut;
void it_stub_cut_answer(it_stub *s, it_cut how);

void it_stub_set_pods(const it_stub *s, const char *json);

void it_stub_set_pods_next(const it_stub *s, const char *json);
void it_stub_set_pods_cached(const it_stub *s, const char *json);

void it_stub_set_configmap(it_stub *s, const char *overrides_yaml);
void it_stub_set_configmap_version(it_stub *s, unsigned long rv);

void it_stub_set_watch(const it_stub *s, const char *ndjson);

void it_stub_refuse_watch(const it_stub *s, int status);

void it_stub_set_fat_pods(const it_stub *s, unsigned count, unsigned annotation_bytes);

void it_stub_refuse_continued_lists(const it_stub *s, int status);
void it_stub_watch_by_version(const it_stub *s);

void it_stub_refuse_lists(const it_stub *s, int status);

void it_stub_refuse_logconfigs(const it_stub *s, int status);

unsigned it_stub_watches(const it_stub *s);

unsigned it_stub_connections(const it_stub *s);

void     it_stub_set_namespaces(const it_stub *s, const char *json);
void     it_stub_refuse_namespaces(const it_stub *s, int status);
unsigned it_stub_namespace_lists(const it_stub *s);

void     it_stub_set_logconfigs(const it_stub *s, const char *json);
void     it_stub_refuse_logconfig_list(const it_stub *s, int status);
unsigned it_stub_logconfig_lists(const it_stub *s);
void     it_stub_refuse_first_logconfig_lists(const it_stub *s, int status, unsigned times);
void     it_stub_hold_logconfig_list(const it_stub *s, unsigned nth);
void     it_stub_set_logconfig_watch(const it_stub *s, const char *ndjson);
unsigned it_stub_logconfig_statuses(const it_stub *s);
void     it_stub_logconfig_status_refuse(const it_stub *s, int status);
size_t   it_stub_logconfig_status_body(const it_stub *s, char *out, size_t cap);

void it_stub_grpc_reply(it_stub *s, int grpc_status, const void *details, size_t details_len);
static constexpr size_t IT_GRPC_DETAILS_MAX = 1024 * 1024;

typedef enum {
    IT_GRPC_PLAIN,
    IT_GRPC_GZIPPED,
    IT_GRPC_PACKED_OTHERWISE,
    IT_GRPC_CUT_SHORT,
} it_grpc_message;
void it_stub_grpc_message(it_stub *s, it_grpc_message how);

void it_stub_grpc_early(it_stub *s, bool on);

void it_stub_grpc_trailers_only(it_stub *s, bool yes);

static constexpr size_t IT_GRPC_LONG_HEADER_MAX = 2 * 1024 * 1024;
void it_stub_grpc_long_header(it_stub *s, size_t bytes);

void it_stub_grpc_header_pad(it_stub *s, int headers);

void it_stub_grpc_pushback(it_stub *s, const char *ms_text);

void it_stub_grpc_reset_stream(it_stub *s, bool yes);

void it_stub_grpc_end_unanswered(it_stub *s, bool yes);

void it_stub_grpc_hold_pinging(it_stub *s, int every_ms);

void it_stub_grpc_bad_frame(it_stub *s, bool yes);

void it_stub_respond(it_stub *s, int status);

void it_stub_max_body(it_stub *s, unsigned long long bytes, int status);
void it_stub_max_says(it_stub *s, int grpc_status, const char *text);

void it_stub_header_bytes(it_stub *s, unsigned long bytes);

void     it_stub_drop_kept(it_stub *s, unsigned long n);
unsigned it_stub_kept_dropped(const it_stub *s);

void     it_stub_keep_conns(it_stub *s, unsigned long idle_ms, bool say);
void     it_stub_retry_after(it_stub *s, unsigned long seconds);
unsigned it_stub_client_closed(const it_stub *s);
unsigned it_stub_server_closed(const it_stub *s);

void it_stub_answer_after(const it_stub *s, int ms);
void it_stub_gather(const it_stub *s, unsigned at_once);
unsigned it_stub_most_at_once(const it_stub *s);
void          it_stub_count(const it_stub *s, const char *needle);
unsigned long it_stub_counted(const it_stub *s);

void it_stub_first_takes(const it_stub *s, int ms);
void  it_stub_keep(const it_stub *s);
char *it_stub_kept(const it_stub *s, size_t *len);
char *it_stub_kept_body(const it_stub *s, unsigned n, size_t *len);
bool it_stub_kept_header(const it_stub *s, unsigned n, const char *name, char *out, size_t cap);

unsigned it_stub_requests(const it_stub *s);
unsigned long long it_stub_body_bytes(const it_stub *s);
bool     it_stub_wait_requests(const it_stub *s, unsigned want, int timeout_ms);

void it_stub_stop(it_stub *s);

#endif
