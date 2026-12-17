#include "cpstore.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"
#include "json.h"
#include "log.h"
#include "metrics.h"
#include "util.h"

#define CPSTORE_DEFAULT_HOST "kubernetes.default.svc"
static constexpr int CPSTORE_DEFAULT_PORT = 443;
#define CPSTORE_CA_FILE      "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
#define CPSTORE_TOKEN        "/var/run/secrets/kubernetes.io/serviceaccount/token"

/* A ConfigMap cannot be larger than 1 MiB. The extra room is for the rest of
 * the object (other keys, annotations, managed fields), which is received but
 * not used. */
static constexpr unsigned CPSTORE_MAX_BYTES = 2u * 1024u * 1024u;

/* The request timeout. Long enough for a slow apiserver. */
static constexpr int CPSTORE_TIMEOUT_MS = 15000;

/* Room for a resourceVersion and its NUL. An object with a longer
 * resourceVersion is rejected as unusable. */
static constexpr unsigned CPSTORE_VERSION_BYTES = 32;

typedef enum {
    CPS_IDLE,
    CPS_READING,
} cpstore_state;

struct cpstore {
    evloop      *loop;
    http_client *http;

    char     host[256];
    uint16_t port;
    char    *ca_file;
    char    *token_file;
    bool     insecure;
    bool     plaintext;
    char     token[8192];
    /* note_error() logged a failure, and no read has succeeded since. */
    bool     erring;
    /* The last read failed. It returned neither the object nor a 404. */
    bool     read_failing;
    char     auth[8192 + 16];

    char ns[256];
    char name[256];
    char key[256];
    char item_path[1024]; /* .../configmaps/<name> */

    buf      text;
    /* The object's resourceVersion. "" if it was never read or does not
     * exist. */
    char     rv[CPSTORE_VERSION_BYTES];
    /* While the object does not exist: the last resourceVersion read plus
     * one, which stamps the empty document. "" if no version was read. */
    char     gone_rv[CPSTORE_VERSION_BYTES];
    uint32_t generation;
    bool     ready;
    char     err[256];

    cpstore_document document;
    const char      *what; /* the document's name in log messages */
    cpstore_state    state;
    uint64_t      poll_ms;
    uint64_t      next_poll_ms;

    void (*observer)(void *ud);
    void *observer_ud;

    /* Memory for parsing one apiserver response. Reset before each parse. */
    arena scratch;

    metric *m_reads;
    metric *m_errors;
    metric *m_generation;
};

/* ----------------------------------------------------------------- auth -- */

static bool read_token(cpstore *s)
{
    if (!s->token_file || !*s->token_file) {
        s->token[0] = '\0';
        return true;
    }
    /* Read the token again for every request, as k8s.c does. A projected
     * token is rotated in place, and a token cached at startup stops working
     * an hour later. */
    return token_file_read(s->token_file, s->token, sizeof(s->token));
}

/* Fills `hdrs` with at most `cap` headers: Accept, Authorization if there is
 * a token, and Content-Type if `body_type` is not nullptr. Returns the number
 * of headers. */
static size_t auth_headers(cpstore *s, http_header *hdrs, size_t cap, const char *body_type)
{
    size_t n = 0;
    if (n < cap)
        hdrs[n++] = (http_header){ "Accept", "application/json" };
    if (s->token[0] && n < cap) {
        snprintf(s->auth, sizeof(s->auth), "Bearer %s", s->token);
        hdrs[n++] = (http_header){ "Authorization", s->auth };
    }
    if (body_type && n < cap)
        hdrs[n++] = (http_header){ "Content-Type", body_type };
    return n;
}

/* ---------------------------------------------------------------- state -- */

LA_PRINTF(2, 3) static void note_error(cpstore *s, const char *fmt, ...);

/* Records a failed read. Every failure is counted. The first failure in a row
 * is logged as a warning and later ones at debug level. The warning matters
 * because an override store that cannot read keeps the control plane from
 * becoming ready. */
static void note_error(cpstore *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s->err, sizeof(s->err), fmt, ap);
    va_end(ap);
    metric_inc(s->m_errors);
    if (!s->erring)
        log_warn("%s: %s; trying again every %llus", s->what, s->err,
                 (unsigned long long)(s->poll_ms / 1000));
    else
        log_debug("%s: %s", s->what, s->err);
    s->erring = true;
}

/* Records a successful read of the ConfigMap, which ends a run of failures. */
static void note_read(cpstore *s)
{
    if (s->erring)
        log_info("%s: %s/%s is read again", s->what, s->ns, s->name);
    s->erring = false;
    s->err[0] = '\0';
}

/* Stores the document from the object the apiserver returned. This is the
 * only place where the stored copy changes. Returns false if the response is
 * unusable, and `s->err` holds the reason. */
static bool adopt(cpstore *s, const char *body, size_t len)
{
    arena_reset(&s->scratch);
    json_value *o = json_parse_object(&s->scratch, body, len);
    if (!o) {
        note_error(s, "the apiserver's answer was not a JSON object");
        return false;
    }

    const json_value *meta = json_object_get(o, "metadata");
    char              rv[sizeof(s->rv)];
    if (!jstr_copy(rv, sizeof(rv), jstr_of(json_object_get(meta, "resourceVersion")))) {
        note_error(s, "the ConfigMap carried no usable resourceVersion");
        return false;
    }

    /* Accept any version. A GET without a resourceVersion is a consistent
     * read, so a lower version means etcd was restored from a snapshot.
     * Agents that hold the higher version accept the lower one after
     * DOCGUARD_PATIENCE_MS (docguard.h). */
    jstr        text = { nullptr, 0 };
    const json_value *data = json_object_get(o, "data");
    if (data)
        text = jstr_of(json_object_get(data, s->key));

    bool changed = text.len != s->text.len ||
                   (text.len && memcmp(text.s, s->text.p, text.len) != 0);
    /* The version can change while the text stays the same, for example when
     * a label is added or another key is edited. That change is sent too.
     * Otherwise an agent that has the text at the new version would treat
     * this copy as older and delay it (docguard.h). */
    bool moved = strcmp(rv, cpstore_document_version(s)) != 0;

    str_copy(s->rv, sizeof(s->rv), rv);
    s->gone_rv[0] = '\0';
    s->ready      = true;
    note_read(s);

    if (!changed) {
        if (moved && s->observer)
            s->observer(s->observer_ud);
        return true;
    }

    /* Free the buffer instead of emptying it, so that a large document does
     * not keep its memory. */
    buf_free(&s->text);
    if (text.len && buf_append(&s->text, text.s, text.len) != 0) {
        note_error(s, "out of memory holding the document");
        return false;
    }
    s->generation++;
    metric_set(s->m_generation, s->generation);
    log_info("%s: %zu byte(s) at resourceVersion %s", s->what, s->text.len, s->rv);

    if (s->observer)
        s->observer(s->observer_ud);
    return true;
}

/* ----------------------------------------------------------------- read -- */

static void take_read(cpstore *s, const http_response *r)
{
    s->read_failing = true;
    if (!r->ok) {
        note_error(s, "cannot read the ConfigMap: %s", r->error ? r->error : "no reply");
        return;
    }
    if (r->status == 404) {
        /* A missing ConfigMap is the same as an empty document, and the store
         * is ready. The version is always cleared. The change is announced
         * only if there was text before or this is the first read. */
        s->read_failing = false;
        char was[sizeof(s->rv)];
        str_copy(was, sizeof(was), cpstore_document_version(s));
        bool announce = s->text.len || !s->ready;
        buf_free(&s->text);
        /* The deletion happened after the last version read, so the empty
         * document is stamped with that version plus one. An agent that has
         * this empty document then delays the old rules that a lagging
         * replica still sends (docguard.h). This also works across restarts,
         * because the agent saves the version with the document. */
        char    *end  = nullptr;
        uint64_t last = s->rv[0] ? strtoull(s->rv, &end, 10) : 0;
        if (s->rv[0] && end && *end == '\0' && last < UINT64_MAX)
            snprintf(s->gone_rv, sizeof(s->gone_rv), "%" PRIu64, last + 1);
        s->rv[0] = '\0';
        s->ready = true;
        if (!announce && strcmp(was, cpstore_document_version(s)) != 0 && s->observer)
            s->observer(s->observer_ud); /* same empty text, new version */
        if (announce) {
            s->generation++;
            metric_set(s->m_generation, s->generation);
            log_info("%s: configmap %s/%s does not exist%s", s->what, s->ns, s->name,
                     s->document == CPSTORE_OVERRIDES ? "; nothing is overridden" : "");
            if (s->observer)
                s->observer(s->observer_ud);
        }
        note_read(s);
        return;
    }
    if (r->status != 200) {
        note_error(s, "the apiserver refused to read %s/%s: HTTP %d", s->ns, s->name, r->status);
        return;
    }

    metric_inc(s->m_reads);
    s->read_failing = !adopt(s, r->body, r->body_len);
}

static void read_done(void *ud, const http_response *r)
{
    cpstore *s = ud;
    s->state   = CPS_IDLE;
    take_read(s, r);
}

static void start_read(cpstore *s, uint64_t now_ms)
{
    if (!read_token(s)) {
        note_error(s, "cannot read the service-account token from %s", s->token_file);
        s->read_failing = true;
        s->next_poll_ms = now_ms + s->poll_ms;
        return;
    }

    http_header hdrs[3];
    size_t      nh = auth_headers(s, hdrs, _Countof(hdrs), nullptr);

    s->state        = CPS_READING;
    s->next_poll_ms = now_ms + s->poll_ms;
    if (!http_request(s->http, "GET", s->item_path, hdrs, nh, nullptr, 0, read_done, s)) {
        s->state        = CPS_IDLE;
        s->read_failing = true;
        note_error(s, "could not start the read");
    }
}

/* ----------------------------------------------------------------- tick -- */

uint64_t cpstore_tick(cpstore *s, uint64_t now_ms)
{
    http_tick(s->http, now_ms);

    if (s->state == CPS_IDLE && now_ms >= s->next_poll_ms)
        start_read(s, now_ms);

    if (s->state != CPS_IDLE)
        return 100;
    return s->next_poll_ms > now_ms ? s->next_poll_ms - now_ms : 0;
}

/* ------------------------------------------------------------ accessors -- */

const char *cpstore_text(const cpstore *s, size_t *len)
{
    if (len)
        *len = s->text.len;
    return s->text.p ? s->text.p : "";
}

bool cpstore_ready(const cpstore *s)
{
    return s->ready;
}

bool cpstore_current(const cpstore *s)
{
    return s->ready && !s->read_failing;
}

bool cpstore_answered(const cpstore *s)
{
    return s->ready || s->read_failing;
}

uint32_t cpstore_generation(const cpstore *s)
{
    return s->generation;
}

const char *cpstore_document_version(const cpstore *s)
{
    return s->rv[0] ? s->rv : s->gone_rv;
}

void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud)
{
    s->observer    = fn;
    s->observer_ud = ud;
}

/* ------------------------------------------------------------- lifetime -- */

/* The log name and the metric names of each document. */
typedef struct {
    const char *what;
    const char *reads, *reads_help;
    const char *errors, *errors_help;
    const char *generation, *generation_help;
} document_names;

static const document_names DOCUMENTS[] = {
    [CPSTORE_OVERRIDES] = {
        "overrides",
        "logagent_cp_override_reads_total", "Override ConfigMap reads that succeeded.",
        "logagent_cp_override_errors_total", "Failed override reads.",
        "logagent_cp_override_generation", "Increments each time the override document changes.",
    },
    [CPSTORE_AGENT_CONFIG] = {
        "agent configuration",
        "logagent_cp_agent_config_reads_total", "Agent ConfigMap reads that succeeded.",
        "logagent_cp_agent_config_errors_total", "Failed agent ConfigMap reads.",
        "logagent_cp_agent_config_generation",
        "Increments each time the agents' configuration document changes.",
    },
};

static metric *counted(const char *name, metric_kind kind, const char *help)
{
    return name ? metrics_series(metrics_define(name, kind, help, nullptr), nullptr) : nullptr;
}

cpstore *cpstore_new(evloop *l, const cpstore_config *cfg)
{
    if ((size_t)cfg->document >= _Countof(DOCUMENTS)) {
        log_error("cpstore: no such document (%d)", (int)cfg->document);
        return nullptr;
    }
    const char *what = DOCUMENTS[cfg->document].what;
    if (!cfg->namespace_ || !*cfg->namespace_) {
        log_error("the %s store needs a namespace; set $POD_NAMESPACE from the Downward API",
                  what);
        return nullptr;
    }
    if (!cfg->name || !*cfg->name || !cfg->key || !*cfg->key) {
        log_error("the %s store needs a ConfigMap name and key", what);
        return nullptr;
    }

    cpstore *s = calloc(1, sizeof(*s));
    if (!s)
        return nullptr;

    s->loop      = l;
    s->document  = cfg->document;
    s->what      = what;
    s->insecure  = cfg->insecure;
    s->plaintext = cfg->plaintext;
    s->poll_ms   = cfg->poll_ms ? cfg->poll_ms : 5000;
    s->text      = (buf)BUF_INIT;
    arena_init(&s->scratch, 64 * 1024);

    str_copy(s->ns, sizeof(s->ns), cfg->namespace_);
    str_copy(s->name, sizeof(s->name), cfg->name);
    str_copy(s->key, sizeof(s->key), cfg->key);
    snprintf(s->item_path, sizeof(s->item_path), "/api/v1/namespaces/%s/configmaps/%s", s->ns,
             s->name);

    const char *host = CPSTORE_DEFAULT_HOST;
    uint16_t    port = CPSTORE_DEFAULT_PORT;
    char        hostbuf[256];

    if (cfg->endpoint && *cfg->endpoint) {
        const char *colon = strrchr(cfg->endpoint, ':');
        if (colon && colon[1]) {
            size_t n = (size_t)(colon - cfg->endpoint);
            if (n >= sizeof(hostbuf))
                n = sizeof(hostbuf) - 1;
            memcpy(hostbuf, cfg->endpoint, n);
            hostbuf[n] = '\0';
            host       = hostbuf;
            if (!parse_port(colon + 1, &port))
                log_warn("\"%s\" is not host:port with a port in 1-65535; using port %u",
                         cfg->endpoint, (unsigned)port);
        } else {
            host = cfg->endpoint;
        }
    } else {
        const char *env_host = getenv("KUBERNETES_SERVICE_HOST");
        const char *env_port = getenv("KUBERNETES_SERVICE_PORT");
        if (env_host && *env_host)
            host = env_host;
        if (env_port && *env_port)
            if (!parse_port(env_port, &port))
                log_warn("KUBERNETES_SERVICE_PORT \"%s\" is not a port; using %u", env_port,
                         (unsigned)port);
    }
    str_copy(s->host, sizeof(s->host), host);
    s->port = port;

    if (!s->plaintext) {
        const char *ca = cfg->ca_file ? cfg->ca_file : CPSTORE_CA_FILE;
        if (!(s->ca_file = strdup(ca)))
            goto fail;
    }
    const char *tok = cfg->token_file ? cfg->token_file : CPSTORE_TOKEN;
    if (*tok && !(s->token_file = strdup(tok)))
        goto fail;

    http_config hcfg = {
        .host               = s->host,
        .port               = s->port,
        .tls                = !s->plaintext,
        .ca_file            = s->ca_file,
        .insecure           = s->insecure,
        .connect_timeout_ms = 10000,
        .request_timeout_ms = CPSTORE_TIMEOUT_MS,
        .max_response_bytes = CPSTORE_MAX_BYTES,
    };
    if (!(s->http = http_new(l, &hcfg)))
        goto fail;

    const document_names *d = &DOCUMENTS[cfg->document];
    s->m_reads      = counted(d->reads, METRIC_COUNTER, d->reads_help);
    s->m_errors     = counted(d->errors, METRIC_COUNTER, d->errors_help);
    s->m_generation = counted(d->generation, METRIC_GAUGE, d->generation_help);

    log_info("%s: %s/%s key %s via %s://%s:%u", s->what, s->ns, s->name, s->key,
             s->plaintext ? "http" : "https", s->host, (unsigned)s->port);
    return s;

fail:
    http_free(s->http);
    free(s->ca_file);
    free(s->token_file);
    arena_free(&s->scratch);
    buf_free(&s->text);
    free(s);
    return nullptr;
}

void cpstore_free(cpstore *s)
{
    if (!s)
        return;
    http_free(s->http);
    free(s->ca_file);
    free(s->token_file);
    arena_free(&s->scratch);
    buf_free(&s->text);
    free(s);
}
