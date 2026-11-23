#include "cpstore.h"

#include <stdarg.h>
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

/* A ConfigMap cannot exceed 1 MiB, and the one entry we care about is bounded
 * far below that by CONFIG_OVERLAY_MAX_BYTES. The slack is for the rest of the
 * object -- other keys, annotations, managed fields -- which we do not read
 * but do have to receive, and which a save leaves exactly as it found them:
 * see cpstore_put. */
static constexpr unsigned CPSTORE_MAX_BYTES = 2u * 1024u * 1024u;

/* Long enough for a slow apiserver, short enough that a wedged write does not
 * leave the page saying "saving" for ever. */
static constexpr int CPSTORE_TIMEOUT_MS = 15000;

typedef enum {
    CPS_IDLE,
    CPS_READING,
    CPS_WRITING,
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
    char     auth[8192 + 16];

    char ns[256];
    char name[256];
    char key[256];
    char object[520]; /* "ns/name", for anything that has to name it */
    char item_path[1024];       /* .../configmaps/<name> */
    char collection_path[1024]; /* .../configmaps        */

    /* What we hold, and where it came from. */
    buf      text;
    char     rv[32]; /* the object's resourceVersion, "" when never read */
    uint32_t generation;
    bool     ready;
    char     err[256];

    cpstore_state state;
    uint64_t      poll_ms;
    uint64_t      next_poll_ms;

    /* The write in flight. The body is borrowed by http.c until done(), which
     * is why it is a buffer here and not a local. */
    buf             put_body;
    bool            put_creates; /* POST rather than PUT: it does not exist yet */
    cpstore_done_fn put_done;
    void           *put_ud;

    void (*observer)(void *ud);
    void *observer_ud;

    /* Working memory for one apiserver response. Reset per parse. */
    arena scratch;

    metric *m_reads;
    metric *m_writes;
    metric *m_conflicts;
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
    /* Re-read on every request, as k8s.c does: a projected service-account
     * token is rotated in place, and one cached at startup stops working an
     * hour later -- at which point the page would report that saving does not
     * work, with everything else about the process perfectly healthy. */
    FILE *f = fopen(s->token_file, "re");
    if (!f)
        return false;
    size_t n    = fread(s->token, 1, sizeof(s->token) - 1, f);
    s->token[n] = '\0';
    fclose(f);
    while (n > 0 && (s->token[n - 1] == '\n' || s->token[n - 1] == '\r'))
        s->token[--n] = '\0';
    return n > 0;
}

/* `body_type` is the Content-Type of what is being sent, or nullptr for a
 * request with no body. */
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

static void note_error(cpstore *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(s->err, sizeof(s->err), fmt, ap);
    va_end(ap);
    metric_inc(s->m_errors);
}

/* Takes on what the apiserver says the object is. The only way anything here
 * changes: a GET's answer and a write's echo go through the same door, so
 * "what we serve" cannot drift from "what the ConfigMap holds".
 *
 * False means the answer could not be taken on and `err` says why. A write
 * whose echo lands here has to know that: a 200 whose body is unreadable
 * leaves the old document being served, and calling that a saved change tells
 * the operator the opposite of what happened. */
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

    /* resourceVersions are opaque strings the apiserver only promises to make
     * comparable, but in every implementation there is they are decimal and
     * monotonic per object. Compared numerically where that holds, and
     * otherwise simply adopted: the cost of being wrong here is re-adopting a
     * document we already have, and the cost of not comparing at all is a
     * write racing its own poll and flapping the fleet between two versions. */
    char    *end_new = nullptr, *end_old = nullptr;
    uint64_t v_new = strtoull(rv, &end_new, 10);
    uint64_t v_old = s->rv[0] ? strtoull(s->rv, &end_old, 10) : 0;
    if (end_new && *end_new == '\0' && end_old && *end_old == '\0' && s->rv[0] && v_new < v_old) {
        /* Nothing adopted, but nothing wrong either: what we hold is newer
         * than what arrived, so a write echoing this still took. */
        log_debug("overrides: ignoring resourceVersion %s, we hold %s", rv, s->rv);
        return true;
    }

    jstr        text = { nullptr, 0 };
    const json_value *data = json_object_get(o, "data");
    if (data)
        text = jstr_of(json_object_get(data, s->key));

    bool changed = text.len != s->text.len ||
                   (text.len && memcmp(text.s, s->text.p, text.len) != 0);

    str_copy(s->rv, sizeof(s->rv), rv);
    s->ready  = true;
    s->err[0] = '\0';

    if (!changed)
        return true;

    buf_reset(&s->text);
    if (text.len && buf_append(&s->text, text.s, text.len) != 0) {
        note_error(s, "out of memory holding the override document");
        return false;
    }
    s->generation++;
    metric_set(s->m_generation, s->generation);
    log_info("overrides: %zu byte(s) at resourceVersion %s", s->text.len, s->rv);

    if (s->observer)
        s->observer(s->observer_ud);
    return true;
}

/* ----------------------------------------------------------------- read -- */

static void read_done(void *ud, const http_response *r)
{
    cpstore *s = ud;
    s->state   = CPS_IDLE;

    if (!r->ok) {
        note_error(s, "cannot read the override ConfigMap: %s", r->error ? r->error : "no reply");
        return;
    }
    if (r->status == 404) {
        /* Absent is a legitimate state and means the same as empty: nothing is
         * overridden. Saying so -- rather than staying un-ready for ever --
         * is what lets a cluster run the control plane without creating the
         * ConfigMap until somebody first uses the page. */
        /* The version goes whatever the text held. An empty document saved
         * earlier leaves rv set with no text to show for it, and if a
         * ConfigMap somebody then deletes by hand kept that version in hand,
         * every later save would patch an object that is not there, be
         * refused with a 404, and nothing on this path would ever clear it.
         * Only the announcement is conditional. */
        bool announce = s->text.len || !s->ready;
        buf_reset(&s->text);
        s->rv[0] = '\0';
        s->ready = true;
        if (announce) {
            s->generation++;
            metric_set(s->m_generation, s->generation);
            log_info("overrides: configmap %s/%s does not exist; nothing is overridden", s->ns,
                     s->name);
            if (s->observer)
                s->observer(s->observer_ud);
        }
        s->err[0] = '\0';
        return;
    }
    if (r->status != 200) {
        note_error(s, "the apiserver refused to read %s/%s: HTTP %d", s->ns, s->name, r->status);
        return;
    }

    metric_inc(s->m_reads);
    (void)adopt(s, r->body, r->body_len);
}

static void start_read(cpstore *s, uint64_t now_ms)
{
    if (!read_token(s)) {
        note_error(s, "cannot read the service-account token from %s", s->token_file);
        s->next_poll_ms = now_ms + s->poll_ms;
        return;
    }

    http_header hdrs[3];
    size_t      nh = auth_headers(s, hdrs, _Countof(hdrs), nullptr);

    s->state        = CPS_READING;
    s->next_poll_ms = now_ms + s->poll_ms;
    if (!http_request(s->http, "GET", s->item_path, hdrs, nh, nullptr, 0, read_done, s)) {
        s->state = CPS_IDLE;
        note_error(s, "could not start the override read");
    }
}

/* ---------------------------------------------------------------- write -- */

static void finish_write(cpstore *s, bool ok, const char *err)
{
    cpstore_done_fn done = s->put_done;
    void           *ud   = s->put_ud;
    s->put_done          = nullptr;
    s->put_ud            = nullptr;
    s->state             = CPS_IDLE;
    /* Freed rather than kept: a write is rare and the document is large next
     * to everything else this holds. */
    buf_free(&s->put_body);
    if (done)
        done(ud, ok, err);
}

static void write_done(void *ud, const http_response *r)
{
    cpstore *s = ud;

    if (!r->ok) {
        note_error(s, "the write did not reach the apiserver: %s", r->error ? r->error : "no reply");
        finish_write(s, false, s->err);
        return;
    }

    if (r->status == 409) {
        /* Somebody else wrote it between our read and our write. Re-read at
         * once so the page can show what it actually says now, and tell the
         * operator rather than silently winning or silently losing. */
        metric_inc(s->m_conflicts);
        s->next_poll_ms = 0;
        note_error(s, "somebody else changed the overrides first");
        finish_write(s, false, "somebody else changed the overrides first; reload and reapply");
        return;
    }
    if (r->status != 200 && r->status != 201) {
        note_error(s, "the apiserver refused the write: HTTP %d", r->status);
        finish_write(s, false, s->err);
        return;
    }

    metric_inc(s->m_writes);
    /* The apiserver echoes the stored object, so the write and the poll adopt
     * through exactly the same path -- and the replica that made the change
     * sees it immediately rather than on its next poll. Whether it could be
     * taken on is the answer the caller gets: the object was stored either
     * way, but if we could not read the echo we are still serving the old
     * document and the operator needs to know that before they walk away. */
    if (!adopt(s, r->body, r->body_len)) {
        /* Re-read at once: the object was written, and a plain GET may well
         * parse where the echo did not. */
        s->next_poll_ms = 0;
        finish_write(s, false, s->err);
        return;
    }
    finish_write(s, true, nullptr);
}

bool cpstore_put(cpstore *s, const char *text, size_t len, cpstore_done_fn done, void *ud,
                 char *err, size_t errcap)
{
    if (s->state != CPS_IDLE) {
        if (errcap)
            snprintf(err, errcap, "%s",
                     s->state == CPS_WRITING ? "a change is already being saved"
                                             : "reading the current overrides; try again");
        return false;
    }
    if (!s->ready) {
        if (errcap)
            snprintf(err, errcap, "the current overrides have not been read yet");
        return false;
    }
    if (!read_token(s)) {
        if (errcap)
            snprintf(err, errcap, "cannot read the service-account token");
        return false;
    }

    /* An object that does not exist is created whole: one key, whose content
     * is what was sent. One that exists is changed in that key and nowhere
     * else -- a merge patch, not a replacement. The ConfigMap is the
     * operator's object and need not be this key alone: a chart's ownership
     * labels and annotations are on it, another key may live beside this
     * one, and replacing the object with one rebuilt from a name and a key
     * deletes all of that on the first save from the page.
     *
     * The resourceVersion in the patch is what makes it a compare-and-set:
     * the apiserver refuses a patch that names a version other than the
     * stored one with the same 409 a replacement would get. */
    buf_reset(&s->put_body);
    s->put_creates = (s->rv[0] == '\0');

    int rc = 0;
    if (s->put_creates) {
        rc |= buf_puts(&s->put_body,
                       "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"");
        rc |= buf_append_json_escaped(&s->put_body, s->name, strlen(s->name));
        rc |= buf_puts(&s->put_body, "\",\"namespace\":\"");
        rc |= buf_append_json_escaped(&s->put_body, s->ns, strlen(s->ns));
        rc |= buf_puts(&s->put_body, "\"");
    } else {
        rc |= buf_puts(&s->put_body, "{\"metadata\":{\"resourceVersion\":\"");
        rc |= buf_append_json_escaped(&s->put_body, s->rv, strlen(s->rv));
        rc |= buf_puts(&s->put_body, "\"");
    }
    rc |= buf_puts(&s->put_body, "},\"data\":{\"");
    rc |= buf_append_json_escaped(&s->put_body, s->key, strlen(s->key));
    rc |= buf_puts(&s->put_body, "\":\"");
    rc |= buf_append_json_escaped(&s->put_body, text, len);
    rc |= buf_puts(&s->put_body, "\"}}");
    if (rc != 0) {
        buf_free(&s->put_body);
        if (errcap)
            snprintf(err, errcap, "out of memory building the write");
        return false;
    }

    http_header hdrs[3];
    size_t      nh = auth_headers(s, hdrs, _Countof(hdrs),
                                  s->put_creates ? "application/json"
                                                 : "application/merge-patch+json");

    s->put_done = done;
    s->put_ud   = ud;
    s->state    = CPS_WRITING;
    if (!http_request(s->http, s->put_creates ? "POST" : "PATCH",
                      s->put_creates ? s->collection_path : s->item_path, hdrs, nh, s->put_body.p,
                      s->put_body.len, write_done, s)) {
        s->put_done = nullptr;
        s->put_ud   = nullptr;
        s->state    = CPS_IDLE;
        buf_free(&s->put_body);
        if (errcap)
            snprintf(err, errcap, "could not start the write");
        return false;
    }
    return true;
}

/* ----------------------------------------------------------------- tick -- */

uint64_t cpstore_tick(cpstore *s, uint64_t now_ms)
{
    http_tick(s->http, now_ms);

    if (s->state == CPS_IDLE && now_ms >= s->next_poll_ms)
        start_read(s, now_ms);

    /* Relative, like every tick: how long until this wants running again. */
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

const char *cpstore_error(const cpstore *s)
{
    return s->err[0] ? s->err : nullptr;
}

uint32_t cpstore_generation(const cpstore *s)
{
    return s->generation;
}

const char *cpstore_object(const cpstore *s)
{
    return s->object;
}

const char *cpstore_key(const cpstore *s)
{
    return s->key;
}

const char *cpstore_version(const cpstore *s)
{
    return s->rv;
}

void cpstore_set_observer(cpstore *s, void (*fn)(void *ud), void *ud)
{
    s->observer    = fn;
    s->observer_ud = ud;
}

/* ------------------------------------------------------------- lifetime -- */

cpstore *cpstore_new(evloop *l, const cpstore_config *cfg)
{
    if (!cfg->namespace_ || !*cfg->namespace_) {
        log_error("the override store needs a namespace; set $POD_NAMESPACE from the Downward API");
        return nullptr;
    }
    if (!cfg->name || !*cfg->name || !cfg->key || !*cfg->key) {
        log_error("the override store needs a ConfigMap name and key");
        return nullptr;
    }

    cpstore *s = calloc(1, sizeof(*s));
    if (!s)
        return nullptr;

    s->loop      = l;
    s->insecure  = cfg->insecure;
    s->plaintext = cfg->plaintext;
    s->poll_ms   = cfg->poll_ms ? cfg->poll_ms : 5000;
    s->text      = (buf)BUF_INIT;
    s->put_body  = (buf)BUF_INIT;
    arena_init(&s->scratch, 64 * 1024);

    str_copy(s->ns, sizeof(s->ns), cfg->namespace_);
    str_copy(s->name, sizeof(s->name), cfg->name);
    str_copy(s->key, sizeof(s->key), cfg->key);
    snprintf(s->collection_path, sizeof(s->collection_path), "/api/v1/namespaces/%s/configmaps",
             s->ns);
    snprintf(s->item_path, sizeof(s->item_path), "/api/v1/namespaces/%s/configmaps/%s", s->ns,
             s->name);
    snprintf(s->object, sizeof(s->object), "%s/%s", s->ns, s->name);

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

    s->m_reads = metrics_series(
        metrics_define("logagent_cp_override_reads_total", METRIC_COUNTER,
                       "Override ConfigMap reads that succeeded.", nullptr), nullptr);
    s->m_writes = metrics_series(
        metrics_define("logagent_cp_override_writes_total", METRIC_COUNTER,
                       "Override ConfigMap writes that succeeded.", nullptr), nullptr);
    s->m_conflicts = metrics_series(
        metrics_define("logagent_cp_override_conflicts_total", METRIC_COUNTER,
                       "Override writes refused because somebody else wrote first.", nullptr), nullptr);
    s->m_errors = metrics_series(
        metrics_define("logagent_cp_override_errors_total", METRIC_COUNTER,
                       "Failed override reads and writes.", nullptr), nullptr);
    s->m_generation = metrics_series(
        metrics_define("logagent_cp_override_generation", METRIC_GAUGE,
                       "Increments each time the override document changes.", nullptr), nullptr);

    log_info("overrides: %s/%s key %s via %s://%s:%u", s->ns, s->name, s->key,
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
    buf_free(&s->put_body);
    free(s);
}
