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

/* A ConfigMap cannot exceed 1 MiB, and the one entry we care about is bounded
 * far below that by CONFIG_OVERLAY_MAX_BYTES. The slack is for the rest of the
 * object -- other keys, annotations, managed fields -- which we do not read
 * but do have to receive, and which a save leaves exactly as it found them:
 * see cpstore_put. */
static constexpr unsigned CPSTORE_MAX_BYTES = 2u * 1024u * 1024u;

/* Long enough for a slow apiserver, short enough that a wedged write does not
 * leave the page saying "saving" for ever. */
static constexpr int CPSTORE_TIMEOUT_MS = 15000;

/* A resourceVersion, terminated. The apiserver's are a few digits; this is
 * what one may be before the object carrying it is taken for unusable. */
static constexpr unsigned CPSTORE_VERSION_BYTES = 32;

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
    /* note_error() has said so, and nothing has been read since. */
    bool     erring;
    /* The last read was not answered with the object, or its absence. */
    bool     read_failing;
    char     auth[8192 + 16];

    char ns[256];
    char name[256];
    char key[256];
    char object[520]; /* "ns/name", for anything that has to name it */
    char item_path[1024];       /* .../configmaps/<name> */
    char collection_path[1024]; /* .../configmaps        */

    /* What we hold, and where it came from. */
    buf      text;
    char     rv[CPSTORE_VERSION_BYTES]; /* the object's resourceVersion, "" when never read */
    /* While it does not exist: one past the last version read of it, which
     * is what the document saying so is stamped with. "" when none was. */
    char     gone_rv[CPSTORE_VERSION_BYTES];
    uint32_t generation;
    bool     ready;
    char     err[256];

    cpstore_document document;
    const char      *what; /* the document, as the log names it */
    cpstore_state    state;
    uint64_t      poll_ms;
    uint64_t      next_poll_ms;

    /* The write in flight. The body is borrowed by http.c until done(), which
     * is why it is a buffer here and not a local. */
    buf             put_body;
    bool            put_creates; /* POST rather than PUT: it does not exist yet */
    cpstore_done_fn put_done;
    void           *put_ud;

    /* A save that arrived while a read was in flight, waiting for it: see
     * cpstore_put. A copy, because the caller's text is the body of a request
     * whose connection need not outlive the read. */
    buf  held_text;
    char held_base[CPSTORE_VERSION_BYTES];
    bool held_based; /* the save named the version it was edited against */
    bool held;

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
    return token_file_read(s->token_file, s->token, sizeof(s->token));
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

/* Recorded for the page and counted, and said in the log once for each
 * spell of them: a control plane whose override store cannot read its
 * ConfigMap is a control plane that never becomes ready, and that has to be
 * findable without a debugger. */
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

/* The ConfigMap was read: whatever was going wrong is over. */
static void note_read(cpstore *s)
{
    if (s->erring)
        log_info("%s: %s/%s is read again", s->what, s->ns, s->name);
    s->erring = false;
    s->err[0] = '\0';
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

    /* Whatever the version, it is taken. The store never reads and writes at
     * once, and a GET naming no version is a consistent read: an answer is
     * never older than the write before it, nor than the read before that.
     * One that is lower than the version held is etcd restored from a
     * snapshot, and the apiserver's word is what there is -- holding on to
     * the higher version kept serving rules etcd no longer had, and every
     * save patched against a version that no longer existed and was refused
     * for as long as the process lived. The agents, holding documents
     * stamped with the higher version, follow after their patience
     * (docguard.h). */
    jstr        text = { nullptr, 0 };
    const json_value *data = json_object_get(o, "data");
    if (data)
        text = jstr_of(json_object_get(data, s->key));

    bool changed = text.len != s->text.len ||
                   (text.len && memcmp(text.s, s->text.p, text.len) != 0);
    /* The version moves without the text too: a label put on the object,
     * another key edited. That is said as well -- the same text at the new
     * version -- or an agent sent the text at the old one, holding it at the
     * new, would hold it back as older until its patience ran out
     * (docguard.h). */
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

    /* Freed, not emptied: a document as large as one may be, replaced by a
     * small one, would otherwise keep its room for the life of the process. */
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
        s->read_failing = false;
        char was[sizeof(s->rv)];
        str_copy(was, sizeof(was), cpstore_document_version(s));
        bool announce = s->text.len || !s->ready;
        buf_free(&s->text);
        /* Deleted after the last version read of it, and anything of it
         * that comes later comes after the deletion: one past that version
         * stamps the document that says it is gone. A replica that has not
         * read the deletion yet still sends the rules it held, stamped with
         * that version, and an agent told of the deletion holds them back
         * as older (docguard.h) -- across its restarts too, since the
         * version in force is remembered with the document. */
        char    *end  = nullptr;
        uint64_t last = s->rv[0] ? strtoull(s->rv, &end, 10) : 0;
        if (s->rv[0] && end && *end == '\0' && last < UINT64_MAX)
            snprintf(s->gone_rv, sizeof(s->gone_rv), "%" PRIu64, last + 1);
        s->rv[0] = '\0';
        s->ready = true;
        if (!announce && strcmp(was, cpstore_document_version(s)) != 0 && s->observer)
            s->observer(s->observer_ud); /* the same empty text, at its new version */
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

static void send_held(cpstore *s);

static void read_done(void *ud, const http_response *r)
{
    cpstore *s = ud;
    s->state   = CPS_IDLE;
    take_read(s, r);
    if (s->held)
        send_held(s);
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

/* ---------------------------------------------------------------- write -- */

static const char CPSTORE_CONFLICT[] =
    "somebody else changed the overrides first; reload and reapply";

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
        finish_write(s, false, CPSTORE_CONFLICT);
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

/* Builds the write against the version held and sends it. The store is idle
 * and has read the object at least once. */
static bool start_write(cpstore *s, const char *text, size_t len, cpstore_done_fn done, void *ud,
                        char *err, size_t errcap)
{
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

/* Whether a save edited against `base` is a save of what the store holds.
 * No base is no claim, and is taken at its word. The apiserver asks the same
 * question of the patch, about the interval between this store's last read
 * and its write; this one is about the interval before that, between the
 * operator's page being filled and the save arriving here -- which is minutes
 * where the other is milliseconds, and in which the store's own poll may have
 * taken on somebody else's edit. */
static bool based_on_held(const cpstore *s, const char *base)
{
    return !base || strcmp(base, s->rv) == 0;
}

/* The save that waited for a read, now that the read is done. It goes out
 * against the version that read left held, which is the newest there is. */
static void send_held(cpstore *s)
{
    cpstore_done_fn done = s->put_done;
    void           *ud   = s->put_ud;
    s->held              = false;
    s->put_done          = nullptr;
    s->put_ud            = nullptr;

    char err[sizeof(s->err) + 64] = { 0 };
    bool sent                     = false;
    if (!s->ready) {
        /* It waited for the first read, and that read did not come back with
         * the object: there is still nothing to save against. */
        snprintf(err, sizeof(err), "the current overrides could not be read: %s",
                 s->err[0] ? s->err : "no answer");
    } else if (!based_on_held(s, s->held_based ? s->held_base : nullptr)) {
        metric_inc(s->m_conflicts);
        snprintf(err, sizeof(err), "%s", CPSTORE_CONFLICT);
    } else {
        sent = start_write(s, s->held_text.p ? s->held_text.p : "", s->held_text.len, done, ud,
                           err, sizeof(err));
    }
    /* start_write has copied the text into the request it built. */
    buf_free(&s->held_text);
    if (!sent && done)
        done(ud, false, err);
}

bool cpstore_put(cpstore *s, const char *text, size_t len, const char *base, cpstore_done_fn done,
                 void *ud, char *err, size_t errcap)
{
    if (s->state == CPS_WRITING || s->held) {
        if (errcap)
            snprintf(err, errcap, "a change is already being saved");
        return false;
    }
    /* A version longer than any this store can hold is not the one it holds,
     * and will not be after any read either. Answered through done(), like
     * the apiserver's own 409: to the caller the two are one event, and it
     * has one place that handles it. */
    if (base && strlen(base) >= sizeof(s->rv)) {
        metric_inc(s->m_conflicts);
        if (done)
            done(ud, false, CPSTORE_CONFLICT);
        return true;
    }
    if (s->state == CPS_READING) {
        /* The store reads on its own schedule, and a save that happens to
         * arrive during one of those reads is not one the operator should
         * have to make twice -- least of all when the apiserver is slow,
         * which is what makes the window wide and is also the day an
         * override is wanted in a hurry. It waits for the read, which has a
         * deadline of its own, and is sent when that is done. */
        buf_reset(&s->held_text);
        if (buf_append(&s->held_text, text, len) != 0) {
            if (errcap)
                snprintf(err, errcap, "out of memory holding the write");
            return false;
        }
        /* The version it names is compared when it is sent, against what the
         * read brings back. */
        s->held_based = base != nullptr;
        if (base)
            str_copy(s->held_base, sizeof(s->held_base), base);
        s->held     = true;
        s->put_done = done;
        s->put_ud   = ud;
        return true;
    }
    if (!s->ready) {
        if (errcap)
            snprintf(err, errcap, "the current overrides have not been read yet");
        return false;
    }
    if (!based_on_held(s, base)) {
        metric_inc(s->m_conflicts);
        if (done)
            done(ud, false, CPSTORE_CONFLICT);
        return true;
    }
    return start_write(s, text, len, done, ud, err, errcap);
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

bool cpstore_current(const cpstore *s)
{
    return s->ready && !s->read_failing;
}

bool cpstore_answered(const cpstore *s)
{
    return s->ready || s->read_failing;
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

/* What each document is called and counted as. The agents' configuration is
 * never written, so it has no counters for writes. */
typedef struct {
    const char *what;
    const char *reads, *reads_help;
    const char *writes, *writes_help;
    const char *conflicts, *conflicts_help;
    const char *errors, *errors_help;
    const char *generation, *generation_help;
} document_names;

static const document_names DOCUMENTS[] = {
    [CPSTORE_OVERRIDES] = {
        "overrides",
        "logagent_cp_override_reads_total", "Override ConfigMap reads that succeeded.",
        "logagent_cp_override_writes_total", "Override ConfigMap writes that succeeded.",
        "logagent_cp_override_conflicts_total",
        "Override writes refused because somebody else wrote first.",
        "logagent_cp_override_errors_total", "Failed override reads and writes.",
        "logagent_cp_override_generation", "Increments each time the override document changes.",
    },
    [CPSTORE_AGENT_CONFIG] = {
        "agent configuration",
        "logagent_cp_agent_config_reads_total", "Agent ConfigMap reads that succeeded.",
        nullptr, nullptr,
        nullptr, nullptr,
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

    const document_names *d = &DOCUMENTS[cfg->document];
    s->m_reads      = counted(d->reads, METRIC_COUNTER, d->reads_help);
    s->m_writes     = counted(d->writes, METRIC_COUNTER, d->writes_help);
    s->m_conflicts  = counted(d->conflicts, METRIC_COUNTER, d->conflicts_help);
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
    buf_free(&s->put_body);
    buf_free(&s->held_text);
    free(s);
}
