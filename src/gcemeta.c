/* gcemeta.c -- see gcemeta.h.
 *
 * A small state machine over one HTTP client: fetch each fact in turn, then
 * the token, then sit still until the token needs replacing. The facts are
 * fetched once because they cannot change; a node does not move between
 * clusters while it is running.
 */
#include "gcemeta.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "http.h"
#include "json.h"
#include "log.h"
#include "util.h"

/* The link-local metadata service. Plain HTTP by design: it is not reachable
 * off the host, and TLS to 169.254.169.254 would be a certificate nobody can
 * issue. */
#define GM_HOST "metadata.google.internal"
static constexpr int GM_PORT = 80;

static constexpr int GM_CONNECT_TIMEOUT_MS = 2000;
static constexpr int GM_REQUEST_TIMEOUT_MS = 5000;
static constexpr int GM_MAX_RESPONSE       = 16384;

static constexpr unsigned GM_BACKOFF_BASE = 500u;
static constexpr unsigned GM_BACKOFF_MAX  = 60000u;

/* How much of a token's lifetime to use before replacing it. The remaining
 * fifth is the margin for a metadata server that is briefly unavailable: at an
 * hourly expiry that is twelve minutes of retries before anything is at risk. */
static constexpr int GM_REFRESH_FRACTION = 80;

/* A token without an expiry, or with an absurd one, is treated as good for
 * this long rather than trusted or discarded. */
static constexpr int GM_DEFAULT_LIFETIME_S = 3600;
static constexpr int GM_MAX_LIFETIME_S     = 24 * 3600;

typedef struct {
    const char *path;
    size_t      field; /* index into gcemeta::raw */
    bool        required;
} fact_spec;

enum { GM_PROJECT, GM_CLUSTER, GM_LOCATION, GM_INSTANCE, GM_ZONE, GM_FACT_COUNT };

/* Order matters only for the log line on failure: the project is asked for
 * first so that a metadata server that is not there at all says so before
 * anything GKE-specific is attempted. */
static const fact_spec FACTS[GM_FACT_COUNT] = {
    [GM_PROJECT]  = { "/computeMetadata/v1/project/project-id", GM_PROJECT, true },
    /* GKE sets these two as instance attributes; a plain Compute Engine VM has
     * neither, and 404 is the normal answer there rather than a failure. */
    [GM_CLUSTER]  = { "/computeMetadata/v1/instance/attributes/cluster-name", GM_CLUSTER, false },
    [GM_LOCATION] = { "/computeMetadata/v1/instance/attributes/cluster-location", GM_LOCATION,
                      false },
    [GM_INSTANCE] = { "/computeMetadata/v1/instance/name", GM_INSTANCE, true },
    [GM_ZONE]     = { "/computeMetadata/v1/instance/zone", GM_ZONE, true },
};

#define GM_TOKEN_PATH "/computeMetadata/v1/instance/service-accounts/default/token"

typedef enum {
    GM_WANT_FACTS,
    GM_WANT_TOKEN,
    GM_INFLIGHT,
    GM_SETTLED, /* everything in hand; waiting for the refresh deadline */
} gm_state;

struct gcemeta {
    http_client *http;
    char         host[128];
    uint16_t     port;

    gm_state state;
    unsigned step;    /* which fact is next, while state is GM_WANT_FACTS */
    unsigned attempt; /* consecutive failures, for the backoff curve */
    uint64_t next_ms; /* earliest monotonic time to act again */

    char     *raw[GM_FACT_COUNT];
    gce_facts facts;
    bool      facts_done;

    char    *token;
    uint64_t token_serial;     /* bumped for every token handed out */
    uint64_t token_expires_ms; /* monotonic; 0 when there is no token */
    uint64_t token_refresh_ms;

    char err[192];
    bool have_err;
};

LA_PRINTF(3, 4) static void fail(gcemeta *g, uint64_t now_ms, const char *fmt, ...);

static void fail(gcemeta *g, uint64_t now_ms, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g->err, sizeof(g->err), fmt, ap);
    va_end(ap);

    bool first  = !g->have_err;
    g->have_err = true;

    unsigned shift = g->attempt > 6 ? 6 : g->attempt;
    uint64_t delay = (uint64_t)GM_BACKOFF_BASE << shift;
    if (delay > GM_BACKOFF_MAX)
        delay = GM_BACKOFF_MAX;
    g->attempt++;
    g->next_ms = now_ms + delay;

    /* Loud once, then quiet: a metadata server that is missing will be missing
     * for a while, and the sink already reports that it cannot send. */
    if (first)
        log_warn("gce metadata: %s (retrying, in %llums)", g->err, (unsigned long long)delay);
    else
        log_debug("gce metadata: %s (attempt %u)", g->err, g->attempt);
}

static void succeeded(gcemeta *g)
{
    g->attempt  = 0;
    g->have_err = false;
    g->err[0]   = '\0';
}

/* "projects/123456789/zones/europe-west3-a" -> "europe-west3-a". The full path
 * is what the metadata server returns and what nothing else wants. */
static const char *zone_tail(const char *s)
{
    const char *slash = strrchr(s, '/');
    return slash ? slash + 1 : s;
}

static void publish_facts(gcemeta *g)
{
    g->facts.project_id       = g->raw[GM_PROJECT];
    g->facts.cluster_name     = g->raw[GM_CLUSTER];
    g->facts.cluster_location = g->raw[GM_LOCATION];
    g->facts.instance_name    = g->raw[GM_INSTANCE];
    g->facts.zone             = g->raw[GM_ZONE] ? zone_tail(g->raw[GM_ZONE]) : nullptr;
    g->facts_done             = true;

    log_info("gce metadata: project %s, cluster %s, location %s, node %s",
             g->facts.project_id ? g->facts.project_id : "?",
             g->facts.cluster_name ? g->facts.cluster_name : "(none)",
             g->facts.cluster_location ? g->facts.cluster_location
                                       : (g->facts.zone ? g->facts.zone : "?"),
             g->facts.instance_name ? g->facts.instance_name : "?");
}

/* The metadata server answers facts as bare text with no trailing newline, but
 * nothing in its contract promises that, so trim. */
static char *trimmed_copy(const char *s, size_t len)
{
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' '))
        len--;
    char *out = malloc(len + 1);
    if (!out)
        return nullptr;
    memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static bool parse_token(gcemeta *g, const char *body, size_t len, uint64_t now_ms)
{
    arena a;
    arena_init(&a, 4096);

    json_value *v = json_parse_object(&a, body, len);
    if (!v) {
        arena_free(&a);
        fail(g, now_ms, "the token response was not a JSON object");
        return false;
    }

    const json_value *tok = json_object_get(v, "access_token");
    const json_value *exp = json_object_get(v, "expires_in");
    if (!tok || tok->kind != JSON_STRING || tok->u.str.len == 0) {
        arena_free(&a);
        fail(g, now_ms, "the token response carried no access_token");
        return false;
    }

    char *copy = trimmed_copy(tok->u.str.s, tok->u.str.len);
    if (!copy) {
        arena_free(&a);
        fail(g, now_ms, "out of memory storing the access token");
        return false;
    }

    /* An expiry that is missing, zero, negative or implausibly far away is
     * replaced rather than trusted: the cost of refreshing too often is one
     * request an hour, and the cost of trusting a wrong one is silent 401s. */
    int64_t secs = GM_DEFAULT_LIFETIME_S;
    if (exp && exp->kind == JSON_NUMBER && exp->u.num.is_int) {
        secs = exp->u.num.i;
    } else if (exp && exp->kind == JSON_NUMBER) {
        double d = json_number_double(exp);
        secs     = d > 0 && d < (double)GM_MAX_LIFETIME_S ? (int64_t)d : 0;
    } else if (exp && exp->kind == JSON_STRING) {
        /* A proxy or a stub that quotes it. The digits are the number; a
         * lifetime spelled any other way is not trusted. */
        jstr    js  = jstr_of(exp);
        int64_t num = 0;
        secs        = 0;
        for (size_t i = 0; i < js.len && js.s[i] >= '0' && js.s[i] <= '9'; i++) {
            num = num * 10 + (js.s[i] - '0');
            if (num > GM_MAX_LIFETIME_S)
                break;
            if (i + 1 == js.len)
                secs = num;
        }
    }
    if (secs <= 0 || secs > GM_MAX_LIFETIME_S)
        secs = GM_DEFAULT_LIFETIME_S;

    free(g->token);
    g->token            = copy;
    g->token_serial++;
    g->token_expires_ms = now_ms + (uint64_t)secs * 1000;
    g->token_refresh_ms = now_ms + (uint64_t)secs * 1000 * GM_REFRESH_FRACTION / 100;

    arena_free(&a);
    log_debug("gce metadata: got an access token, good for %llds, refreshing in %llds",
              (long long)secs, (long long)(secs * GM_REFRESH_FRACTION / 100));
    return true;
}

static void done(void *ud, const http_response *r)
{
    gcemeta *g   = ud;
    uint64_t now = now_mono_ms();

    bool     token_request = g->facts_done;
    unsigned step          = g->step;

    g->state = token_request ? GM_WANT_TOKEN : GM_WANT_FACTS;

    if (!r->ok) {
        fail(g, now, "%s: %s", token_request ? GM_TOKEN_PATH : FACTS[step].path, r->error);
        return;
    }

    /* A 404 on an optional fact is an answer, not a failure: this is a Compute
     * Engine instance that is not part of a GKE cluster. */
    if (r->status == 404 && !token_request && !FACTS[step].required) {
        log_debug("gce metadata: no %s on this instance", FACTS[step].path);
        succeeded(g);
        if (++g->step >= GM_FACT_COUNT)
            publish_facts(g);
        return;
    }

    if (r->status != 200) {
        fail(g, now, "%s: HTTP %d", token_request ? GM_TOKEN_PATH : FACTS[step].path, r->status);
        return;
    }

    if (token_request) {
        if (parse_token(g, r->body, r->body_len, now))
            succeeded(g);
        return;
    }

    char *value = trimmed_copy(r->body, r->body_len);
    if (!value) {
        fail(g, now, "out of memory storing %s", FACTS[step].path);
        return;
    }
    free(g->raw[FACTS[step].field]);
    g->raw[FACTS[step].field] = value;
    succeeded(g);

    if (++g->step >= GM_FACT_COUNT)
        publish_facts(g);
}

static void start(gcemeta *g, uint64_t now_ms)
{
    bool        token_request = g->facts_done;
    const char *path          = token_request ? GM_TOKEN_PATH : FACTS[g->step].path;

    /* Without this header the metadata server refuses to answer, which is what
     * keeps a browser or a request-forgery bug from reading credentials out of
     * it. */
    http_header hdrs[1] = { { "Metadata-Flavor", "Google" } };

    g->state = GM_INFLIGHT;
    if (!http_request(g->http, "GET", path, hdrs, 1, nullptr, 0, done, g)) {
        g->state = token_request ? GM_WANT_TOKEN : GM_WANT_FACTS;
        fail(g, now_ms, "could not start a request for %s", path);
    }
}

gcemeta *gcemeta_new(evloop *l, const char *endpoint)
{
    gcemeta *g = calloc(1, sizeof(*g));
    if (!g)
        return nullptr;

    snprintf(g->host, sizeof(g->host), "%s", GM_HOST);
    g->port = GM_PORT;

    if (endpoint && *endpoint) {
        const char *colon = strrchr(endpoint, ':');
        if (colon && colon[1]) {
            size_t n = (size_t)(colon - endpoint);
            if (n >= sizeof(g->host))
                n = sizeof(g->host) - 1;
            memcpy(g->host, endpoint, n);
            g->host[n] = '\0';
            if (!parse_port(colon + 1, &g->port))
                log_warn("metadata: \"%s\" is not a port; using %u", colon + 1,
                         (unsigned)g->port);
        } else {
            snprintf(g->host, sizeof(g->host), "%s", endpoint);
        }
    }

    http_config hc = {
        .host               = g->host,
        .port               = g->port,
        .tls                = false,
        .connect_timeout_ms = GM_CONNECT_TIMEOUT_MS,
        .request_timeout_ms = GM_REQUEST_TIMEOUT_MS,
        .max_response_bytes = GM_MAX_RESPONSE,
    };
    g->http = http_new(l, &hc);
    if (!g->http) {
        free(g);
        return nullptr;
    }

    g->state = GM_WANT_FACTS;
    return g;
}

void gcemeta_free(gcemeta *g)
{
    if (!g)
        return;
    http_free(g->http);
    for (unsigned i = 0; i < GM_FACT_COUNT; i++)
        free(g->raw[i]);
    free(g->token);
    free(g);
}

uint64_t gcemeta_tick(gcemeta *g, uint64_t now_ms)
{
    http_tick(g->http, now_ms);

    /* An expired token is worse than no token: it produces 401s that look like
     * a permissions problem. Drop it the moment it is stale, whatever the
     * refresh is doing. */
    if (g->token && now_ms >= g->token_expires_ms) {
        log_warn("gce metadata: the access token expired before it could be replaced");
        free(g->token);
        g->token = nullptr;
    }

    if (g->state == GM_INFLIGHT)
        return 100;

    if (now_ms < g->next_ms)
        return g->next_ms - now_ms;

    if (!g->facts_done) {
        start(g, now_ms);
        return 100;
    }
    if (!g->token || now_ms >= g->token_refresh_ms) {
        start(g, now_ms);
        return 100;
    }

    g->state = GM_SETTLED;
    return g->token_refresh_ms - now_ms;
}

const gce_facts *gcemeta_facts(const gcemeta *g)
{
    return g->facts_done ? &g->facts : nullptr;
}

const char *gcemeta_token(const gcemeta *g)
{
    return g->token;
}

uint64_t gcemeta_token_serial(const gcemeta *g)
{
    return g->token_serial;
}

void gcemeta_invalidate_token(gcemeta *g, uint64_t serial)
{
    if (!g->token || serial != g->token_serial)
        return;

    log_info("gce metadata: the access token was rejected; fetching another");
    free(g->token);
    g->token            = nullptr;
    g->token_expires_ms = 0;
    g->token_refresh_ms = 0;
    /* Clear the backoff as well: this is not the metadata server failing. */
    g->next_ms = 0;
}

const char *gcemeta_error(const gcemeta *g)
{
    return g->have_err ? g->err : nullptr;
}
