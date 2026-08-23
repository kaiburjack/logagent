/* cpui.c -- see cpui.h. */
#include "cpui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "cri.h"
#include "cpui_page.h"
#include "log.h"
#include "metrics.h"
#include "podcache.h"
#include "server.h"
#include "util.h"

/* An override document plus the slack a form adds. The store's own ceiling is
 * CONFIG_OVERLAY_MAX_BYTES and this only has to be at least that; being larger
 * means an oversized document is refused with a message about overrides rather
 * than a bare 413 about bytes. */
#define CPUI_MAX_BODY (CONFIG_OVERLAY_MAX_BYTES + 8192u)

/* Enough for anybody with the page open. Each one is a short-lived request;
 * there is nothing long-held here. */
#define CPUI_MAX_CONNS 32

/* What the pickers offer. Past this the lists are cut and the page says so --
 * a cluster with three thousand namespaces would otherwise turn every poll
 * into a payload nobody reads. */
#define CPUI_MAX_NAMES 200

/* The distinct namespaces and label keys in the cluster, for the pickers.
 * Linear in the number of pods and linear again in the number of distinct
 * names, which for the sizes involved -- a few dozen namespaces against tens
 * of thousands of pods -- beats building a hash table per request. */
typedef struct {
    char    *names[CPUI_MAX_NAMES];
    uint32_t count;
    bool     truncated;
} name_set;

typedef struct {
    name_set namespaces;
    name_set label_keys;
    name_set nodes;
    /* Container names, which are worth offering because they repeat: a
     * cluster with twenty thousand pods has a few dozen distinct container
     * names, and they are the thing hardest to remember exactly.
     *
     * Pod names are deliberately not collected. They are one per pod and
     * repeat only across a replica set, so a list cut at the first two hundred
     * of twenty thousand is not a picker -- it is a random sample presented as
     * a choice. The pod field takes a glob for that reason. */
    name_set containers;
} survey;

struct cpui {
    evloop      *loop;
    http_server *http;

    k8s      *watch;
    cpserver *fanout;
    cpstore  *store;
    cpstore  *agent_cfg;

    /* The DaemonSet's configuration, parsed. Kept between requests and rebuilt
     * only when the document behind it changes: parsing a whole configuration
     * file per request, per open tab, to render a list that changes when
     * somebody edits a ConfigMap would be work done for nobody. */
    config  *agent_parsed;
    uint32_t agent_parsed_gen;
    char     agent_parse_err[CONFIG_ERROR_MAX];

    char     pod_name[128];
    uint64_t start_ms;

    /* The one connection waiting on an apiserver write. See on_saved. */
    http_conn *waiting;

    buf out;

    /* The pickers' lists, and when they were last built.
     *
     * Building them walks every pod and every label on it -- twenty thousand
     * pods with thirty labels each is six hundred thousand insertions, each a
     * scan of what has been collected so far. The page polls every five
     * seconds, per open tab, and namespaces do not appear that often. So this
     * is rebuilt on a timer of its own and shared by every request in between. */
    survey   pickers;
    uint64_t pickers_at_ms;
    bool     pickers_valid;

    http_route routes[4];

    metric *m_views;
    metric *m_saves;
    metric *m_rejects;
};

/* ------------------------------------------------------------ collecting -- */

static void name_set_add(name_set *s, const char *name)
{
    if (!name || !*name)
        return;
    for (uint32_t i = 0; i < s->count; i++) {
        if (strcmp(s->names[i], name) == 0)
            return;
    }
    if (s->count >= CPUI_MAX_NAMES) {
        s->truncated = true;
        return;
    }
    char *copy = strdup(name);
    if (!copy) {
        s->truncated = true;
        return;
    }
    s->names[s->count++] = copy;
}

static void name_set_free(name_set *s)
{
    for (uint32_t i = 0; i < s->count; i++)
        free(s->names[i]);
    s->count = 0;
}

static bool survey_pod(void *ud, const pod_entry *e)
{
    survey *s = ud;
    name_set_add(&s->namespaces, e->namespace_);
    name_set_add(&s->nodes, e->node);

    const char *p    = e->labels;
    uint32_t    left = e->label_count;
    const char *k, *v;
    while (podcache_blob_next(&p, &left, &k, &v))
        name_set_add(&s->label_keys, k);

    /* Container names are held in the same pair layout with an empty value,
     * so the same walk reads them. */
    p    = e->containers;
    left = e->container_count;
    while (podcache_blob_next(&p, &left, &k, &v))
        name_set_add(&s->containers, k);
    return true;
}

static void survey_free(survey *s)
{
    name_set_free(&s->namespaces);
    name_set_free(&s->label_keys);
    name_set_free(&s->nodes);
    name_set_free(&s->containers);
}

/* ------------------------------------------------------- configured rules -- */

/* One condition of a match block, as an operator would write it. */
static int put_cond(char *out, size_t cap, size_t at, const char *key, const kv_condition *kv)
{
    if (!kv->key)
        return (int)at;
    if (kv->value)
        return (int)at + snprintf(out + at, cap - at, "%s%s: %s%s%s", at ? " " : "", key, kv->key,
                                  kv->negated ? "!=" : "=", kv->value);
    return (int)at + snprintf(out + at, cap - at, "%s%s: %s%s", at ? " " : "", key,
                              kv->negated ? "!" : "", kv->key);
}

/* A match block rendered back to something readable. Not the YAML it was
 * written as -- the page is showing what a rule tests, not quoting the file --
 * so an empty block reads as the catch-all it is rather than as "{}". */
static void describe_match(const match_rule *m, char *out, size_t cap)
{
    size_t at = 0;
    out[0]    = '\0';

#define FIELD(k, v)                                                                                \
    do {                                                                                           \
        if ((v) && at + 1 < cap)                                                                   \
            at += (size_t)snprintf(out + at, cap - at, "%s%s: %s", at ? " " : "", (k), (v));        \
    } while (0)

    FIELD("namespace", m->namespace_);
    FIELD("pod", m->pod);
    FIELD("container", m->container);
#undef FIELD

    if (m->has_stream && at + 1 < cap)
        at += (size_t)snprintf(out + at, cap - at, "%sstream: %s", at ? " " : "",
                               log_stream_name(m->stream));
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "label", &m->label);
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "annotation", &m->annotation);
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "field", &m->field);
    if (m->min_severity != LOG_SEV_UNKNOWN && at + 1 < cap)
        at += (size_t)snprintf(out + at, cap - at, "%smin_severity: %s", at ? " " : "",
                               log_severity_name(m->min_severity));
    if (m->where && at + 1 < cap)
        at += (size_t)snprintf(out + at, cap - at, "%swhere: %s", at ? " " : "",
                               expr_text(m->where));

    if (at == 0)
        str_copy(out, cap, "everything");
}

/* What a rule does, in the same words the file uses. */
static void describe_action(const config *cfg, const route_rule *r, char *out, size_t cap)
{
    if (r->drop) {
        str_copy(out, cap, "drop");
        return;
    }
    size_t at = 0;
    out[0]    = '\0';
    for (uint32_t i = 0; i < cfg->sink_count && at + 1 < cap; i++) {
        if (!(r->sinks & (1u << i)))
            continue;
        at += (size_t)snprintf(out + at, cap - at, "%s%s", at ? ", " : "", cfg->sinks[i].name);
    }
    if (at == 0)
        str_copy(out, cap, "nowhere");
}

/* The DaemonSet's configuration, parsed at most once per change to it. */
static const config *agent_config(cpui *ui)
{
    if (!ui->agent_cfg)
        return NULL;

    uint32_t gen = cpstore_generation(ui->agent_cfg);
    if (ui->agent_parsed && ui->agent_parsed_gen == gen)
        return ui->agent_parsed;
    if (!ui->agent_parsed && ui->agent_parsed_gen == gen && ui->agent_parse_err[0])
        return NULL; /* the same document, and it did not parse last time either */

    size_t      len  = 0;
    const char *text = cpstore_text(ui->agent_cfg, &len);

    config_free(ui->agent_parsed);
    ui->agent_parsed        = NULL;
    ui->agent_parse_err[0]  = '\0';
    ui->agent_parsed_gen    = gen;
    if (!len)
        return NULL;

    ui->agent_parsed = config_parse(text, len, ui->agent_parse_err, sizeof(ui->agent_parse_err));
    return ui->agent_parsed;
}

/* Every sink name this control plane has evidence for: the ones in the
 * DaemonSet's ConfigMap, and the ones the connected agents reported.
 *
 * Two sources because neither is sufficient on its own. The ConfigMap is the
 * fleet's intent but may have been edited since the agents last started; what
 * the agents report is what they are actually running but only covers the
 * nodes attached to *this* replica. Their union is what can be checked without
 * refusing a name that some agent really does have.
 *
 * NULL when there is no evidence at all, which is what tells the caller to
 * check the shape and leave the names alone. Released with config_free. */
static config *known_sinks(cpui *ui, const cpserver_subscriber *subs, uint32_t nsubs)
{
    name_set set = { { 0 }, 0, false };

    const config *ac = agent_config(ui);
    for (uint32_t i = 0; ac && i < ac->sink_count; i++)
        name_set_add(&set, ac->sinks[i].name);

    for (uint32_t i = 0; i < nsubs; i++) {
        const char *p = subs[i].sinks;
        while (p && *p) {
            const char *comma = strchr(p, ',');
            size_t      len   = comma ? (size_t)(comma - p) : strlen(p);
            if (len && len < 128) {
                char one[128];
                memcpy(one, p, len);
                one[len] = '\0';
                name_set_add(&set, one);
            }
            if (!comma)
                break;
            p = comma + 1;
        }
    }

    config *out = set.count ? config_for_sink_names((const char *const *)set.names, set.count)
                            : NULL;
    name_set_free(&set);
    return out;
}

/* --------------------------------------------------------------- writing -- */

#define TRY(x)                                                                                     \
    do {                                                                                           \
        if ((x) != 0)                                                                              \
            return false;                                                                          \
    } while (0)

static bool put_json_string(buf *b, const char *s, size_t len)
{
    TRY(buf_putc(b, '"'));
    TRY(buf_append_json_escaped(b, s ? s : "", len));
    TRY(buf_putc(b, '"'));
    return true;
}

static bool put_name_array(buf *b, const name_set *s)
{
    TRY(buf_putc(b, '['));
    for (uint32_t i = 0; i < s->count; i++) {
        if (i)
            TRY(buf_putc(b, ','));
        if (!put_json_string(b, s->names[i], strlen(s->names[i])))
            return false;
    }
    TRY(buf_putc(b, ']'));
    return true;
}

static bool put_agents(buf *b, const cpui *ui, const cpserver_subscriber *subs, uint32_t n,
                       uint64_t now)
{
    (void)ui;
    TRY(buf_putc(b, '['));
    for (uint32_t i = 0; i < n; i++) {
        if (i)
            TRY(buf_putc(b, ','));
        TRY(buf_puts(b, "{\"node\":"));
        if (!put_json_string(b, subs[i].node, strlen(subs[i].node)))
            return false;
        TRY(buf_puts(b, ",\"peer\":"));
        if (!put_json_string(b, subs[i].peer, strlen(subs[i].peer)))
            return false;
        TRY(buf_puts(b, ",\"sinks\":"));
        {
            name_set one = { { 0 }, 0, false };
            const char *p = subs[i].sinks;
            while (p && *p) {
                const char *comma = strchr(p, ',');
                size_t      len   = comma ? (size_t)(comma - p) : strlen(p);
                if (len && len < 128) {
                    char name[128];
                    memcpy(name, p, len);
                    name[len] = '\0';
                    name_set_add(&one, name);
                }
                if (!comma)
                    break;
                p = comma + 1;
            }
            bool ok = put_name_array(b, &one);
            name_set_free(&one);
            if (!ok)
                return false;
        }
        uint64_t held = now > subs[i].since_ms ? now - subs[i].since_ms : 0;
        TRY(buf_printf(b, ",\"connectedSeconds\":%llu}", (unsigned long long)(held / 1000)));
    }
    TRY(buf_putc(b, ']'));
    return true;
}

static bool emit_state(cpui *ui, buf *b, const survey *sv, const cpserver_subscriber *subs,
                       uint32_t nsubs, uint64_t now, const config *sinkcfg,
                       const config_overlay *ov)
{
    size_t      olen  = 0;
    const char *otext = ui->store ? cpstore_text(ui->store, &olen) : "";
    const char *oerr  = ui->store ? cpstore_error(ui->store) : "no override store is configured";

    /* The rule count is what the document actually parses to, not what it
     * looks like. Sink names are left unresolved -- the control plane does not
     * have the agents' configuration -- which is exactly what the NULL base
     * means. */
    uint32_t rules = ov ? config_overlay_rule_count(ov) : 0;

    bool ok = true;
    buf_reset(b);
    TRY(buf_puts(b, "{\"controlPlane\":{\"pod\":"));
    ok = ok && put_json_string(b, ui->pod_name, strlen(ui->pod_name));
    TRY(buf_puts(b, ",\"version\":"));
    ok = ok && put_json_string(b, LOGAGENT_VERSION, strlen(LOGAGENT_VERSION));
    TRY(buf_printf(b, ",\"uptimeSeconds\":%llu}",
                   (unsigned long long)((now > ui->start_ms ? now - ui->start_ms : 0) / 1000)));

    TRY(buf_puts(b, ",\"overrides\":{\"text\":"));
    ok = ok && put_json_string(b, otext, olen);
    TRY(buf_printf(b, ",\"ruleCount\":%u,\"ready\":%s", rules,
                   (ui->store && cpstore_ready(ui->store)) ? "true" : "false"));
    {
        const char *obj = ui->store ? cpstore_object(ui->store) : "(none)";
        const char *key = ui->store ? cpstore_key(ui->store) : "";
        const char *ver = ui->store ? cpstore_version(ui->store) : "";
        TRY(buf_puts(b, ",\"configmap\":"));
        ok = ok && put_json_string(b, obj, strlen(obj));
        TRY(buf_puts(b, ",\"key\":"));
        ok = ok && put_json_string(b, key, strlen(key));
        TRY(buf_puts(b, ",\"resourceVersion\":"));
        ok = ok && put_json_string(b, ver, strlen(ver));
    }
    TRY(buf_puts(b, ",\"error\":"));
    if (oerr)
        ok = ok && put_json_string(b, oerr, strlen(oerr));
    else
        TRY(buf_puts(b, "null"));
    /* The rules themselves, so the page can show them in one order with the
     * configured ones rather than asking somebody to read YAML and sort in
     * their head. */
    TRY(buf_puts(b, ",\"rules\":["));
    for (uint32_t i = 0; ov && i < config_overlay_routes(ov)->count; i++) {
        const route_rule *r = &config_overlay_routes(ov)->rules[i];
        char              m[512], a[256];
        describe_match(&r->match, m, sizeof(m));
        if (sinkcfg)
            describe_action(sinkcfg, r, a, sizeof(a));
        else
            str_copy(a, sizeof(a), r->drop ? "drop" : "(sinks unknown here)");
        if (i)
            TRY(buf_putc(b, ','));
        TRY(buf_printf(b, "{\"priority\":%u,\"match\":", r->priority));
        ok = ok && put_json_string(b, m, strlen(m));
        TRY(buf_puts(b, ",\"action\":"));
        ok = ok && put_json_string(b, a, strlen(a));
        TRY(buf_putc(b, '}'));
    }
    TRY(buf_puts(b, "]}"));

    TRY(buf_printf(b, ",\"cluster\":{\"pods\":%u,\"nodes\":%u,\"listsTruncated\":%s",
                   podcache_count(k8s_podcache(ui->watch)), sv->nodes.count,
                   (sv->namespaces.truncated || sv->label_keys.truncated ||
                    sv->containers.truncated)
                       ? "true"
                       : "false"));
    TRY(buf_puts(b, ",\"resourceVersion\":"));
    {
        const char *rv = k8s_resource_version(ui->watch);
        ok = ok && put_json_string(b, rv ? rv : "", rv ? strlen(rv) : 0);
    }
    TRY(buf_puts(b, ",\"namespaces\":"));
    ok = ok && put_name_array(b, &sv->namespaces);
    TRY(buf_puts(b, ",\"labelKeys\":"));
    ok = ok && put_name_array(b, &sv->label_keys);
    TRY(buf_puts(b, ",\"containers\":"));
    ok = ok && put_name_array(b, &sv->containers);
    TRY(buf_puts(b, "}"));

    /* The configured rules, with the priority each one occupies -- which is
     * what makes an override's number mean something to whoever is typing it.
     * The agents read this file themselves; this is a copy held to show, not
     * anything they are told. */
    TRY(buf_puts(b, ",\"configured\":{\"available\":"));
    {
        const config *ac = agent_config(ui);
        TRY(buf_puts(b, ac ? "true" : "false"));
        TRY(buf_puts(b, ",\"error\":"));
        if (ui->agent_cfg && ui->agent_parse_err[0])
            ok = ok && put_json_string(b, ui->agent_parse_err, strlen(ui->agent_parse_err));
        else if (!ui->agent_cfg)
            ok = ok && put_json_string(b, "control_plane.agent_config is not set", 36);
        else
            TRY(buf_puts(b, "null"));

        TRY(buf_puts(b, ",\"rules\":["));
        for (uint32_t i = 0; ac && i < ac->routes.count; i++) {
            const route_rule *r = &ac->routes.rules[i];
            char              m[512], a[256];
            describe_match(&r->match, m, sizeof(m));
            describe_action(ac, r, a, sizeof(a));
            if (i)
                TRY(buf_putc(b, ','));
            TRY(buf_printf(b, "{\"priority\":%u,\"line\":%d,\"match\":", r->priority, r->line));
            ok = ok && put_json_string(b, m, strlen(m));
            TRY(buf_puts(b, ",\"action\":"));
            ok = ok && put_json_string(b, a, strlen(a));
            TRY(buf_putc(b, '}'));
        }
        TRY(buf_puts(b, "],\"step\":"));
        TRY(buf_printf(b, "%u}", ROUTE_PRIORITY_STEP));
    }

    /* Every sink the fleet is known to have, not just the ones reported by
     * agents attached to this replica. A save goes to the ConfigMap and
     * reaches every agent, so a replica that happens to have no subscriber is
     * still a perfectly good place to write a rule -- and it cannot be, if the
     * form will not offer anywhere to route to. */
    TRY(buf_puts(b, ",\"sinks\":["));
    for (uint32_t i = 0; sinkcfg && i < sinkcfg->sink_count; i++) {
        if (i)
            TRY(buf_putc(b, ','));
        ok = ok && put_json_string(b, sinkcfg->sinks[i].name, strlen(sinkcfg->sinks[i].name));
    }
    TRY(buf_puts(b, "]"));
    /* How many are connected, against how many are listed. A page that shows
     * 512 of 800 without saying so is a page somebody reads as "these are all
     * of them". */
    TRY(buf_printf(b, ",\"agentsTotal\":%u",
                   ui->fanout ? cpserver_subscriber_count(ui->fanout) : 0));
    TRY(buf_puts(b, ",\"agents\":"));
    ok = ok && put_agents(b, ui, subs, nsubs, now);
    TRY(buf_puts(b, "}\n"));
    return ok;
}

#undef TRY

/* Everything the page renders, in one document. One request rather than six,
 * because a page assembled from six is a page that can show six different
 * moments at once. */
/* How long a picker list may be out of date. A namespace that appeared a few
 * seconds ago not being offered yet is nothing; walking a cluster's worth of
 * pods for every open tab every five seconds is real. */
#define CPUI_SURVEY_MS 15000

static const survey *pickers(cpui *ui, uint64_t now)
{
    if (ui->pickers_valid && now - ui->pickers_at_ms < CPUI_SURVEY_MS)
        return &ui->pickers;

    if (ui->pickers_valid)
        survey_free(&ui->pickers);
    memset(&ui->pickers, 0, sizeof(ui->pickers));
    podcache_walk(k8s_podcache(ui->watch), survey_pod, &ui->pickers);
    ui->pickers_at_ms = now;
    ui->pickers_valid = true;
    return &ui->pickers;
}

static bool build_state(cpui *ui, buf *b)
{
    cpserver_subscriber subs[512];
    uint32_t nsubs = ui->fanout ? cpserver_subscribers(ui->fanout, subs, LA_ARRAY_LEN(subs)) : 0;

    /* Owned here, because emit_state has a way out on every buffer append and
     * cannot free anything on all of them. */
    config *sinkcfg = known_sinks(ui, subs, nsubs);

    size_t          olen  = 0;
    const char     *otext = ui->store ? cpstore_text(ui->store, &olen) : "";
    config_overlay *ov    = NULL;
    if (olen) {
        char err[CONFIG_ERROR_MAX];
        ov = config_overlay_parse(sinkcfg, otext, olen, err, sizeof(err));
    }

    uint64_t now = now_mono_ms();
    bool     ok  = emit_state(ui, b, pickers(ui, now), subs, nsubs, now, sinkcfg, ov);

    config_overlay_free(ov);
    config_free(sinkcfg);
    return ok;
}

/* --------------------------------------------------------------- routes -- */

/* A JSON object with one message in it, for every answer the page reads. A
 * bare status code tells the operator that something did not work and nothing
 * about what to change. */
static void reply_json(http_conn *c, int status, const char *reason, const char *field,
                       const char *msg, uint32_t rules)
{
    buf b = BUF_INIT;
    if (buf_printf(&b, "{\"%s\":", field) != 0 || buf_putc(&b, '"') != 0 ||
        buf_append_json_escaped(&b, msg ? msg : "", msg ? strlen(msg) : 0) != 0 ||
        buf_puts(&b, "\"") != 0 || buf_printf(&b, ",\"ruleCount\":%u}\n", rules) != 0) {
        buf_free(&b);
        (void)http_respond(c, 500, "Internal Server Error", "text/plain", "out of memory\n", 14,
                           false);
        return;
    }
    (void)http_respond(c, status, reason, "application/json", b.p, b.len, false);
    buf_free(&b);
}

/* The same shape, on a connection the handler took over. */
static void reply_late(http_conn *c, int status, const char *reason, const char *field,
                       const char *msg)
{
    buf b = BUF_INIT;
    if (buf_printf(&b, "{\"%s\":", field) != 0 || buf_putc(&b, '"') != 0 ||
        buf_append_json_escaped(&b, msg ? msg : "", msg ? strlen(msg) : 0) != 0 ||
        buf_puts(&b, "\",\"ruleCount\":0}\n") != 0) {
        buf_free(&b);
        http_conn_close(c);
        return;
    }
    if (http_respond_late(c, status, reason, "application/json", b.p, b.len) != 0)
        http_conn_close(c);
    buf_free(&b);
}

static http_route_result on_page(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    metric_inc(ui->m_views);
    (void)http_respond(c, 200, "OK", "text/html; charset=utf-8", CPUI_PAGE, sizeof(CPUI_PAGE) - 1,
                       r->head_only);
    return HTTP_ROUTE_DONE;
}

static http_route_result on_state(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (!build_state(ui, &ui->out)) {
        (void)http_respond(c, 500, "Internal Server Error", "text/plain", "out of memory\n", 14,
                           false);
        return HTTP_ROUTE_DONE;
    }
    (void)http_respond(c, 200, "OK", "application/json", ui->out.p, ui->out.len, r->head_only);
    /* A cluster's namespaces and a fleet's agents make this the largest thing
     * the process renders, and it is rendered every few seconds by every open
     * tab. Keeping the capacity between requests is right; keeping a peak one
     * is not. */
    buf_shrink(&ui->out, 64u * 1024u);
    return HTTP_ROUTE_DONE;
}

/* Parses the document and says what it means, changing nothing. The page calls
 * this on Check, and the save path calls the same function first -- so what is
 * checked and what is refused cannot drift apart. */
static bool document_ok(cpui *ui, const char *text, size_t len, char *err, size_t errcap,
                        uint32_t *rules, bool *sinks_checked)
{
    *rules         = 0;
    *sinks_checked = false;
    if (len > CONFIG_OVERLAY_MAX_BYTES) {
        snprintf(err, errcap, "the document is %zu bytes; the limit is %u", len,
                 CONFIG_OVERLAY_MAX_BYTES);
        return false;
    }

    cpserver_subscriber subs[512];
    uint32_t nsubs = ui->fanout ? cpserver_subscribers(ui->fanout, subs, LA_ARRAY_LEN(subs)) : 0;
    config  *sinkcfg = known_sinks(ui, subs, nsubs);
    *sinks_checked   = sinkcfg != NULL;

    config_overlay *o = config_overlay_parse(sinkcfg, text, len, err, errcap);
    config_free(sinkcfg);
    if (!o)
        return false;
    *rules = config_overlay_rule_count(o);
    config_overlay_free(o);
    return true;
}

static http_route_result on_validate(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;

    if (strcmp(r->method, "POST") != 0) {
        reply_json(c, 405, "Method Not Allowed", "error", "check with POST", 0);
        return HTTP_ROUTE_DONE;
    }

    char     err[CONFIG_ERROR_MAX] = { 0 };
    uint32_t rules                 = 0;
    bool     checked               = false;
    if (!document_ok(ui, r->body, r->body_len, err, sizeof(err), &rules, &checked)) {
        reply_json(c, 400, "Bad Request", "error", err, 0);
        return HTTP_ROUTE_DONE;
    }

    char detail[256];
    if (!rules)
        snprintf(detail, sizeof(detail),
                 "No overrides. Routing is each agent's configured table alone.");
    else if (checked)
        snprintf(detail, sizeof(detail), "%u rule(s), and every sink named is one the fleet has.",
                 rules);
    else
        /* No ConfigMap to read and no agent connected, so a sink name was
         * taken on trust. Say so rather than reporting a clean bill the agents
         * may not agree with. */
        snprintf(detail, sizeof(detail),
                 "%u rule(s). No sink names could be checked here -- nothing has told this "
                 "control plane what the agents have -- so a misspelt one is refused on the "
                 "node and counted in logagent_overlay_errors_total.",
                 rules);
    reply_json(c, 200, "OK", "detail", detail, rules);
    return HTTP_ROUTE_DONE;
}

/* The tab that is waiting for an answer, if there still is one.
 *
 * One slot rather than a per-request allocation, because only one write may be
 * in flight and this file refuses a second before it claims anything. Two
 * rules keep the slot honest, and both exist because getting either wrong
 * leaves a tab waiting on an answer that was decided and thrown away:
 *
 *   Nothing but the connection that holds the slot may clear it. A request
 *   that is refused clears it only if it was the one that took it.
 *
 *   A connection stops being a waiter the moment its answer is sent, and its
 *   close callback is detached then -- not left to fire later, when the slot
 *   may belong to somebody else. */
static void on_waiter_closed(void *ud)
{
    cpui *ui = ud;
    ui->waiting = NULL;
}

static void on_saved(void *ud, bool ok, const char *err)
{
    cpui      *ui = ud;
    http_conn *c  = ui->waiting;
    ui->waiting   = NULL;
    if (c)
        http_conn_on_close(c, NULL, NULL);

    if (ok)
        metric_inc(ui->m_saves);
    else
        metric_inc(ui->m_rejects);

    if (!c) {
        /* Nobody is listening any more. The write still happened, and the
         * fan-out has already gone out from the store's observer -- the page
         * being gone does not undo any of it. */
        log_info("web: the override write finished after the client had gone (%s)",
                 ok ? "saved" : (err ? err : "refused"));
        return;
    }

    if (ok)
        reply_late(c, 200, "OK", "detail",
                   "saved to the ConfigMap and pushed to every connected agent");
    else
        reply_late(c, 409, "Conflict", "error", err ? err : "the write was refused");
}

static http_route_result on_overrides(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;

    if (strcmp(r->method, "PUT") != 0) {
        reply_json(c, 405, "Method Not Allowed", "error", "save with PUT", 0);
        return HTTP_ROUTE_DONE;
    }
    if (!ui->store) {
        reply_json(c, 501, "Not Implemented", "error",
                   "this control plane has no override store; set "
                   "control_plane.overrides.configmap",
                   0);
        return HTTP_ROUTE_DONE;
    }

    /* Checked here, before it is stored, so a document that no agent could
     * apply never reaches the ConfigMap. An agent checks it again on arrival
     * -- it has to, since it knows things this does not -- but a store that
     * only holds documents that parse is what keeps the page's view and the
     * fleet's behaviour the same thing. */
    char     err[CONFIG_ERROR_MAX] = { 0 };
    uint32_t rules                 = 0;
    bool     checked               = false;
    if (!document_ok(ui, r->body, r->body_len, err, sizeof(err), &rules, &checked)) {
        metric_inc(ui->m_rejects);
        reply_json(c, 400, "Bad Request", "error", err, 0);
        return HTTP_ROUTE_DONE;
    }

    /* One tab at a time, checked before anything is claimed: the refusal
     * below must not be able to release a slot that belongs to the request
     * still waiting for the apiserver. */
    if (ui->waiting) {
        reply_json(c, 503, "Service Unavailable", "error", "a change is already being saved", 0);
        return HTTP_ROUTE_DONE;
    }

    /* Claimed *before* the call, because http.c may call done() before
     * cpstore_put returns -- a connection refused, a token that will not read.
     * on_saved then answers a connection nothing had claimed yet, and the page
     * waits for a reply that was already decided. */
    ui->waiting = c;
    http_conn_defer(c);
    http_conn_on_close(c, on_waiter_closed, ui);

    if (!cpstore_put(ui->store, r->body, r->body_len, on_saved, ui, err, sizeof(err))) {
        /* Only if it is still ours: cpstore_put can complete synchronously, in
         * which case on_saved has already answered and released it. */
        if (ui->waiting == c) {
            ui->waiting = NULL;
            http_conn_on_close(c, NULL, NULL);
        }
        metric_inc(ui->m_rejects);
        reply_late(c, 503, "Service Unavailable", "error", err);
        return HTTP_ROUTE_STREAM;
    }

    /* The apiserver has not answered yet. The response is written from
     * on_saved, so the connection has to stay open and out of the request
     * deadline's way until then -- which is what a stream is, even though only
     * one short document will ever go down it. */
    log_info("web: %s is saving %zu byte(s) of overrides (%u rule(s))", r->peer, r->body_len,
             rules);
    return HTTP_ROUTE_STREAM;
}

/* -------------------------------------------------------------- lifetime -- */

cpui *cpui_new(evloop *loop, const cpui_config *cfg)
{
    if (!cfg->listen || !*cfg->listen)
        return NULL;

    cpui *ui = calloc(1, sizeof(*ui));
    if (!ui)
        return NULL;

    ui->loop     = loop;
    ui->watch    = cfg->watch;
    ui->fanout   = cfg->fanout;
    ui->store     = cfg->store;
    ui->agent_cfg = cfg->agent_cfg;
    ui->start_ms  = cfg->start_ms;
    ui->out      = (buf)BUF_INIT;
    str_copy(ui->pod_name, sizeof(ui->pod_name), cfg->pod_name ? cfg->pod_name : "control-plane");

    ui->routes[0] = (http_route){ .path = "/", .fn = on_page, .ud = ui };
    ui->routes[1] = (http_route){ .path = "/api/state", .fn = on_state, .ud = ui };
    ui->routes[2] = (http_route){ .path = "/api/validate", .fn = on_validate, .ud = ui };
    ui->routes[3] = (http_route){ .path = "/api/overrides", .fn = on_overrides, .ud = ui };

    http_server_config scfg = {
        .listen         = cfg->listen,
        .max_conns      = CPUI_MAX_CONNS,
        .max_body_bytes = CPUI_MAX_BODY,
        .routes         = ui->routes,
        .route_count    = LA_ARRAY_LEN(ui->routes),
        .what           = "the web interface",
    };
    ui->http = http_server_start_cfg(loop, &scfg);
    if (!ui->http) {
        free(ui);
        return NULL;
    }

    ui->m_views = metrics_series(
        metrics_define("logagent_cp_ui_views_total", METRIC_COUNTER, "Web interface page loads.",
                       NULL), NULL);
    ui->m_saves = metrics_series(
        metrics_define("logagent_cp_ui_saves_total", METRIC_COUNTER,
                       "Override documents saved through the web interface.", NULL), NULL);
    ui->m_rejects = metrics_series(
        metrics_define("logagent_cp_ui_rejects_total", METRIC_COUNTER,
                       "Override documents the web interface refused.", NULL), NULL);

    log_warn("the web interface on %s is unauthenticated: anything that can reach it can change "
             "what the whole fleet collects", cfg->listen);
    return ui;
}

void cpui_free(cpui *ui)
{
    if (!ui)
        return;
    http_server_stop(ui->http);
    buf_free(&ui->out);
    if (ui->pickers_valid)
        survey_free(&ui->pickers);
    config_free(ui->agent_parsed);
    free(ui);
}
