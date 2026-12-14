/* cpui.c -- see cpui.h. */
#include "cpui.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "config.h"
#include "cri.h"
#include "cpui_page.h"
#include "log.h"
#include "metrics.h"
#include "podcache.h"
#include "server.h"
#include "text.h"
#include "util.h"
#include "yaml.h"

/* An override document plus the slack a form adds. The store's own ceiling is
 * CONFIG_OVERLAY_MAX_BYTES and this only has to be at least that; being larger
 * means an oversized document is refused with a message about overrides rather
 * than a bare 413 about bytes. */
static constexpr unsigned CPUI_MAX_BODY = CONFIG_OVERLAY_MAX_BYTES + 8192u;

/* Enough for anybody with the page open. Each one is a short-lived request;
 * there is nothing long-held here. */
static constexpr int CPUI_MAX_CONNS = 32;

/* What the pickers offer. Past this the lists are cut and the page says so --
 * a cluster with three thousand namespaces would otherwise turn every poll
 * into a payload nobody reads. */
static constexpr int CPUI_MAX_NAMES = 200;

/* The distinct namespaces and label keys in the cluster, for the pickers.
 * Linear in the number of pods and linear again in the number of distinct
 * names, which for the sizes involved -- a few dozen namespaces against tens
 * of thousands of pods -- beats building a hash table per request. */
typedef struct {
    char    *names[CPUI_MAX_NAMES];
    uint32_t count;
    bool     truncated;
} name_set;

/* Distinct names counted, not listed: the nodes, of which a cluster can have
 * thousands, and which the page counts rather than offers. Open addressing
 * on a power-of-two table kept at most half full. */
typedef struct {
    char   **slot;
    uint32_t cap;
    uint32_t count;
    bool     at_least; /* out of memory: the count is a floor */
} name_tally;

/* How many label keys get their values collected, and how many values each
 * may have.
 *
 * A key past the value cap offers nothing rather than the first sixteen it
 * happened to meet: pod-template-hash has one value per replica set, and a
 * picker showing sixteen of four thousand hashes is not a choice, it is a
 * random sample presented as one. Hitting the cap also stops the scanning for
 * that key, so the high-cardinality labels are the cheap ones. */
static constexpr int CPUI_MAX_VALUE_KEYS = 64;
static constexpr int CPUI_MAX_VALUES     = 24;

typedef struct {
    char    *key;
    char    *values[CPUI_MAX_VALUES];
    uint32_t count;
    bool     too_many;
} value_set;

typedef struct {
    name_set namespaces;
    name_set label_keys;
    name_set   annotation_keys;
    name_tally nodes;

    /* The values each label key is seen with, so choosing a key can narrow the
     * value box to what exists. */
    value_set label_values[CPUI_MAX_VALUE_KEYS];
    uint32_t  value_key_count;

    /* Workload name plus a star: `logdemo-*` rather than
     * `logdemo-7d9f8b6c4-x2k9p`.
     *
     * Offering the exact pod name would be offering a rule that stops matching
     * the next time the pod is replaced, which is a silent failure and the
     * worst kind this form can produce. The generated part is cut using
     * pod-template-hash where a Deployment put one in the name, and by shape
     * otherwise. */
    name_set pod_prefixes;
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
    lcstore  *logconfigs;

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

    http_route routes[5];

    /* control_plane.ui.hosts, copied: see host_is_ours. */
    char    *hosts[CONFIG_UI_HOSTS_MAX];
    uint32_t host_count;
    bool     host_refusal_said;

    metric *m_views;
    metric *m_foreign_hosts;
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

static uint32_t name_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++)
        h = (h ^ (uint8_t)*s) * 16777619u;
    return h;
}

static void tally_add(name_tally *t, const char *name)
{
    if (!name || !*name || t->at_least)
        return;
    if ((t->count + 1) * 2 > t->cap) {
        uint32_t cap  = t->cap ? t->cap * 2 : 64;
        char   **slot = calloc(cap, sizeof(*slot));
        if (!slot) {
            t->at_least = true;
            return;
        }
        for (uint32_t i = 0; i < t->cap; i++) {
            if (!t->slot[i])
                continue;
            uint32_t k = name_hash(t->slot[i]) & (cap - 1);
            while (slot[k])
                k = (k + 1) & (cap - 1);
            slot[k] = t->slot[i];
        }
        free(t->slot);
        t->slot = slot;
        t->cap  = cap;
    }
    uint32_t k = name_hash(name) & (t->cap - 1);
    for (; t->slot[k]; k = (k + 1) & (t->cap - 1))
        if (strcmp(t->slot[k], name) == 0)
            return;
    if (!(t->slot[k] = strdup(name)))
        t->at_least = true;
    else
        t->count++;
}

static void tally_free(name_tally *t)
{
    for (uint32_t i = 0; i < t->cap; i++)
        free(t->slot[i]);
    free(t->slot);
    *t = (name_tally){ 0 };
}

static void name_set_free(name_set *s)
{
    for (uint32_t i = 0; i < s->count; i++)
        free(s->names[i]);
    s->count = 0;
}

/* The values seen for one label key, or nullptr if that key is not being
 * collected -- either it arrived after the key table filled, or it has more
 * values than are worth offering. */
static value_set *value_slot(survey *s, const char *key)
{
    for (uint32_t i = 0; i < s->value_key_count; i++) {
        if (strcmp(s->label_values[i].key, key) == 0)
            return &s->label_values[i];
    }
    if (s->value_key_count >= CPUI_MAX_VALUE_KEYS)
        return nullptr;
    char *copy = strdup(key);
    if (!copy)
        return nullptr;
    value_set *v = &s->label_values[s->value_key_count++];
    v->key       = copy;
    v->count     = 0;
    v->too_many  = false;
    return v;
}

static void value_add(value_set *v, const char *value)
{
    if (!v || v->too_many || !value || !*value)
        return;
    for (uint32_t i = 0; i < v->count; i++) {
        if (strcmp(v->values[i], value) == 0)
            return;
    }
    if (v->count >= CPUI_MAX_VALUES) {
        /* Released rather than kept: a list nobody will be shown is memory
         * held for nothing, and dropping it here is what makes the
         * high-cardinality keys cost one comparison each from now on. */
        for (uint32_t i = 0; i < v->count; i++)
            free(v->values[i]);
        v->count    = 0;
        v->too_many = true;
        return;
    }
    char *copy = strdup(value);
    if (!copy) {
        v->too_many = true;
        return;
    }
    v->values[v->count++] = copy;
}

/* `logdemo-7d9f8b6c4-x2k9p` -> `logdemo-*`.
 *
 * Every controller that generates a pod name also labels the pod with what it
 * generated, so the cut is read rather than guessed. That matters: the first
 * attempt at this cut a five-character tail as "random" and turned
 * kube-apiserver-logagent-control-plane into kube-apiserver-logagent-control-*,
 * because `plane` is five characters.
 *
 *   Deployment    pod-template-hash is in the name, between two dashes.
 *   DaemonSet     pod-template-generation says so; the name ends in five
 *                 random characters that appear in no label.
 *   StatefulSet   the pod's own name is a label; the tail is its ordinal.
 *   static pod    no controller, and the name is <component>-<node>, so the
 *                 node -- which this cache holds -- locates the cut exactly.
 *
 * Anything else is a pod somebody created by hand. Its name is not generated,
 * so it is offered whole and without a star: that is the thing to match.
 */
static const char *label_of(const pod_entry *e, const char *want)
{
    const char *p    = e->labels;
    uint32_t    left = e->label_count;
    const char *k, *v;
    while (podcache_blob_next(&p, &left, &k, &v)) {
        if (strcmp(k, want) == 0)
            return v;
    }
    return nullptr;
}

/* Where `-<tail>` starts at the end of `name`, or 0 for no match. */
static size_t ends_with_dashed(const char *name, const char *tail)
{
    if (!tail || !*tail)
        return 0;
    size_t nlen = strlen(name), tlen = strlen(tail);
    if (nlen < tlen + 2 || name[nlen - tlen - 1] != '-')
        return 0;
    if (strcmp(name + nlen - tlen, tail) != 0)
        return 0;
    return nlen - tlen - 1;
}

static void add_pod_prefix(name_set *s, const pod_entry *e)
{
    const char *name = e->name;
    if (!name || !*name)
        return;

    size_t cut  = 0;
    bool   glob = true;

    const char *hash = label_of(e, "pod-template-hash");
    if (hash && *hash) {
        size_t hlen = strlen(hash);
        for (const char *at = strstr(name, hash); at; at = strstr(at + 1, hash)) {
            if (at > name && at[-1] == '-' && at[hlen] == '-') {
                cut = (size_t)(at - name - 1);
                break;
            }
        }
    }

    if (!cut && label_of(e, "pod-template-generation")) {
        const char *dash = strrchr(name, '-');
        if (dash && dash != name)
            cut = (size_t)(dash - name);
    }

    if (!cut) {
        const char *own = label_of(e, "statefulset.kubernetes.io/pod-name");
        if (own && strcmp(own, name) == 0) {
            const char *dash = strrchr(name, '-');
            bool        num  = dash && dash[1];
            for (const char *q = dash ? dash + 1 : ""; *q; q++)
                num = num && *q >= '0' && *q <= '9';
            if (num)
                cut = (size_t)(dash - name);
        }
    }

    if (!cut)
        cut = ends_with_dashed(name, e->node);

    if (!cut) {
        /* Not generated by anything: the name itself is the answer. */
        cut  = strlen(name);
        glob = false;
    }

    char out[256];
    if (cut == 0 || cut + 3 > sizeof(out))
        return;
    memcpy(out, name, cut);
    if (glob) {
        out[cut]     = '-';
        out[cut + 1] = '*';
        out[cut + 2] = '\0';
    } else {
        out[cut] = '\0';
    }
    name_set_add(s, out);
}

static bool survey_pod(void *ud, const pod_entry *e)
{
    survey *s = ud;
    name_set_add(&s->namespaces, e->namespace_);
    tally_add(&s->nodes, e->node);

    add_pod_prefix(&s->pod_prefixes, e);

    const char *p    = e->labels;
    uint32_t    left = e->label_count;
    const char *k, *v;
    while (podcache_blob_next(&p, &left, &k, &v)) {
        name_set_add(&s->label_keys, k);
        value_add(value_slot(s, k), v);
    }

    p    = e->annotations;
    left = e->ann_count;
    while (podcache_blob_next(&p, &left, &k, &v))
        name_set_add(&s->annotation_keys, k);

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
    name_set_free(&s->annotation_keys);
    tally_free(&s->nodes);
    name_set_free(&s->containers);
    name_set_free(&s->pod_prefixes);
    for (uint32_t i = 0; i < s->value_key_count; i++) {
        free(s->label_values[i].key);
        for (uint32_t k = 0; k < s->label_values[i].count; k++)
            free(s->label_values[i].values[k]);
    }
    s->value_key_count = 0;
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
    FIELD("owner", m->owner);
#undef FIELD

    if (m->has_stream && at + 1 < cap)
        at += (size_t)snprintf(out + at, cap - at, "%sstream: %s", at ? " " : "",
                               log_stream_name(m->stream));
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "label", &m->label);
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "annotation", &m->annotation);
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "namespace_label", &m->namespace_label);
    if (at + 1 < cap)
        at = (size_t)put_cond(out, cap, at, "field", &m->field);
    if (m->message && at + 1 < cap)
        at += (size_t)snprintf(out + at, cap - at, "%smessage: %s", at ? " " : "", m->message);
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
        return nullptr;

    uint32_t gen = cpstore_generation(ui->agent_cfg);
    if (ui->agent_parsed && ui->agent_parsed_gen == gen)
        return ui->agent_parsed;
    if (!ui->agent_parsed && ui->agent_parsed_gen == gen && ui->agent_parse_err[0])
        return nullptr; /* the same document, and it did not parse last time either */

    size_t      len  = 0;
    const char *text = cpstore_text(ui->agent_cfg, &len);

    config_free(ui->agent_parsed);
    ui->agent_parsed        = nullptr;
    ui->agent_parse_err[0]  = '\0';
    ui->agent_parsed_gen    = gen;
    if (!len)
        return nullptr;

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
 * The DaemonSet's first. Released with name_set_free. */
static void known_sinks(cpui *ui, const cpserver_subscriber *subs, uint32_t nsubs, name_set *out)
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
            if (config_sink_name_ok(p, len)) {
                char one[CONFIG_NAME_MAX];
                memcpy(one, p, len);
                one[len] = '\0';
                name_set_add(&set, one);
            }
            if (!comma)
                break;
            p = comma + 1;
        }
    }

    *out = set;
}

/* Every item of a `sinks:` list in a document, at any depth: the override
 * document's routes and the LogConfig document's alike. */
static void named_sinks(const yaml_node *n, name_set *out)
{
    if (n && n->kind == YAML_SEQ) {
        for (uint32_t i = 0; i < n->u.seq.count; i++)
            named_sinks(n->u.seq.items[i], out);
        return;
    }
    if (!n || n->kind != YAML_MAP)
        return;
    for (const yaml_pair *p = n->u.map.first; p; p = p->next) {
        const yaml_node *v = p->value;
        if (strcmp(p->key, "sinks") != 0 || !v || v->kind != YAML_SEQ) {
            named_sinks(v, out);
            continue;
        }
        for (uint32_t i = 0; i < v->u.seq.count; i++) {
            const yaml_node *it = v->u.seq.items[i];
            if (it->kind != YAML_SCALAR || !config_sink_name_ok(it->u.scalar.s, it->u.scalar.len))
                continue;
            char one[CONFIG_NAME_MAX];
            memcpy(one, it->u.scalar.s, it->u.scalar.len);
            one[it->u.scalar.len] = '\0';
            name_set_add(out, one);
        }
    }
}

/* The sinks documents are checked against, out of every name there is
 * evidence for. An agent has at most CONFIG_MAX_SINKS, and so does the
 * check; a document that every agent takes names only sinks every agent
 * has, so the known names the documents name come first, then the rest in
 * the order of the evidence. In that order alone, names reported past the
 * eighth -- a fleet of two DaemonSets, or a subscriber reporting names of its
 * choosing -- would crowd real ones out, and a save naming one would be
 * refused as naming a sink that is not configured.
 *
 * nullptr when there is no evidence at all, which is what tells the caller to
 * check the shape and leave the names alone. Released with config_free. */
static config *sinks_for(const name_set *known, const char *const *texts, const size_t *lens,
                         uint32_t ntexts)
{
    if (!known->count)
        return nullptr;
    name_set named = { { 0 }, 0, false };
    for (uint32_t t = 0; t < ntexts; t++) {
        if (!texts[t] || !lens[t])
            continue;
        arena      a;
        yaml_error yerr;
        arena_init(&a, 4u * 1024u);
        named_sinks(yaml_parse(&a, texts[t], lens[t], &yerr), &named);
        arena_free(&a);
    }
    /* The set keeps each name once, so the rest are every known name added
     * after the ones the documents use. */
    name_set order = { { 0 }, 0, false };
    for (uint32_t k = 0; k < named.count; k++) {
        for (uint32_t i = 0; i < known->count; i++) {
            if (strcmp(named.names[k], known->names[i]) == 0) {
                name_set_add(&order, known->names[i]);
                break;
            }
        }
    }
    for (uint32_t i = 0; i < known->count; i++)
        name_set_add(&order, known->names[i]);
    config *out = config_for_sink_names((const char *const *)order.names,
                                        LA_MIN(order.count, (uint32_t)CONFIG_MAX_SINKS));
    name_set_free(&order);
    name_set_free(&named);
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

/* One row per LogConfig resource, for emit_state's walk. */
typedef struct {
    buf *b;
    bool ok;
    bool first;
} lc_items;

static void put_lc_item(void *ud, const lcstore_item *it)
{
    lc_items *w = ud;
    if (!w->ok)
        return;
    if (!w->first && buf_putc(w->b, ',') != 0) {
        w->ok = false;
        return;
    }
    w->first = false;

    bool ok = buf_puts(w->b, "{\"namespace\":") == 0;
    ok      = ok && put_json_string(w->b, it->ns, strlen(it->ns));
    ok      = ok && buf_puts(w->b, ",\"name\":") == 0;
    ok      = ok && put_json_string(w->b, it->name, strlen(it->name));
    ok      = ok && buf_puts(w->b, ",\"tier\":") == 0;
    ok      = ok && put_json_string(w->b, it->tier, strlen(it->tier));
    ok      = ok && buf_printf(w->b, ",\"accepted\":%s,\"rules\":%u,\"reason\":",
                               it->accepted ? "true" : "false", it->rules) == 0;
    ok      = ok && put_json_string(w->b, it->reason, strlen(it->reason));
    ok      = ok && buf_puts(w->b, ",\"message\":") == 0;
    ok      = ok && put_json_string(w->b, it->message, strlen(it->message));
    ok      = ok && buf_putc(w->b, '}') == 0;
    w->ok   = ok;
}

static bool emit_state(cpui *ui, buf *b, const survey *sv, const cpserver_subscriber *subs,
                       uint32_t nsubs, uint64_t now, const name_set *known,
                       const config *sinkcfg, const config_overlay *ov, const char *parse_err,
                       const config_logconfig *lc)
{
    size_t      olen  = 0;
    const char *otext = ui->store ? cpstore_text(ui->store, &olen) : "";
    const char *oerr  = ui->store ? cpstore_error(ui->store) : "no override store is configured";
    /* A stored document the known sinks no longer parse -- one renamed in
     * the agents' ConfigMap -- is an error the page has to show: the agents
     * may still be applying it, and "0 rules" would say otherwise. */
    if (!oerr && parse_err && *parse_err)
        oerr = parse_err;

    /* The rule count is what the document actually parses to, not what it
     * looks like. Sink names are left unresolved -- the control plane does not
     * have the agents' configuration -- which is exactly what the nullptr base
     * means. */
    uint32_t rules = ov ? config_overlay_rule_count(ov) : 0;

    buf_reset(b);
    TRY(buf_puts(b, "{\"controlPlane\":{\"pod\":"));
    bool ok = put_json_string(b, ui->pod_name, strlen(ui->pod_name));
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
                    sv->containers.truncated || sv->annotation_keys.truncated ||
                    sv->pod_prefixes.truncated)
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
    TRY(buf_puts(b, ",\"annotationKeys\":"));
    ok = ok && put_name_array(b, &sv->annotation_keys);
    TRY(buf_puts(b, ",\"podPrefixes\":"));
    ok = ok && put_name_array(b, &sv->pod_prefixes);

    /* Keyed by label key, and a key with too many values to be worth choosing
     * from is absent rather than present and empty -- the page offers a list
     * for the keys that have one and leaves the box alone for the rest. */
    TRY(buf_puts(b, ",\"labelValues\":{"));
    {
        bool first = true;
        for (uint32_t i = 0; i < sv->value_key_count; i++) {
            const value_set *vs = &sv->label_values[i];
            if (vs->too_many || vs->count == 0)
                continue;
            if (!first)
                TRY(buf_putc(b, ','));
            first = false;
            ok    = ok && put_json_string(b, vs->key, strlen(vs->key));
            TRY(buf_puts(b, ":["));
            for (uint32_t k = 0; k < vs->count; k++) {
                if (k)
                    TRY(buf_putc(b, ','));
                ok = ok && put_json_string(b, vs->values[k], strlen(vs->values[k]));
            }
            TRY(buf_putc(b, ']'));
        }
    }
    TRY(buf_puts(b, "}"));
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
            ok = ok && put_json_string(b, "control_plane.agent_config is not set",
                                       sizeof("control_plane.agent_config is not set") - 1);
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

    /* The LogConfig resources: each with its verdict, plus the compiled
     * routes so the page can fold them into the one evaluation order, from
     * the document as build_state parsed it against the known sinks. */
    TRY(buf_puts(b, ",\"logconfigs\":{"));
    if (!ui->logconfigs) {
        TRY(buf_puts(b, "\"enabled\":false,\"ready\":false,\"generation\":0,\"bytes\":0,"
                        "\"resources\":[],\"routes\":[]}"));
    } else {
        size_t lclen = 0;
        (void)lcstore_text(ui->logconfigs, &lclen);
        TRY(buf_printf(b, "\"enabled\":true,\"ready\":%s,\"generation\":%u,\"bytes\":%zu",
                       lcstore_ready(ui->logconfigs) ? "true" : "false",
                       lcstore_generation(ui->logconfigs), lclen));

        TRY(buf_puts(b, ",\"resources\":["));
        {
            lc_items w = { .b = b, .ok = true, .first = true };
            lcstore_walk(ui->logconfigs, put_lc_item, &w);
            ok = ok && w.ok;
        }
        TRY(buf_puts(b, "]"));

        TRY(buf_puts(b, ",\"routes\":["));
        {
            const route_table *lt = config_logconfig_routes(lc);
            for (uint32_t i = 0; lc && i < lt->count; i++) {
                const route_rule *r = &lt->rules[i];
                char              m[512], a[256];
                describe_match(&r->match, m, sizeof(m));
                if (sinkcfg)
                    describe_action(sinkcfg, r, a, sizeof(a));
                else
                    str_copy(a, sizeof(a), r->drop ? "drop" : "(sinks unknown here)");
                if (i)
                    TRY(buf_putc(b, ','));
                TRY(buf_printf(b, "{\"priority\":%u,\"origin\":", r->priority));
                ok = ok && put_json_string(b, r->origin ? r->origin : "",
                                           r->origin ? strlen(r->origin) : 0);
                TRY(buf_puts(b, ",\"match\":"));
                ok = ok && put_json_string(b, m, strlen(m));
                TRY(buf_puts(b, ",\"action\":"));
                ok = ok && put_json_string(b, a, strlen(a));
                TRY(buf_putc(b, '}'));
            }
        }
        TRY(buf_puts(b, "]}"));
    }

    /* Every sink the fleet is known to have, not just the ones reported by
     * agents attached to this replica. A save goes to the ConfigMap and
     * reaches every agent, so a replica that happens to have no subscriber is
     * still a perfectly good place to write a rule -- and it cannot be, if the
     * form will not offer anywhere to route to. */
    TRY(buf_puts(b, ",\"sinks\":["));
    for (uint32_t i = 0; i < known->count; i++) {
        if (i)
            TRY(buf_putc(b, ','));
        ok = ok && put_json_string(b, known->names[i], strlen(known->names[i]));
    }
    TRY(buf_puts(b, "]"));

    /* The field names the built-in access log parser produces. Not cluster
     * state and not configuration: a property of this binary, which is why it
     * is asked of the parser rather than written out here. The keys lifted out
     * of JSON and logfmt are whatever an application chose to log and cannot
     * be listed by anything that has not read its records -- the control plane
     * reads none. */
    TRY(buf_puts(b, ",\"fields\":["));
    {
        const char *names[64];
        uint32_t    n = text_access_log_fields(names, _Countof(names));
        for (uint32_t i = 0; i < n; i++) {
            if (i)
                TRY(buf_putc(b, ','));
            ok = ok && put_json_string(b, names[i], strlen(names[i]));
        }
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
static constexpr int CPUI_SURVEY_MS = 15000;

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
    uint32_t nsubs = ui->fanout ? cpserver_subscribers(ui->fanout, subs, _Countof(subs)) : 0;

    /* Owned here, because emit_state has a way out on every buffer append and
     * cannot free anything on all of them: the sinks, and the two documents
     * parsed against them. The LogConfig document is re-parsed for the same
     * reason the override document is: the store validated shape without
     * the sinks, and a mask built without them describes nothing. */
    size_t      olen   = 0;
    const char *otext  = ui->store ? cpstore_text(ui->store, &olen) : "";
    size_t      lclen  = 0;
    const char *lctext = ui->logconfigs ? lcstore_text(ui->logconfigs, &lclen) : "";
    name_set    known;
    known_sinks(ui, subs, nsubs, &known);
    const char *texts[] = { otext, lctext };
    size_t      lens[]  = { olen, lclen };
    config     *sinkcfg = sinks_for(&known, texts, lens, 2);

    config_overlay *ov                    = nullptr;
    char            err[CONFIG_ERROR_MAX] = { 0 };
    if (olen)
        ov = config_overlay_parse(sinkcfg, otext, olen, err, sizeof(err));

    config_logconfig *lc = nullptr;
    if (ui->logconfigs) {
        char lerr[CONFIG_ERROR_MAX] = { 0 };
        lc = config_logconfig_parse(sinkcfg, lctext, lclen, lerr, sizeof(lerr));
    }

    uint64_t now = now_mono_ms();
    bool     ok  = emit_state(ui, b, pickers(ui, now), subs, nsubs, now, &known, sinkcfg, ov,
                              olen && !ov ? err : nullptr, lc);

    config_logconfig_free(lc);
    config_overlay_free(ov);
    config_free(sinkcfg);
    name_set_free(&known);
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

/* A save's answer: the same shape, and the version the document now has. The
 * page's next save is an edit of this document, and has to be able to say so
 * without waiting for its next look at /api/state. */
static void reply_saved(http_conn *c, const char *version)
{
    buf b = BUF_INIT;
    if (buf_puts(&b, "{\"detail\":\"saved to the ConfigMap and pushed to every connected agent\","
                     "\"ruleCount\":0,\"resourceVersion\":\"") != 0 ||
        buf_append_json_escaped(&b, version, strlen(version)) != 0 || buf_puts(&b, "\"}\n") != 0) {
        buf_free(&b);
        http_conn_close(c);
        return;
    }
    if (http_respond_late(c, 200, "OK", "application/json", b.p, b.len) != 0)
        http_conn_close(c);
    buf_free(&b);
}

/* Whether a request names a host the page answers to.
 *
 * Nothing authenticates the page: reaching the port is authority over what
 * the whole cluster collects. What keeps the pod network from it is the
 * NetworkPolicy, and what keeps the internet from it is that it is reached by
 * kubectl port-forward, on the operator's own machine -- where any web page
 * the operator has open can reach it too. A name of its own that resolves
 * to 127.0.0.1 makes that page's requests same-origin with this one, and
 * the browser then reads /api/state and saves an override document for it:
 * DNS rebinding. Such a request names the page's host, not this one's.
 *
 * So the page answers a request that names localhost or an address -- which
 * no page elsewhere can be served under -- or a name in control_plane.ui.hosts,
 * a proxy's in front of it, say; and a request that names no host at all,
 * which no browser sends. A Service's name is not on the list: one ending in
 * .local is answered for by anybody on the operator's network who wants to,
 * by multicast. */
static bool host_is_ours(const cpui *ui, const char *v, size_t vl)
{
    while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
        vl--;
    while (vl && (*v == ' ' || *v == '\t')) {
        v++;
        vl--;
    }
    char   host[256];
    size_t n;
    if (vl && v[0] == '[') {
        const char *end = memchr(v, ']', vl);
        if (!end)
            return false;
        n = (size_t)(end - v) - 1;
        size_t after = (size_t)(end - v) + 1;
        if (after < vl && v[after] != ':')
            return false;
        if (n >= sizeof(host))
            return false;
        memcpy(host, v + 1, n);
        host[n] = '\0';
        struct in6_addr a6;
        return inet_pton(AF_INET6, host, &a6) == 1;
    }
    const char *colon = memchr(v, ':', vl);
    n                 = colon ? (size_t)(colon - v) : vl;
    for (size_t i = n + 1; colon && i < vl; i++)
        if (v[i] < '0' || v[i] > '9')
            return false;
    if (n == 0 || n >= sizeof(host))
        return false;
    for (size_t i = 0; i < n; i++)
        host[i] = (char)(v[i] >= 'A' && v[i] <= 'Z' ? v[i] - 'A' + 'a' : v[i]);
    if (n > 1 && host[n - 1] == '.')
        n--; /* the root, written out */
    host[n] = '\0';
    if (strcmp(host, "localhost") == 0)
        return true;
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1)
        return true;
    for (uint32_t i = 0; i < ui->host_count; i++)
        if (strcasecmp(host, ui->hosts[i]) == 0)
            return true;
    return false;
}

/* host_is_ours, asked of the request, and answered for it when it is not:
 * refused, counted, and said the first time. */
static bool host_refused(cpui *ui, const http_request *r, http_conn *c)
{
    const char *v  = nullptr;
    size_t      vl = 0;
    if (!http_request_header(r, "host", &v, &vl) || host_is_ours(ui, v, vl))
        return false;
    metric_inc(ui->m_foreign_hosts);
    if (!ui->host_refusal_said) {
        ui->host_refusal_said = true;
        log_warn("the web interface refused a request from %s for host %.*s: it answers to "
                 "localhost, an address and the names in control_plane.ui.hosts (said once)",
                 r->peer ? r->peer : "?", (int)(vl < 128 ? vl : 128), v);
    }
    static const char why[] = "this page answers to localhost, an address, and the names in "
                              "control_plane.ui.hosts\n";
    (void)http_respond(c, 403, "Forbidden", "text/plain", why, sizeof(why) - 1, r->head_only);
    return true;
}

/* A POST that a page somewhere else could have sent: one that does not say
 * it carries YAML, as the page's own requests do. A browser sends a
 * cross-origin POST without asking first only when its type is one a form
 * could send -- text/plain among them -- and both POSTs here are a walk of
 * the cluster or a parse on the control plane's one thread: any page open
 * while somebody has the port forwarded could keep it busy. Asking for YAML
 * makes the browser ask first, with an OPTIONS this server does not answer,
 * and send nothing. Refused with 415 and said why. */
static bool not_yaml(const http_request *r, http_conn *c)
{
    const char *v  = nullptr;
    size_t      vl = 0;
    static const char want[] = "application/yaml";
    if (http_request_header(r, "content-type", &v, &vl) && vl >= sizeof(want) - 1 &&
        strncasecmp(v, want, sizeof(want) - 1) == 0 &&
        (vl == sizeof(want) - 1 || v[sizeof(want) - 1] == ';' || v[sizeof(want) - 1] == ' '))
        return false;
    reply_json(c, 415, "Unsupported Media Type", "error",
               "send the document as Content-Type: application/yaml", 0);
    return true;
}

static http_route_result on_page(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (host_refused(ui, r, c))
        return HTTP_ROUTE_DONE;
    metric_inc(ui->m_views);
    (void)http_respond(c, 200, "OK", "text/html; charset=utf-8", CPUI_PAGE, sizeof(CPUI_PAGE) - 1,
                       r->head_only);
    return HTTP_ROUTE_DONE;
}

static http_route_result on_state(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (host_refused(ui, r, c))
        return HTTP_ROUTE_DONE;
    if (!build_state(ui, &ui->out)) {
        (void)http_respond(c, 500, "Internal Server Error", "text/plain", "out of memory\n", 14,
                           false);
        return HTTP_ROUTE_DONE;
    }
    (void)http_respond(c, 200, "OK", "application/json", ui->out.p, ui->out.len, r->head_only);
    /* A cluster's namespaces and a fleet's agents make this the largest thing
     * the process renders, and it is rendered every few seconds by every open
     * tab. Keeping the capacity between requests is right; keeping a peak one
     * is not. http_respond() has copied the bytes, and buf_shrink() only
     * acts on an empty buffer, so the length goes first. */
    buf_reset(&ui->out);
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

    /* The frame this document becomes is sent first on every subscription,
     * so one that cannot fit a subscriber's stream buffer does not degrade --
     * it wedges every agent in a connect/drop loop. JSON escaping is what
     * grows it (a control byte becomes six), so the check is against the
     * escaped size, and it is made here, where the operator reads the answer. */
    if (ui->fanout) {
        buf    esc = BUF_INIT;
        int    rc  = buf_append_json_escaped(&esc, text, len);
        size_t frame = esc.len + 128; /* framing around the text is small */
        /* Half the buffer, not all of it: on a fresh subscription this frame
         * is queued behind the response head and beside the LogConfig frame
         * and the node's pod snapshot, and the cap is measured against what
         * has not drained yet. */
        size_t cap = cpserver_max_stream_bytes(ui->fanout) / 2;
        buf_free(&esc);
        if (rc != 0) {
            snprintf(err, errcap, "out of memory sizing the document");
            return false;
        }
        if (frame > cap) {
            snprintf(err, errcap,
                     "escaped for fan-out the document is about %zu bytes; the "
                     "subscriber buffer holds %zu (control_plane.subscriber_buffer)",
                     frame, cap);
            return false;
        }
    }

    cpserver_subscriber subs[512];
    uint32_t nsubs = ui->fanout ? cpserver_subscribers(ui->fanout, subs, _Countof(subs)) : 0;
    name_set known;
    known_sinks(ui, subs, nsubs, &known);
    config *sinkcfg = sinks_for(&known, &text, &len, 1);
    name_set_free(&known);
    *sinks_checked = sinkcfg != nullptr;

    config_overlay *o = config_overlay_parse(sinkcfg, text, len, err, errcap);
    config_free(sinkcfg);
    if (!o)
        return false;
    *rules = config_overlay_rule_count(o);
    config_overlay_free(o);
    return true;
}


/* ------------------------------------------------------------- explaining -- */

/* How many containers one answer names before it stops listing them. The count
 * keeps going; only the naming stops. Twenty is enough to recognise what was
 * matched and few enough that a rule matching a whole cluster does not produce
 * a response nobody can read. */
static constexpr int EXPLAIN_SAMPLE = 20;

/* How far the walk is reported. A merged table can hold hundreds of rules and
 * the interesting part is the end of the walk, not the middle, so the rules
 * that were ruled out are counted rather than listed past this. */
static constexpr int EXPLAIN_TRAIL = 12;

typedef struct {
    char namespace_[128];
    char pod[256];
    char container[128];
} container_ref;

typedef struct {
    uint32_t      matched; /* containers this rule can apply to */
    uint32_t      certain; /* ... of which it decides outright */
    uint32_t      named;
    /* There is no count of "the metadata could not say". match_rule_applies
     * folds that into "maybe", which is right for it and right here too: this
     * control plane holds every pod in the cluster, so a label it cannot
     * resolve is a label no pod has. */
    container_ref sample[EXPLAIN_SAMPLE];
} rule_reach;

typedef struct {
    uint32_t      priority;
    bool          from_override;
    char          origin[128]; /* the LogConfig resource, or empty */
    match_applies verdict;
    char          match[512];
    char          action[256];
} trail_step;

typedef struct {
    bool          found;
    container_ref who;
    /* The agent would never open this container's log, so no rule is ever
     * asked about it: the collect list said skip, or a configured filter
     * refused it. Answering with a routing verdict here describes records
     * that are not read. */
    bool          not_collected;
    char          not_collected_why[160];
    /* The pod named its own destinations and the table was never consulted. */
    bool          by_annotation;
    char          annotation[256];
    uint32_t      steps;
    uint32_t      considered;
    trail_step    step[EXPLAIN_TRAIL];
    bool          decided;      /* a rule settled it for every record */
    bool          per_record;   /* ... or a rule may, depending on the line */
} decision;

typedef struct {
    cpui               *ui;
    const config       *agent;
    /* For turning a sink mask back into names. See on_explain. */
    const config       *names;
    const pod_meta     *meta;
    /* The collect list of the pushed document and the agent's own input
     * filters, in the order pipeline_accept_file consults them. Without
     * these the page answers for containers the agent never opens. */
    const collect_rule *collect;
    uint32_t            collect_count;
    /* The rules being explained: the document as edited. */
    const route_table  *overlay;
    rule_reach         *reach;
    /* The whole table an agent would evaluate, in its order. */
    const route_rule   *merged;
    uint32_t            merged_count;
    /* The container the caller asked about, as globs. */
    const char         *want_ns;
    const char         *want_pod;
    const char         *want_ctr;
    bool                asked;
    decision            answer;
} explain;

static void ref_of(container_ref *out, const pod_entry *e, const char *container)
{
    str_copy(out->namespace_, sizeof(out->namespace_), e->namespace_ ? e->namespace_ : "");
    str_copy(out->pod, sizeof(out->pod), e->name ? e->name : "");
    str_copy(out->container, sizeof(out->container), container);
}

/* Whether the annotation's value settles anything, which is the pipeline's
 * rule and not merely "the pod carries the annotation": a value naming only
 * sinks that do not exist is a typo, and the agent routes such a pod by the
 * table. See sink_mask_of in pipeline.c, whose answer this mirrors. */
static bool annotation_settles(const explain *x, const char *value)
{
    bool named = false, settled = false;
    for (const char *at = value; *at;) {
        while (*at == ' ' || *at == ',')
            at++;
        if (!*at)
            break;
        const char *end = at;
        while (*end && *end != ',' && *end != ' ')
            end++;
        size_t len = (size_t)(end - at);
        named      = true;
        if (len == 4 && memcmp(at, "none", 4) == 0)
            settled = true;
        else if (len < CONFIG_NAME_MAX) {
            char name[CONFIG_NAME_MAX];
            memcpy(name, at, len);
            name[len] = '\0';
            if (config_sink_index(x->agent, name) >= 0)
                settled = true;
        }
        at = end;
    }
    return !named || settled;
}

/* The annotation the pod carries naming its own sinks, or nullptr. Checked before
 * the table because the pipeline checks it before the table: a pod that named
 * its destinations never reaches a routing rule, and an explanation that walks
 * the table anyway would be describing a decision nobody makes.
 *
 * Only when it settles something, for the same reason: a page that reports a
 * misspelt annotation as decisive describes a pod shipping nowhere, while the
 * agent ships it by the table. */
static const char *sink_annotation_of(const explain *x, const pod_identity *id)
{
    if (!x->agent || !x->meta || !x->meta->annotation || !x->meta->known)
        return nullptr;
    const char *key = x->agent->enrich.sink_annotation;
    if (!key || !*key || !x->meta->known(x->meta->ud, id))
        return nullptr;
    const char *value = x->meta->annotation(x->meta->ud, id, key);
    if (!value || !annotation_settles(x, value))
        return nullptr;
    return value;
}

/* Whether the agent would read this container's log at all, in the order
 * pipeline_accept_file asks: the pushed collect list first, since it can
 * overrule the configured filters in either direction, then the filters. */
static bool would_collect(const explain *x, const pod_identity *id, char *why, size_t whycap)
{
    switch (collect_check(x->collect, x->collect_count, id, x->meta)) {
    case COLLECT_SKIP:
        str_copy(why, whycap, "a collect rule in the LogConfig document turns it off");
        return false;
    case COLLECT_READ:
    case COLLECT_UNKNOWN:
        return true;
    case COLLECT_DEFAULT:
        break;
    }
    if (!x->agent)
        return true;
    switch (filter_check(&x->agent->input.filter, id, x->meta)) {
    case FILTER_REJECT:
        str_copy(why, whycap, "the agent's input filter excludes it");
        return false;
    case FILTER_SUPPRESS:
        str_copy(why, whycap, "collection for it is turned off");
        return false;
    default:
        return true;
    }
}

static void walk_table(explain *x, const pod_identity *id, decision *out)
{
    /* Before anything about routing: a container the agent does not open
     * produces no records for a rule to decide about, and an explanation
     * that walks the table anyway is describing records nobody reads. */
    if (!would_collect(x, id, out->not_collected_why, sizeof(out->not_collected_why))) {
        out->not_collected = true;
        return;
    }

    const char *ann = sink_annotation_of(x, id);
    if (ann) {
        out->by_annotation = true;
        str_copy(out->annotation, sizeof(out->annotation), ann);
        return;
    }

    for (uint32_t i = 0; i < x->merged_count; i++) {
        const route_rule *r = &x->merged[i];
        match_applies     a = match_rule_applies(&r->match, id, x->meta);
        if (a == APPLIES_NEVER) {
            out->considered++;
            continue;
        }
        /* The trail is capped, but the rule that decides is always in it:
         * past the cap it takes the place of the last one listed, since the
         * page names the decider by the trail's last entry. */
        if (out->steps < EXPLAIN_TRAIL || a == APPLIES_ALWAYS) {
            trail_step *s   = out->steps < EXPLAIN_TRAIL ? &out->step[out->steps++]
                                                         : &out->step[EXPLAIN_TRAIL - 1];
            s->priority     = r->priority;
            s->from_override = r->source == ROUTE_FROM_OVERRIDE;
            str_copy(s->origin, sizeof(s->origin), r->origin ? r->origin : "");
            s->verdict      = a;
            describe_match(&r->match, s->match, sizeof(s->match));
            if (x->names)
                describe_action(x->names, r, s->action, sizeof(s->action));
            else
                str_copy(s->action, sizeof(s->action), r->drop ? "drop" : "send");
        }
        out->considered++;
        if (a == APPLIES_ALWAYS) {
            out->decided = true;
            return;
        }
        out->per_record = true;
    }
}

static bool glob_or_any(const char *pattern, const char *value)
{
    if (!pattern || !*pattern)
        return true;
    return value && glob_match(pattern, value);
}

static bool explain_pod(void *ud, const pod_entry *e)
{
    explain *x = ud;

    const char *p    = e->containers;
    uint32_t    left = e->container_count;
    const char *name, *unused;
    while (podcache_blob_next(&p, &left, &name, &unused)) {
        pod_identity id = {
            .namespace_ = (char *)(void *)(uintptr_t)e->namespace_,
            .pod        = (char *)(void *)(uintptr_t)e->name,
            .pod_uid    = (char *)(void *)(uintptr_t)e->uid,
            .container  = (char *)(void *)(uintptr_t)name,
        };

        for (uint32_t i = 0; x->overlay && i < x->overlay->count; i++) {
            rule_reach   *g = &x->reach[i];
            match_applies a = match_rule_applies(&x->overlay->rules[i].match, &id, x->meta);
            if (a == APPLIES_NEVER)
                continue;
            g->matched++;
            if (a == APPLIES_ALWAYS)
                g->certain++;
            if (g->named < EXPLAIN_SAMPLE)
                ref_of(&g->sample[g->named++], e, name);
        }

        if (x->asked && !x->answer.found && glob_or_any(x->want_ns, e->namespace_) &&
            glob_or_any(x->want_pod, e->name) && glob_or_any(x->want_ctr, name)) {
            x->answer.found = true;
            ref_of(&x->answer.who, e, name);
            walk_table(x, &id, &x->answer);
        }
    }
    return true;
}

static http_route_result on_validate(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (host_refused(ui, r, c))
        return HTTP_ROUTE_DONE;

    if (strcmp(r->method, "POST") != 0) {
        reply_json(c, 405, "Method Not Allowed", "error", "check with POST", 0);
        return HTTP_ROUTE_DONE;
    }
    if (not_yaml(r, c))
        return HTTP_ROUTE_DONE;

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
    ui->waiting = nullptr;
}

static void on_saved(void *ud, bool ok, const char *err)
{
    cpui      *ui = ud;
    http_conn *c  = ui->waiting;
    ui->waiting   = nullptr;
    if (c)
        http_conn_on_close(c, nullptr, nullptr);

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
        reply_saved(c, cpstore_version(ui->store));
    else
        reply_late(c, 409, "Conflict", "error", err ? err : "the write was refused");
}


/* What the rules in a document would do, answered from the pods this control
 * plane holds rather than from what somebody expects.
 *
 * Two questions, one walk of the cache, because they are the same question
 * from opposite ends: "what does this rule match" and "which rule decides this
 * container". The second is the one people arrive with.
 *
 * POST, and the body is the document being edited -- so the answer is about
 * what would happen if it were saved, which is the only moment the answer is
 * useful. An empty body asks about the document already in force. */
static http_route_result on_explain(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (host_refused(ui, r, c))
        return HTTP_ROUTE_DONE;

    if (strcmp(r->method, "POST") != 0) {
        reply_json(c, 405, "Method Not Allowed", "error", "ask with POST", 0);
        return HTTP_ROUTE_DONE;
    }
    if (not_yaml(r, c))
        return HTTP_ROUTE_DONE;
    if (r->body_len > CONFIG_OVERLAY_MAX_BYTES) {
        reply_json(c, 400, "Bad Request", "error", "the document is too large to explain", 0);
        return HTTP_ROUTE_DONE;
    }

    const char *text = r->body;
    size_t      len  = r->body_len;
    if (!len && ui->store)
        text = cpstore_text(ui->store, &len);

    /* Parsed against the sinks the fleet is known to have, exactly as a save
     * would be. Without them a `sinks: [loki]` rule parses to an empty mask and
     * the explanation says the rule routes nowhere -- the one answer worse than
     * no answer, because it is confident and wrong. */
    cpserver_subscriber subs[512];
    uint32_t nsubs = ui->fanout ? cpserver_subscribers(ui->fanout, subs, _Countof(subs)) : 0;
    size_t      lclen  = 0;
    const char *lctext = ui->logconfigs ? lcstore_text(ui->logconfigs, &lclen) : "";
    name_set    known;
    known_sinks(ui, subs, nsubs, &known);
    const char *texts[] = { text, lctext };
    size_t      lens[]  = { len, lclen };
    config     *sinkcfg = sinks_for(&known, texts, lens, 2);
    name_set_free(&known);

    char            err[CONFIG_ERROR_MAX] = { 0 };
    config_overlay *ov = config_overlay_parse(sinkcfg, text, len, err, sizeof(err));
    if (!ov) {
        config_free(sinkcfg);
        reply_json(c, 400, "Bad Request", "error", err, 0);
        return HTTP_ROUTE_DONE;
    }

    explain x = { .ui = ui };
    x.agent   = agent_config(ui);
    /* Names the sinks in a mask. The overrides' masks were built against
     * sinkcfg, so that is what can name them again. */
    x.names   = sinkcfg ? sinkcfg : x.agent;
    x.overlay = config_overlay_routes(ov);

    pod_meta meta;
    k8s_pod_meta(ui->watch, &meta);
    x.meta = &meta;

    char ns[128] = { 0 }, pod[256] = { 0 }, ctr[128] = { 0 };
    (void)url_query_get(r->query, r->query_len, "ns", ns, sizeof(ns));
    (void)url_query_get(r->query, r->query_len, "pod", pod, sizeof(pod));
    (void)url_query_get(r->query, r->query_len, "container", ctr, sizeof(ctr));
    x.want_ns  = ns;
    x.want_pod = pod;
    x.want_ctr = ctr;
    x.asked    = ns[0] || pod[0] || ctr[0];

    /* The table an agent would evaluate: its configured rules, the compiled
     * LogConfig routes, and this document, in the order route_merge_n puts
     * them. Built here from the same function the agents use, so the order
     * shown is the order run. */
    /* The compiled document, re-parsed against the known sinks: the store's
     * own table was validated with none, so its masks describe nothing, and
     * an explanation that says "nowhere" about a rule that routes somewhere
     * is confident and wrong. */
    config_logconfig *lcdoc = nullptr;
    if (ui->logconfigs) {
        char lcerr[CONFIG_ERROR_MAX];
        lcdoc = config_logconfig_parse(sinkcfg, lctext, lclen, lcerr, sizeof(lcerr));
    }
    const route_table *lct   = config_logconfig_routes(lcdoc);
    x.collect                = config_logconfig_collect(lcdoc, &x.collect_count);
    uint32_t           n_cfg = x.agent ? x.agent->routes.count : 0;
    uint32_t           n_lc  = lct ? lct->count : 0;
    uint32_t           n_ov  = x.overlay ? x.overlay->count : 0;
    route_rule *merged = (n_cfg + n_lc + n_ov) ? calloc(n_cfg + n_lc + n_ov, sizeof(*merged))
                                               : nullptr;
    uint32_t    merged_count = 0;
    const route_table *const tables[] = { x.agent ? &x.agent->routes : nullptr, lct, x.overlay };
    if (merged && route_merge_n(tables, 3, merged, n_cfg + n_lc + n_ov, &merged_count)) {
        x.merged       = merged;
        x.merged_count = merged_count;
    } else if (x.overlay) {
        /* Nothing to merge with, or no memory to do it. The overrides alone
         * are still worth walking, and the answer says what it could not
         * see. */
        x.merged       = x.overlay->rules;
        x.merged_count = x.overlay->count;
    }

    rule_reach *reach = nullptr;
    uint32_t    nrules = x.overlay ? x.overlay->count : 0;
    if (nrules) {
        reach = calloc(nrules, sizeof(*reach));
        if (!reach) {
            free(merged);
            config_logconfig_free(lcdoc);
            config_overlay_free(ov);
            config_free(sinkcfg);
            reply_json(c, 503, "Service Unavailable", "error", "out of memory", 0);
            return HTTP_ROUTE_DONE;
        }
    }
    x.reach = reach;

    podcache_walk(k8s_podcache(ui->watch), explain_pod, &x);

    buf *b = &ui->out;
    buf_reset(b);
    bool ok = true;
#define TRY(expr)                                                                                  \
    do {                                                                                           \
        if (!ok || (expr) != 0) {                                                                  \
            ok = false;                                                                            \
            goto done;                                                                             \
        }                                                                                          \
    } while (0)

    TRY(buf_printf(b, "{\"pods\":%u,\"tableKnown\":%s,\"rules\":[",
                   podcache_count(k8s_podcache(ui->watch)), x.agent ? "true" : "false"));
    for (uint32_t i = 0; i < nrules; i++) {
        const route_rule *rr = &x.overlay->rules[i];
        const rule_reach *g  = &reach[i];
        char              m[512], a[256];
        describe_match(&rr->match, m, sizeof(m));
        if (x.names)
            describe_action(x.names, rr, a, sizeof(a));
        else
            str_copy(a, sizeof(a), rr->drop ? "drop" : "send");
        if (i)
            TRY(buf_putc(b, ','));
        TRY(buf_printf(b, "{\"priority\":%u,\"containers\":%u,\"certain\":%u,\"match\":",
                       rr->priority, g->matched, g->certain));
        ok = ok && put_json_string(b, m, strlen(m));
        TRY(buf_puts(b, ",\"action\":"));
        ok = ok && put_json_string(b, a, strlen(a));
        TRY(buf_puts(b, ",\"sample\":["));
        for (uint32_t k = 0; k < g->named; k++) {
            if (k)
                TRY(buf_putc(b, ','));
            TRY(buf_puts(b, "{\"namespace\":"));
            ok = ok && put_json_string(b, g->sample[k].namespace_, strlen(g->sample[k].namespace_));
            TRY(buf_puts(b, ",\"pod\":"));
            ok = ok && put_json_string(b, g->sample[k].pod, strlen(g->sample[k].pod));
            TRY(buf_puts(b, ",\"container\":"));
            ok = ok && put_json_string(b, g->sample[k].container, strlen(g->sample[k].container));
            TRY(buf_putc(b, '}'));
        }
        TRY(buf_printf(b, "],\"listed\":%u}", g->named));
    }
    TRY(buf_puts(b, "]"));

    if (x.asked) {
        const decision *dq = &x.answer;
        TRY(buf_printf(b, ",\"decide\":{\"found\":%s", dq->found ? "true" : "false"));
        if (dq->found) {
            TRY(buf_puts(b, ",\"who\":{\"namespace\":"));
            ok = ok && put_json_string(b, dq->who.namespace_, strlen(dq->who.namespace_));
            TRY(buf_puts(b, ",\"pod\":"));
            ok = ok && put_json_string(b, dq->who.pod, strlen(dq->who.pod));
            TRY(buf_puts(b, ",\"container\":"));
            ok = ok && put_json_string(b, dq->who.container, strlen(dq->who.container));
            TRY(buf_putc(b, '}'));
            TRY(buf_printf(b, ",\"notCollected\":%s", dq->not_collected ? "true" : "false"));
            if (dq->not_collected) {
                TRY(buf_puts(b, ",\"notCollectedWhy\":"));
                ok = ok && put_json_string(b, dq->not_collected_why,
                                           strlen(dq->not_collected_why));
            }
            TRY(buf_printf(b, ",\"byAnnotation\":%s", dq->by_annotation ? "true" : "false"));
            if (dq->by_annotation) {
                TRY(buf_puts(b, ",\"annotation\":"));
                ok = ok && put_json_string(b, dq->annotation, strlen(dq->annotation));
            }
            TRY(buf_printf(b, ",\"decided\":%s,\"perRecord\":%s,\"considered\":%u,\"trail\":[",
                           dq->decided ? "true" : "false", dq->per_record ? "true" : "false",
                           dq->considered));
            for (uint32_t i = 0; i < dq->steps; i++) {
                const trail_step *s = &dq->step[i];
                if (i)
                    TRY(buf_putc(b, ','));
                TRY(buf_printf(b, "{\"priority\":%u,\"override\":%s,\"origin\":",
                               s->priority, s->from_override ? "true" : "false"));
                ok = ok && put_json_string(b, s->origin, strlen(s->origin));
                TRY(buf_printf(b, ",\"verdict\":\"%s\",\"match\":",
                               s->verdict == APPLIES_ALWAYS ? "always" : "maybe"));
                ok = ok && put_json_string(b, s->match, strlen(s->match));
                TRY(buf_puts(b, ",\"action\":"));
                ok = ok && put_json_string(b, s->action, strlen(s->action));
                TRY(buf_putc(b, '}'));
            }
            TRY(buf_puts(b, "]"));
        }
        TRY(buf_puts(b, "}"));
    }
    TRY(buf_puts(b, "}\n"));

done:
#undef TRY
    free(reach);
    free(merged);
    config_logconfig_free(lcdoc);
    config_overlay_free(ov);
    config_free(sinkcfg);
    if (ok)
        (void)http_respond(c, 200, "OK", "application/json", b->p, b->len, r->head_only);
    else
        reply_json(c, 503, "Service Unavailable", "error", "the answer did not fit", 0);
    /* As for the state: http_respond() has copied the bytes, and a cluster's
     * worth of pods is not kept between requests. */
    buf_reset(b);
    buf_shrink(b, 64u * 1024u);
    return HTTP_ROUTE_DONE;
}

static http_route_result on_overrides(void *ud, const http_request *r, http_conn *c)
{
    cpui *ui = ud;
    if (host_refused(ui, r, c))
        return HTTP_ROUTE_DONE;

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

    /* If-Match: the version of the document the editor was filled from, the
     * way /api/state gave it. The page sends it with every save, and it is
     * what makes two people with the page open a conflict rather than the
     * second one winning: the store polls, so by the time the second save
     * arrives the store may already hold the first one's document, and has
     * no way to know the second was not written with it in view. A client
     * that sends no such header makes no such claim. */
    char        based_on[64];
    const char *base = nullptr;
    {
        const char *v  = nullptr;
        size_t      vl = 0;
        if (http_request_header(r, "if-match", &v, &vl)) {
            while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
                vl--;
            if (vl < 2 || v[0] != '"' || v[vl - 1] != '"' || vl - 2 >= sizeof(based_on)) {
                reply_json(c, 400, "Bad Request", "error",
                           "If-Match takes the document's resourceVersion in double quotes, as "
                           "/api/state gives it",
                           0);
                return HTTP_ROUTE_DONE;
            }
            memcpy(based_on, v + 1, vl - 2);
            based_on[vl - 2] = '\0';
            base             = based_on;
        }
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

    if (!cpstore_put(ui->store, r->body, r->body_len, base, on_saved, ui, err, sizeof(err))) {
        /* Only if it is still ours: cpstore_put can complete synchronously, in
         * which case on_saved has already answered and released it. */
        if (ui->waiting == c) {
            ui->waiting = nullptr;
            http_conn_on_close(c, nullptr, nullptr);
        }
        metric_inc(ui->m_rejects);
        reply_late(c, 503, "Service Unavailable", "error", err);
        return HTTP_ROUTE_STREAM;
    }

    /* The apiserver has not answered yet. The response is written from
     * on_saved, so the connection has to stay open and out of the request
     * deadline's way until then -- which is what a stream is, even though only
     * one short document will ever go down it. */
    if (ui->waiting == c)
        log_info("web: %s is saving %zu byte(s) of overrides (%u rule(s))", r->peer,
                 r->body_len, rules);
    return HTTP_ROUTE_STREAM;
}

/* -------------------------------------------------------------- lifetime -- */

cpui *cpui_new(evloop *loop, const cpui_config *cfg)
{
    if (!cfg->listen || !*cfg->listen)
        return nullptr;

    cpui *ui = calloc(1, sizeof(*ui));
    if (!ui)
        return nullptr;

    ui->loop     = loop;
    ui->watch    = cfg->watch;
    ui->fanout   = cfg->fanout;
    ui->store     = cfg->store;
    ui->agent_cfg = cfg->agent_cfg;
    ui->logconfigs = cfg->logconfigs;
    ui->start_ms  = cfg->start_ms;
    ui->out      = (buf)BUF_INIT;
    str_copy(ui->pod_name, sizeof(ui->pod_name), cfg->pod_name ? cfg->pod_name : "control-plane");
    for (uint32_t i = 0; i < cfg->host_count && i < CONFIG_UI_HOSTS_MAX; i++) {
        if (!(ui->hosts[i] = strdup(cfg->hosts[i]))) {
            cpui_free(ui);
            return nullptr;
        }
        ui->host_count++;
    }

    ui->routes[0] = (http_route){ .path = "/", .fn = on_page, .ud = ui };
    ui->routes[1] = (http_route){ .path = "/api/state", .fn = on_state, .ud = ui };
    ui->routes[2] = (http_route){ .path = "/api/validate", .fn = on_validate, .ud = ui };
    ui->routes[3] = (http_route){ .path = "/api/overrides", .fn = on_overrides, .ud = ui };
    ui->routes[4] = (http_route){ .path = "/api/explain", .fn = on_explain, .ud = ui };

    http_server_config scfg = {
        .listen         = cfg->listen,
        .max_conns      = CPUI_MAX_CONNS,
        .max_body_bytes = CPUI_MAX_BODY,
        .routes         = ui->routes,
        .route_count    = _Countof(ui->routes),
        .what           = "the web interface",
        .name           = "ui",
    };
    ui->http = http_server_start_cfg(loop, &scfg);
    if (!ui->http) {
        cpui_free(ui);
        return nullptr;
    }

    ui->m_views = metrics_series(
        metrics_define("logagent_cp_ui_views_total", METRIC_COUNTER, "Web interface page loads.",
                       nullptr), nullptr);
    ui->m_saves = metrics_series(
        metrics_define("logagent_cp_ui_saves_total", METRIC_COUNTER,
                       "Override documents saved through the web interface.", nullptr), nullptr);
    ui->m_rejects = metrics_series(
        metrics_define("logagent_cp_ui_rejects_total", METRIC_COUNTER,
                       "Override documents the web interface refused.", nullptr), nullptr);
    ui->m_foreign_hosts = metrics_series(
        metrics_define("logagent_cp_ui_foreign_hosts_total", METRIC_COUNTER,
                       "Requests to the web interface for a host it does not answer to: a page "
                       "elsewhere reaching it through a browser, or a name missing from "
                       "control_plane.ui.hosts.",
                       nullptr),
        nullptr);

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
    for (uint32_t i = 0; i < ui->host_count; i++)
        free(ui->hosts[i]);
    free(ui);
}
