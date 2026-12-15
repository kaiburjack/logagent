#include "conn.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "keepalive.h"
#include "log.h"
#include "metrics.h"
#include "resolver.h"
#include "util.h"

#if LOGAGENT_HAVE_TLS
#  include <mbedtls/error.h>
/* Only for the MBEDTLS_ERR_NET_* constants: MBEDTLS_NET_C is switched off in
 * our configuration precisely so that nobody can reach for mbedTLS's own
 * blocking socket layer by accident. The callbacks below are the transport. */
#  include <mbedtls/net_sockets.h>
#  include <mbedtls/ssl.h>
#  include <mbedtls/x509_crt.h>
#  include <psa/crypto.h>

#  include "aesgcm.h"
#endif

static constexpr int CONN_HOST_MAX             = 256;
static constexpr int CONN_ERR_MAX              = 192;
static constexpr unsigned CONN_DEFAULT_TIMEOUT = 10000u;

/* ------------------------------------------------------------------ DNS --
 *
 * getaddrinfo() blocks, so it is asked only when a connection is actually
 * being established, and its answer is remembered for a minute. A resolver's
 * failure is remembered too, for less long, because a failure is the
 * expensive answer: a resolver that is down is a lookup that blocks for its
 * full timeout across every search domain -- ten seconds a name in a pod --
 * and a sink reconnecting on its backoff would otherwise pay that on every
 * attempt. A kube-dns outage then costs one lookup per host per ten seconds
 * rather than one per reconnect, and a name that starts resolving is picked
 * up within the same ten seconds.
 *
 * Once the agent runs, the lookups are not made on the loop at all: the
 * resolver's thread (resolver.h) makes them, and a connection whose name is
 * being looked up is connecting, against its connect timeout, until the
 * answer comes back through the loop (dns_answered). Every connection
 * waiting on one name waits on the one lookup. They are made on the loop
 * only where the thread is not running: a configuration check, a test, a
 * start that could not start it. logagent_dns_block_ms_total counts what
 * those cost the loop: a lookup the cluster's DNS does not answer -- a node
 * that comes up before it is reachable -- holds the loop ten seconds a name,
 * with nothing read or sent and the kubelet's probes unanswered.
 *
 * A name keeps every address it was given, in the resolver's order, and a
 * connection goes through them: refused at one, it goes straight on to the
 * next. localhost is ::1 and then 127.0.0.1 wherever IPv6 is configured, and
 * a server bound to 0.0.0.0 refuses the first; a load balancer's name has
 * several, and one of them may be down. The address a connection was last
 * established to is the one tried first; one that failed sends the next
 * connection to the one after it -- a connect that times out has used the
 * attempt up, and the next attempt starts there. A name every address of
 * which has failed in a row is asked again soon, since its answer is then
 * what is most likely wrong.
 */

static constexpr int DNS_CACHE_SIZE            = 8;
static constexpr int DNS_ADDRS_MAX             = 8;
static constexpr unsigned DNS_TTL_MS           = 60000u;
static constexpr unsigned DNS_NEGATIVE_TTL_MS  = 10000u;
static constexpr unsigned DNS_SLOW_MS          = 250u;

/* One address of a name, as connect() takes it. */
typedef struct {
    union {
        struct sockaddr     sa;
        struct sockaddr_in  in;
        struct sockaddr_in6 in6;
    } u;
    socklen_t len;
} dns_addr;

typedef struct {
    char     host[CONN_HOST_MAX];
    uint16_t port;
    dns_addr addr[DNS_ADDRS_MAX];
    uint32_t count; /* 0 for a remembered failure */
    /* The address a connection tries first: the one a connection was last
     * established to, or the one after the last that failed. */
    uint32_t first;
    /* Connections that failed in a row since one was last established. */
    uint32_t failed;
    char     err[CONN_ERR_MAX];
    uint64_t expires_ms;
    bool     used;
    /* Connections established to this address right now. While there is one
     * the address is known to be good, whatever its age: asking again would
     * stop the loop to be told what a working connection already says --
     * and the connections opened beside a working one are opened when the
     * load is rising, which is the worst moment to stop it. */
    unsigned                live;
    /* Every address has failed in turn since a connection was last
     * established. The live ones say only that an address took them once:
     * a server that drains, and a name that moved on to another. */
    bool                    doubted;
} dns_entry;

static dns_entry      g_dns[DNS_CACHE_SIZE];
static conn_resolver         *g_resolve = getaddrinfo;
static conn_resolver_release *g_release = freeaddrinfo;

void conn_set_resolver(conn_resolver *fn, conn_resolver_release *release)
{
    g_resolve = fn ? fn : getaddrinfo;
    g_release = release ? release : freeaddrinfo;
}
static unsigned  g_dns_next; /* round-robin eviction */

static struct {
    metric *hit;
    metric *miss;
    metric *error;
    metric *negative; /* answered from a remembered failure */
    metric *block_ms;
} g_dns_metrics;

static void dns_metrics_init(void)
{
    if (g_dns_metrics.hit)
        return;
    metric_family *f = metrics_define("logagent_dns_lookups_total", METRIC_COUNTER,
                                      "Host lookups, by whether the cache answered them.",
                                      "result");
    g_dns_metrics.hit      = metrics_series(f, "hit");
    g_dns_metrics.miss     = metrics_series(f, "miss");
    g_dns_metrics.error    = metrics_series(f, "error");
    g_dns_metrics.negative = metrics_series(f, "negative");
    g_dns_metrics.block_ms =
        metrics_series(metrics_define("logagent_dns_block_ms_total", METRIC_COUNTER,
                                      "Milliseconds the event loop spent inside getaddrinfo, "
                                      "where the resolver's thread could not make the lookup.",
                                      nullptr),
                       nullptr);
}

static bool same_addr(const dns_addr *a, const dns_addr *b)
{
    return a->len == b->len && memcmp(&a->u, &b->u, a->len) == 0;
}

/* The entry's addresses into out, the one to try first first. */
static uint32_t dns_addrs_of(const dns_entry *e, dns_addr *out)
{
    for (uint32_t i = 0; i < e->count; i++)
        out[i] = e->addr[(e->first + i) % e->count];
    return e->count;
}

/* What the cache says about host:port: 1 with its addresses in out, 0 with
 * the failure it remembers in err, -1 when it has nothing to say and the
 * name has to be asked. */
static int dns_cached(const char *host, uint16_t port, dns_addr *out, uint32_t *out_count,
                      char *err, size_t errcap)
{
    dns_metrics_init();

    uint64_t now = now_mono_ms();
    for (unsigned i = 0; i < DNS_CACHE_SIZE; i++) {
        dns_entry *e = &g_dns[i];
        if (!e->used || e->port != port || strcmp(e->host, host) != 0)
            continue;
        if (e->expires_ms <= now && !(e->live && e->count && !e->doubted))
            continue;
        if (e->count) {
            *out_count = dns_addrs_of(e, out);
            metric_inc(g_dns_metrics.hit);
            return 1;
        }
        str_copy(err, errcap, e->err);
        metric_inc(g_dns_metrics.negative);
        return 0;
    }
    return -1;
}

/* What a lookup of host:port came to -- getaddrinfo's return code and the
 * addresses it gave -- into the cache, and what a connection is to make of
 * it: true with the addresses to try in out, false with why not in err. */
static bool dns_store(const char *host, uint16_t port, int rc, const dns_addr *got,
                      uint32_t got_count, dns_addr *out, uint32_t *out_count, char *err,
                      size_t errcap)
{
    dns_metrics_init();

    /* The entry for this name if there is one, so that a name has one entry
     * and the connections counted on it are counted in one place; otherwise
     * the next in turn that no connection is counted on. */
    dns_entry *e = nullptr;
    for (unsigned i = 0; i < DNS_CACHE_SIZE && !e; i++)
        if (g_dns[i].used && g_dns[i].port == port && strcmp(g_dns[i].host, host) == 0)
            e = &g_dns[i];
    for (unsigned tries = 0; tries < DNS_CACHE_SIZE && !e; tries++) {
        dns_entry *next = &g_dns[g_dns_next++ % DNS_CACHE_SIZE];
        if (!next->used || !next->live)
            e = next;
    }
    if (!e)
        e = &g_dns[g_dns_next++ % DNS_CACHE_SIZE];
    /* What a connection tries first, carried over when the name is asked
     * again and the address is still among its answers. */
    dns_addr was_first = { 0 };
    if (!e->used || e->port != port || strcmp(e->host, host) != 0) {
        str_copy(e->host, sizeof(e->host), host);
        e->port  = port;
        e->live  = 0;
        e->count = 0;
    } else if (e->count) {
        was_first = e->addr[e->first];
    }
    e->used = true;

    if (rc != 0) {
        metric_inc(g_dns_metrics.error);
        snprintf(err, errcap, "cannot resolve %.128s: %s", host, gai_strerror(rc));
        /* The resolver failing is not the name going away. Connections are
         * standing on these addresses, and while that is so they are what
         * the next one is given -- asked about again once the window a
         * failed lookup is remembered for has passed. Refusing every new
         * connection to a destination that is serving, for as long as the
         * cluster's DNS is down, and asking it again on every attempt with
         * the event loop blocked, was the alternative. A name that does not
         * exist any more is told as it is. */
        bool gone = rc == EAI_NONAME;
#ifdef EAI_NODATA
        gone = gone || rc == EAI_NODATA;
#endif
        if (e->live && e->count && !gone) {
            log_debug("dns: %s; using the addresses its connections stand on", err);
            e->doubted    = true;
            e->expires_ms = now_mono_ms() + DNS_NEGATIVE_TTL_MS;
            *out_count    = dns_addrs_of(e, out);
            return true;
        }
        e->first   = 0;
        e->failed  = 0;
        e->doubted = false;
        /* Remembered with the words it failed with, so the next attempt
         * inside the window is told the same thing without asking again --
         * when the words are a resolver's. A lookup that failed before it
         * reached one, for memory or a descriptor, cost nothing and says
         * nothing about the name, so the next attempt asks again. */
        bool local = rc == EAI_MEMORY || rc == EAI_SYSTEM;
        str_copy(e->err, sizeof(e->err), err);
        e->count      = 0;
        e->expires_ms = now_mono_ms() + (local ? 0 : DNS_NEGATIVE_TTL_MS);
        return false;
    }
    metric_inc(g_dns_metrics.miss);
    e->first   = 0;
    e->failed  = 0;
    e->doubted = false;

    e->count = 0;
    for (uint32_t i = 0; i < got_count && e->count < DNS_ADDRS_MAX; i++) {
        dns_addr *d = &e->addr[e->count];
        *d          = got[i];
        if (was_first.len && same_addr(d, &was_first))
            e->first = e->count;
        e->count++;
    }
    if (!e->count) {
        metric_inc(g_dns_metrics.error);
        snprintf(err, errcap, "cannot resolve %.128s: no IPv4 or IPv6 address", host);
        str_copy(e->err, sizeof(e->err), err);
        e->expires_ms = now_mono_ms() + DNS_NEGATIVE_TTL_MS;
        return false;
    }
    e->expires_ms = now_mono_ms() + DNS_TTL_MS;
    *out_count    = dns_addrs_of(e, out);
    return true;
}

/* The TCP addresses of a getaddrinfo answer, in its order. */
static uint32_t dns_addrs_from(const struct addrinfo *res, dns_addr *out)
{
    uint32_t n = 0;
    for (const struct addrinfo *a = res; a && n < DNS_ADDRS_MAX; a = a->ai_next) {
        if ((a->ai_family != AF_INET && a->ai_family != AF_INET6) ||
            a->ai_addrlen > sizeof(out[0].u))
            continue;
        memset(&out[n], 0, sizeof(out[n]));
        memcpy(&out[n].u, a->ai_addr, a->ai_addrlen);
        out[n].len = (socklen_t)a->ai_addrlen;
        n++;
    }
    return n;
}

/* Asks the resolver on the loop's own thread, and waits for it. */
static bool dns_lookup_here(const char *host, uint16_t port, dns_addr *out, uint32_t *out_count,
                            char *err, size_t errcap)
{
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);

    struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_ADDRCONFIG,
    };
    struct addrinfo *res = nullptr;

    uint64_t started = now_mono_ms();
    int      rc      = g_resolve(host, portstr, &hints, &res);
    uint64_t spent   = now_mono_ms() - started;

    dns_metrics_init();
    metric_add(g_dns_metrics.block_ms, spent);
    if (spent >= DNS_SLOW_MS)
        log_warn("dns: resolving %s took %" PRIu64 "ms, blocking the event loop", host, spent);

    dns_addr got[DNS_ADDRS_MAX];
    uint32_t n = rc == 0 ? dns_addrs_from(res, got) : 0;
    if (res)
        g_release(res);
    return dns_store(host, port, rc, got, n, out, out_count, err, errcap);
}

static dns_entry *dns_entry_of(const char *host, uint16_t port)
{
    for (unsigned i = 0; i < DNS_CACHE_SIZE; i++)
        if (g_dns[i].used && g_dns[i].port == port && strcmp(g_dns[i].host, host) == 0)
            return &g_dns[i];
    return nullptr;
}

/* A connection to a, an address of host, failed: the next goes to the one
 * after it, unless another connection has already moved it on. */
static void dns_failed(const char *host, uint16_t port, const dns_addr *a)
{
    dns_entry *e = dns_entry_of(host, port);
    if (!e || !e->count || !same_addr(&e->addr[e->first], a))
        return;
    e->first = (e->first + 1) % e->count;
    if (++e->failed < e->count)
        return;
    /* Every address in turn, and nothing established since: asked again
     * within the time a failed lookup is remembered for -- whatever the
     * connections still established to one of them say. */
    e->failed      = 0;
    e->doubted     = true;
    uint64_t sooner = now_mono_ms() + DNS_NEGATIVE_TTL_MS;
    if (e->expires_ms > sooner)
        e->expires_ms = sooner;
}

/* A connection to a was established: it is where the next ones go. */
static void dns_worked(dns_entry *e, const dns_addr *a)
{
    e->failed  = 0;
    e->doubted = false;
    for (uint32_t i = 0; i < e->count; i++)
        if (same_addr(&e->addr[i], a)) {
            e->first = i;
            return;
        }
}

static void addr_text(const dns_addr *a, char *out, size_t cap)
{
    const void *bytes = a->u.sa.sa_family == AF_INET6 ? (const void *)&a->u.in6.sin6_addr
                                                      : (const void *)&a->u.in.sin_addr;
    if (!inet_ntop(a->u.sa.sa_family, bytes, out, (socklen_t)cap))
        str_copy(out, cap, "?");
}

/* " at <address> (address i of n)" for a name with more than one, else "". */
static void at_address(const dns_addr *a, uint32_t i, uint32_t n, char *out, size_t cap)
{
    out[0] = '\0';
    if (n < 2)
        return;
    char addr[INET6_ADDRSTRLEN];
    addr_text(a, addr, sizeof(addr));
    snprintf(out, cap, " at %s (address %u of %u)", addr, (unsigned)i + 1, (unsigned)n);
}

/* --------------------------------------------------- lookups, threaded -- */

/* The names out to the resolver's thread, and the connections waiting on
 * them. A connection is on the list from conn_open until the answer, its
 * deadline, or conn_close. */
static struct {
    char     host[CONN_HOST_MAX];
    uint16_t port;
} g_asked[RESOLVER_PENDING_MAX];
static unsigned g_asked_count;

/* Asks the thread for host:port unless it is being asked already. False
 * when it cannot be asked: the connection then asks on the loop. */
static bool dns_ask(const char *host, uint16_t port)
{
    for (unsigned i = 0; i < g_asked_count; i++)
        if (g_asked[i].port == port && strcmp(g_asked[i].host, host) == 0)
            return true;
    if (g_asked_count >= RESOLVER_PENDING_MAX || !resolver_ask(host, port, g_resolve, g_release))
        return false;
    str_copy(g_asked[g_asked_count].host, sizeof(g_asked[0].host), host);
    g_asked[g_asked_count].port = port;
    g_asked_count++;
    return true;
}

static void dns_unask(const char *host, uint16_t port)
{
    for (unsigned i = 0; i < g_asked_count; i++)
        if (g_asked[i].port == port && strcmp(g_asked[i].host, host) == 0) {
            /* The last one moves into its place, but not onto itself: the
             * copy is a memcpy, and valgrind reports one whose source is
             * its destination. */
            if (i != --g_asked_count)
                g_asked[i] = g_asked[g_asked_count];
            return;
        }
}

/* ----------------------------------------------------------------- conn -- */

struct conn {
    evloop       *loop;
    conn_event_fn cb;
    void         *ud;
    uint64_t      carried; /* bytes read and written since it was opened */

    char     host[CONN_HOST_MAX];
    uint16_t port;
    bool     tls;
    bool     insecure;
    char    *ca_file;
    char    *ca_pem;
    /* Borrowed, not copied: conn_config documents that the list outlives the
     * conn, because mbedTLS holds it by pointer for the life of ssl_conf. */
    const char *const *alpn;
    uint32_t connect_timeout_ms;

    int        fd;
    conn_state state;
    char       err[CONN_ERR_MAX];
    net_failure failure; /* of a failed one: where it stopped */
    uint64_t   deadline_ms;
    /* The deadline was put off once already for what the socket had to say
     * when it passed (conn_has_news). */
    bool       late_look;

    bool     want_write;    /* the owner has something to send */
    bool     io_want_read;  /* the transport needs the other direction */
    bool     io_want_write;
    uint32_t registered;    /* current epoll interest */
    bool     in_loop;

    /* Pins the arguments of a write that returned CONN_AGAIN. */
    const void *pending_ptr;
    size_t      pending_len;

    /* Counted on its address's cache entry: see dns_entry.live. */
    bool dns_held;
    /* Connecting, with its name out to the resolver's thread: on the list
     * of those waiting, g_waiting, until the answer or its deadline. */
    bool  resolving;
    conn *wait_next;

    /* The addresses of host in the order this connection tries them, and the
     * one it is at. A copy: the cache entry may be given to another name
     * while a connect is still out. */
    dns_addr addrs[DNS_ADDRS_MAX];
    uint32_t addr_count;
    uint32_t addr_at;

    /* An attempt conn_open() began that has neither opened the connection
     * nor failed: when it began and, over TLS, when the handshake at the
     * address it is at did. Counted when it ends, under the peer: see
     * attempt_metrics(). */
    bool     attempting;
    uint64_t attempt_ms;
    uint64_t handshake_ms;
    conn *live_next; /* every connection there is: see conn_sweep_series() */
    struct {
        metric *opened;
        metric *failed;
        metric *connect_ms;
        metric *tls_ms;
    } m;

#if LOGAGENT_HAVE_TLS
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config  ssl_conf;
    mbedtls_x509_crt    ca;
    bool                tls_started;
#endif
};

static conn *g_waiting;

/* At the end: the connections waiting on a name connect in the order they
 * asked, the first to want it first, as they would had it been known. A
 * sink's lanes send their batches in the order they were made, and the
 * destination is asked in that order -- woken the other way round, the
 * newest batch went first. */
static void wait_add(conn *c)
{
    c->resolving = true;
    c->wait_next = nullptr;
    conn **p     = &g_waiting;
    while (*p)
        p = &(*p)->wait_next;
    *p = c;
}

static void wait_remove(conn *c)
{
    if (!c->resolving)
        return;
    c->resolving = false;
    for (conn **p = &g_waiting; *p; p = &(*p)->wait_next)
        if (*p == c) {
            *p = c->wait_next;
            break;
        }
    c->wait_next = nullptr;
}

LA_PRINTF(3, 4) static void fail(conn *c, net_failure where, const char *fmt, ...);
static void now_ready(conn *c);

/* The address this attempt reached failed it after the connect: out of time,
 * or a TLS handshake the peer closed, refused or never answered. That is the
 * address's failure as much as a refused connect is, and the next attempt
 * starts at the one after it -- a name whose first address takes TCP and
 * fails TLS would otherwise have every attempt start and end there, its
 * other addresses never dialled. `at` says which address it was. */
static void attempt_failed_here(conn *c, char *at, size_t cap)
{
    at[0] = '\0';
    if (c->addr_at >= c->addr_count)
        return;
    dns_failed(c->host, c->port, &c->addrs[c->addr_at]);
    at_address(&c->addrs[c->addr_at], c->addr_at, c->addr_count, at, cap);
}

/* The attempt has come to its end without a connection, if it has: counted,
 * once. Asked wherever the connection is handed back to its owner and not in
 * fail(), which is also how one address of several is given up -- the
 * attempt then goes on to the next -- and how an open connection ends. */
static void attempt_settle(conn *c)
{
    if (!c->attempting || c->state != CONN_FAILED)
        return;
    c->attempting = false;
    metric_inc(c->m.failed);
}

static void fail(conn *c, net_failure where, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->err, sizeof(c->err), fmt, ap);
    va_end(ap);

    c->state   = CONN_FAILED;
    c->failure = where;
    /* Stop watching a dead socket. EPOLLERR and EPOLLHUP are reported whatever
     * the interest mask says, so leaving it registered would spin the loop. */
    if (c->in_loop && c->fd >= 0) {
        loop_del_fd(c->loop, c->fd);
        c->in_loop    = false;
        c->registered = 0;
    }
}

static void update_interest(conn *c)
{
    if (!c->in_loop || c->fd < 0)
        return;

    uint32_t ev;
    switch (c->state) {
    case CONN_CONNECTING:
        ev = EPOLLOUT;
        break;
    case CONN_HANDSHAKING:
        /* During a handshake TLS decides the direction, not the caller. */
        ev = c->io_want_write ? EPOLLOUT : EPOLLIN;
        break;
    case CONN_READY:
        ev = EPOLLIN;
        if (c->want_write || c->io_want_write)
            ev |= EPOLLOUT;
        break;
    default:
        return;
    }

    if (ev != c->registered && loop_mod_fd(c->loop, c->fd, ev) == 0)
        c->registered = ev;
}

/* ------------------------------------------------------------------ TLS -- */

#if LOGAGENT_HAVE_TLS

static bool g_crypto_ready;

static const char *tls_strerror(int ret)
{
    static char msg[128];
    mbedtls_strerror(ret, msg, sizeof(msg));
    return msg;
}

/* The library's cryptography is one piece of process-wide state: its key
 * store, and the random generator it seeds from the kernel and hands to
 * everything that needs one. It has to exist before a certificate is parsed
 * or a handshake begins, and nothing here holds an entropy source or a
 * generator of its own. Once, on the first TLS connection. */
static bool crypto_init(char *err, size_t errcap)
{
    if (g_crypto_ready)
        return true;

    psa_status_t status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        snprintf(err, errcap, "cannot start the TLS library's cryptography: %s",
                 tls_strerror((int)status));
        return false;
    }
    g_crypto_ready = true;
    return true;
}

#if defined(LOGAGENT_WRAP_AEAD)
/* Every record the agent sends is sealed here first. The link puts this in
 * front of the library's own AEAD driver (see AEAD_WRAP in the Makefile):
 * psa_aead_encrypt() calls the driver from another object, so --wrap reaches
 * the call, and __real_ is the library's own. What aesgcm.c can seal -- AES
 * with GCM's full tag and a 96-bit nonce, which is every GCM record of TLS
 * 1.2 and 1.3, on a processor with the instructions -- it seals, in place or
 * into another buffer as asked, and writes the tag behind the text where the
 * driver would; anything else, including a request that would make it write
 * ahead of what it has read, goes on to the library untouched. */
/* NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage)
 * The linker's names, which these have to be: --wrap redirects a call to
 * mbedtls_psa_aead_encrypt to __wrap_ and names the original __real_, and the
 * wrapper is external because the link is what calls it. */
psa_status_t __real_mbedtls_psa_aead_encrypt(const psa_key_attributes_t *attributes,
                                             const uint8_t *key_buffer, size_t key_buffer_size,
                                             psa_algorithm_t alg, const uint8_t *nonce,
                                             size_t nonce_length, const uint8_t *additional_data,
                                             size_t additional_data_length,
                                             const uint8_t *plaintext, size_t plaintext_length,
                                             uint8_t *ciphertext, size_t ciphertext_size,
                                             size_t *ciphertext_length);
psa_status_t __wrap_mbedtls_psa_aead_encrypt(const psa_key_attributes_t *attributes,
                                             const uint8_t *key_buffer, size_t key_buffer_size,
                                             psa_algorithm_t alg, const uint8_t *nonce,
                                             size_t nonce_length, const uint8_t *additional_data,
                                             size_t additional_data_length,
                                             const uint8_t *plaintext, size_t plaintext_length,
                                             uint8_t *ciphertext, size_t ciphertext_size,
                                             size_t *ciphertext_length);

psa_status_t __wrap_mbedtls_psa_aead_encrypt(const psa_key_attributes_t *attributes,
                                             const uint8_t *key_buffer, size_t key_buffer_size,
                                             psa_algorithm_t alg, const uint8_t *nonce,
                                             size_t nonce_length, const uint8_t *additional_data,
                                             size_t additional_data_length,
                                             const uint8_t *plaintext, size_t plaintext_length,
                                             uint8_t *ciphertext, size_t ciphertext_size,
                                             size_t *ciphertext_length)
{
    bool ahead = ciphertext > plaintext && ciphertext < plaintext + plaintext_length;
    if (psa_get_key_type(attributes) == PSA_KEY_TYPE_AES && alg == PSA_ALG_GCM &&
        nonce_length == 12 && ciphertext_size >= 16 &&
        plaintext_length <= ciphertext_size - 16 && !ahead &&
        aesgcm_seal(key_buffer, key_buffer_size, nonce, additional_data, additional_data_length,
                    plaintext, plaintext_length, ciphertext, ciphertext + plaintext_length)) {
        *ciphertext_length = plaintext_length + 16;
        return PSA_SUCCESS;
    }
    return __real_mbedtls_psa_aead_encrypt(attributes, key_buffer, key_buffer_size, alg, nonce,
                                           nonce_length, additional_data,
                                           additional_data_length, plaintext, plaintext_length,
                                           ciphertext, ciphertext_size, ciphertext_length);
}
/* NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp,misc-use-internal-linkage) */
#endif /* LOGAGENT_WRAP_AEAD */

/* A bundle mbedTLS could read some certificates of and not others -- a
 * system bundle holding one in a form or an algorithm this build does not
 * take. What it read is trusted, as every TLS library treats such a bundle;
 * turned down whole, it was a sink that could not connect for as long as the
 * file said what it said. Said once for each bundle, since every connection
 * reads it again. */
static void ca_partly_read(const conn *c, unsigned failed)
{
    /* Remembered by a hash of the name rather than a copy, so that there is
     * nothing to free at exit; two names that collide cost the second its
     * warning, and nothing else. */
    static uint64_t said[16];
    static unsigned said_n;
    const char     *what = c->ca_file ? c->ca_file : "the built-in trust anchors";
    uint64_t        h    = UINT64_C(14695981039346656037); /* FNV-1a */
    for (const char *p = what; *p; p++)
        h = (h ^ (unsigned char)*p) * UINT64_C(1099511628211);
    for (unsigned i = 0; i < said_n; i++)
        if (said[i] == h)
            return;
    if (said_n < _Countof(said))
        said[said_n++] = h;
    unsigned read = 0;
    for (const mbedtls_x509_crt *x = &c->ca; x && x->version != 0; x = x->next)
        read++;
    log_warn("conn: %u certificate(s) in %s cannot be read and are left out; the %u read are "
             "trusted",
             failed, what, read);
}

/* mbedTLS calls these instead of touching the socket, which is the whole
 * trick: a would-block from the kernel becomes WANT_READ/WANT_WRITE, and the
 * TLS state machine suspends itself instead of spinning. */
static int bio_send(void *ctx, const unsigned char *b, size_t len)
{
    conn   *c = ctx;
    ssize_t n = send(c->fd, b, len, MSG_NOSIGNAL);
    if (n >= 0)
        return (int)n;
    if (errno_would_block(errno) || errno == EINTR)
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    if (errno == EPIPE || errno == ECONNRESET)
        return MBEDTLS_ERR_NET_CONN_RESET;
    return MBEDTLS_ERR_NET_SEND_FAILED;
}

static int bio_recv(void *ctx, unsigned char *b, size_t len)
{
    conn   *c = ctx;
    ssize_t n = recv(c->fd, b, len, 0);
    if (n > 0)
        return (int)n;
    if (n == 0) {
        /* A FIN. mbedTLS turns a zero here into MBEDTLS_ERR_SSL_CONN_EOF,
         * which it keeps distinct from a proper close_notify -- so the two
         * can be told apart in conn_read() rather than guessed at. */
        return 0;
    }
    if (errno_would_block(errno) || errno == EINTR)
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (errno == ECONNRESET)
        return MBEDTLS_ERR_NET_CONN_RESET;
    return MBEDTLS_ERR_NET_RECV_FAILED;
}

static bool tls_start(conn *c)
{
    if (!crypto_init(c->err, sizeof(c->err))) {
        c->state   = CONN_FAILED;
        c->failure = NET_FAIL_TLS;
        return false;
    }

    mbedtls_ssl_init(&c->ssl);
    mbedtls_ssl_config_init(&c->ssl_conf);
    mbedtls_x509_crt_init(&c->ca);
    c->tls_started = true;

    int ret = mbedtls_ssl_config_defaults(&c->ssl_conf, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        fail(c, NET_FAIL_TLS, "TLS defaults: %s", tls_strerror(ret));
        return false;
    }

    if (c->insecure) {
        /* Said out loud, every time. Turning verification off makes the
         * connection unauthenticated -- anything on the path can read and
         * rewrite what is on it, including the service-account token -- and
         * that is not a thing to discover by reading the configuration. */
        log_warn("conn: certificate verification is DISABLED for %s:%u; the connection is "
                 "encrypted but not authenticated",
                 c->host, (unsigned)c->port);
        mbedtls_ssl_conf_authmode(&c->ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        if (c->ca_pem) {
            /* The length must include the terminator for PEM input. */
            ret = mbedtls_x509_crt_parse(&c->ca, (const unsigned char *)c->ca_pem,
                                         strlen(c->ca_pem) + 1);
        } else if (c->ca_file) {
            ret = mbedtls_x509_crt_parse_file(&c->ca, c->ca_file);
        } else {
            fail(c, NET_FAIL_TLS,
                 "TLS to %s needs a CA: set ca_file, or insecure to skip verification",
                 c->host);
            return false;
        }
        if (ret < 0) {
            fail(c, NET_FAIL_TLS, "cannot load CA certificates: %s", tls_strerror(ret));
            return false;
        }
        if (ret > 0)
            ca_partly_read(c, (unsigned)ret);
        mbedtls_ssl_conf_authmode(&c->ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&c->ssl_conf, &c->ca, nullptr);
    }

    /* Before ssl_setup, which is when the configuration is read. The cast
     * drops one const: mbedTLS wants `const char **` and never writes through
     * it, and the caller's list is const all the way down. */
    if (c->alpn && *c->alpn &&
        (ret = mbedtls_ssl_conf_alpn_protocols(&c->ssl_conf, (const char **)(uintptr_t)c->alpn)) !=
            0) {
        fail(c, NET_FAIL_TLS, "TLS ALPN: %s", tls_strerror(ret));
        return false;
    }

    if ((ret = mbedtls_ssl_setup(&c->ssl, &c->ssl_conf)) != 0) {
        fail(c, NET_FAIL_TLS, "TLS setup: %s", tls_strerror(ret));
        return false;
    }
    /* SNI, and the name the certificate is checked against. */
    if ((ret = mbedtls_ssl_set_hostname(&c->ssl, c->host)) != 0) {
        fail(c, NET_FAIL_TLS, "TLS hostname: %s", tls_strerror(ret));
        return false;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, nullptr);
    return true;
}

static void tls_notify(conn *c)
{
    if (c->tls_started && c->state == CONN_READY)
        (void)mbedtls_ssl_close_notify(&c->ssl);
}

static void tls_stop(conn *c)
{
    if (!c->tls_started)
        return;
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->ssl_conf);
    mbedtls_x509_crt_free(&c->ca);
    c->tls_started = false;
}

static void tls_pump_handshake(conn *c)
{
    char at[96];
    int  ret = mbedtls_ssl_handshake(&c->ssl);
    if (ret == 0) {
        c->io_want_read  = false;
        c->io_want_write = false;
        if (c->alpn && *c->alpn) {
            const char *agreed = mbedtls_ssl_get_alpn_protocol(&c->ssl);
            if (!agreed) {
                /* Offered and refused. The server will speak something, and
                 * whatever it is, it is not what the caller is about to
                 * write -- so say so here rather than let a framing error
                 * arrive as a puzzle three layers up. */
                attempt_failed_here(c, at, sizeof(at));
                fail(c, NET_FAIL_TLS, "%s did not agree to %s over ALPN%s", c->host, c->alpn[0],
                     at);
                return;
            }
            log_debug("conn: TLS established with %s (%s, %s, alpn %s)", c->host,
                      mbedtls_ssl_get_version(&c->ssl), mbedtls_ssl_get_ciphersuite(&c->ssl),
                      agreed);
            now_ready(c);
            return;
        }
        now_ready(c);
        log_debug("conn: TLS established with %s (%s, %s)", c->host,
                  mbedtls_ssl_get_version(&c->ssl), mbedtls_ssl_get_ciphersuite(&c->ssl));
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_READ) {
        c->io_want_read  = true;
        c->io_want_write = false;
        return;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
        c->io_want_read  = false;
        c->io_want_write = true;
        return;
    }

    attempt_failed_here(c, at, sizeof(at));
    if (ret == MBEDTLS_ERR_SSL_CONN_EOF) {
        fail(c, NET_FAIL_TLS,
             "%s closed the connection during the TLS handshake (is it speaking TLS?)%s",
             c->host, at);
        return;
    }
    if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
        char        why[256];
        uint32_t    flags = mbedtls_ssl_get_verify_result(&c->ssl);
        if (mbedtls_x509_crt_verify_info(why, sizeof(why), "", flags) > 0) {
            char *nl = strchr(why, '\n');
            if (nl)
                *nl = '\0';
            fail(c, NET_FAIL_TLS, "certificate for %s rejected: %s%s", c->host, why, at);
            return;
        }
    }
    fail(c, NET_FAIL_TLS, "TLS handshake with %s: %s%s", c->host, tls_strerror(ret), at);
}

bool conn_tls_available(void)
{
    return true;
}

void conn_crypto_free(void)
{
    if (!g_crypto_ready)
        return;
    mbedtls_psa_crypto_free();
    g_crypto_ready = false;
}

#else /* !LOGAGENT_HAVE_TLS */

static bool tls_start(conn *c)
{
    fail(c, NET_FAIL_TLS, "this build has no TLS support; cannot connect to %s over TLS", c->host);
    return false;
}
static void tls_notify(conn *c)
{
    (void)c;
}
static void tls_stop(conn *c)
{
    (void)c;
}
static void tls_pump_handshake(conn *c)
{
    fail(c, NET_FAIL_TLS, "this build has no TLS support");
}

bool conn_tls_available(void)
{
    return false;
}

void conn_crypto_free(void) {}

#endif /* LOGAGENT_HAVE_TLS */

/* -------------------------------------------------------------- lifecycle -- */

static void on_io(void *ud, uint32_t events);

/* The series of a connection's peer, by its host and port as they were
 * configured: a destination, the control plane, the API server. What the
 * sinks count is requests and their failures by kind; this is the
 * connections under them, for every client there is, and it is what says
 * that a peer is closing each one after a request, or that most of a
 * request's time is a handshake. */
static conn *g_live;

static void peer_of(const conn *c, char *out, size_t cap)
{
    snprintf(out, cap, "%s:%u", c->host, (unsigned)c->port);
}

static void attempt_metrics(conn *c)
{
    char peer[CONN_HOST_MAX + 8];
    peer_of(c, peer, sizeof(peer));

    metric_family *ended = metrics_definev(
        "logagent_connections_total", METRIC_COUNTER,
        "Attempts to open a connection that have ended, by the peer's host and port and by "
        "how: `opened`, connected and, over TLS, the handshake done; `failed`, a name that "
        "did not resolve, a connect or a handshake that was refused or ran out of time, or "
        "one this process could not begin, for want of a socket or of its CA certificates. "
        "An attempt its owner gives up on the way is neither. A connection that is kept is "
        "one attempt for all of its requests, so `opened` rising with the requests is "
        "connections that do not last.",
        (const char *[]){ "peer", "result" }, 2);
    metric_family *took = metrics_definev(
        "logagent_connect_ms_total", METRIC_COUNTER,
        "Milliseconds the attempts that opened a connection took, summed, in two steps: "
        "`connect`, from the start to the TCP connection, the name's lookup included, and "
        "`tls`, the handshake. Divided by logagent_connections_total{result=\"opened\"} over "
        "the same interval, what a new connection costs.",
        (const char *[]){ "peer", "step" }, 2);
    c->m.opened     = metrics_seriesv(ended, (const char *[]){ peer, "opened" }, 2);
    c->m.failed     = metrics_seriesv(ended, (const char *[]){ peer, "failed" }, 2);
    c->m.connect_ms = metrics_seriesv(took, (const char *[]){ peer, "connect" }, 2);
    /* A peer spoken to in the clear has no handshake to time. */
    c->m.tls_ms = c->tls ? metrics_seriesv(took, (const char *[]){ peer, "tls" }, 2) : nullptr;
}

size_t conn_sweep_series(unsigned grace)
{
    for (const conn *c = g_live; c; c = c->live_next) {
        char peer[CONN_HOST_MAX + 8];
        peer_of(c, peer, sizeof(peer));
        metrics_keep((const char *const[]){ peer }, 1);
    }
    static const char *const keys[] = { "peer" };
    return metrics_sweep(keys, 1, grace);
}

conn *conn_new(evloop *l, const conn_config *cfg, conn_event_fn cb, void *ud)
{
    conn *c = calloc(1, sizeof(*c));
    if (!c)
        return nullptr;

    c->loop  = l;
    c->cb    = cb;
    c->ud    = ud;
    c->fd    = -1;
    c->state = CONN_CLOSED;

    str_copy(c->host, sizeof(c->host), cfg->host ? cfg->host : "");
    c->port               = cfg->port;
    c->tls                = cfg->tls;
    c->insecure           = cfg->insecure;
    c->alpn               = cfg->alpn;
    c->connect_timeout_ms = cfg->connect_timeout_ms ? cfg->connect_timeout_ms
                                                    : CONN_DEFAULT_TIMEOUT;

    if (cfg->ca_file && !(c->ca_file = strdup(cfg->ca_file)))
        goto oom;
    if (cfg->ca_pem && !(c->ca_pem = strdup(cfg->ca_pem)))
        goto oom;
    attempt_metrics(c);
    c->live_next = g_live;
    g_live       = c;
    return c;

oom:
    free(c->ca_file);
    free(c);
    return nullptr;
}

void conn_free(conn *c)
{
    if (!c)
        return;
    conn_close(c);
    for (conn **at = &g_live; *at; at = &(*at)->live_next)
        if (*at == c) {
            *at = c->live_next;
            break;
        }
    free(c->ca_file);
    free(c->ca_pem);
    free(c);
}

/* Established: the address it reached is good for as long as this lasts. */
static void now_ready(conn *c)
{
    c->state     = CONN_READY;
    c->err[0]    = '\0'; /* what an address before this one said */
    if (c->attempting) {
        /* Where the handshake began is where connecting ended; in the clear
         * that is now. */
        uint64_t now       = now_mono_ms();
        uint64_t connected = c->tls ? c->handshake_ms : now;
        c->attempting      = false;
        metric_inc(c->m.opened);
        metric_add(c->m.connect_ms, connected > c->attempt_ms ? connected - c->attempt_ms : 0);
        if (c->tls)
            metric_add(c->m.tls_ms, now > connected ? now - connected : 0);
    }
    dns_entry *e = c->dns_held ? nullptr : dns_entry_of(c->host, c->port);
    if (e && e->count) {
        e->live++;
        c->dns_held = true;
        if (c->addr_at < c->addr_count)
            dns_worked(e, &c->addrs[c->addr_at]);
    }
}

void conn_close_notify(conn *c)
{
    if (c)
        tls_notify(c);
}

void conn_close(conn *c)
{
    if (!c)
        return;
    wait_remove(c);
    if (c->dns_held) {
        dns_entry *e = dns_entry_of(c->host, c->port);
        if (e && e->live)
            e->live--;
        c->dns_held = false;
    }
    tls_stop(c);
    if (c->in_loop && c->fd >= 0)
        loop_del_fd(c->loop, c->fd);
    if (c->fd >= 0)
        close(c->fd);

    c->fd            = -1;
    c->in_loop       = false;
    c->registered    = 0;
    c->state         = CONN_CLOSED;
    c->attempting    = false; /* its owner's doing: neither opened nor failed */
    c->want_write    = false;
    c->io_want_read  = false;
    c->io_want_write = false;
    c->pending_ptr   = nullptr;
    c->pending_len   = 0;
}

static bool set_socket_options(conn *c)
{
    int flags = fcntl(c->fd, F_GETFL, 0);
    if (flags < 0 || fcntl(c->fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        fail(c, NET_FAIL_CONNECT, "cannot set O_NONBLOCK: %s", strerror(errno));
        return false;
    }

    int on = 1;
    /* Requests are written whole, so waiting to coalesce only adds latency. */
    setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    /* Probed when quiet (keepalive.h): one whose other end is gone is found
     * dead within a minute and dropped before a request is put on it. */
    keepalive_on(c->fd);
    return true;
}

/* The connect to the address the connection is at failed with errno err:
 * said, with the address when the name has more than one, and the cache told. */
static void addr_failed(conn *c, int err)
{
    const dns_addr *a = &c->addrs[c->addr_at];
    dns_failed(c->host, c->port, a);
    if (c->addr_count < 2) {
        fail(c, NET_FAIL_CONNECT, "connect to %s:%u: %s", c->host, (unsigned)c->port,
             strerror(err));
        return;
    }
    char at[INET6_ADDRSTRLEN];
    addr_text(a, at, sizeof(at));
    fail(c, NET_FAIL_CONNECT, "connect to %s:%u: %s at %s (address %u of %u)", c->host,
         (unsigned)c->port, strerror(err), at, (unsigned)c->addr_at + 1,
         (unsigned)c->addr_count);
}

/* Connects to the addresses from the i-th on, moving past any that refuses
 * outright, until one is under way: 0, and EPOLLOUT says how it went. -1 when
 * none is left, or the failure is this machine's rather than an address's. */
static int connect_from(conn *c, uint32_t i)
{
    for (; i < c->addr_count; i++) {
        c->addr_at        = i;
        const dns_addr *a = &c->addrs[i];
        c->fd             = socket(a->u.sa.sa_family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
        if (c->fd < 0 && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)) {
            addr_failed(c, errno); /* a kernel without this family */
            continue;
        }
        if (c->fd < 0) {
            fail(c, NET_FAIL_CONNECT, "socket: %s", strerror(errno));
            return -1;
        }
        if (!set_socket_options(c)) {
            close(c->fd);
            c->fd = -1;
            return -1;
        }
        c->state = CONN_CONNECTING;
        if (connect(c->fd, &a->u.sa, a->len) != 0 && errno != EINPROGRESS) {
            int err = errno;
            close(c->fd);
            c->fd = -1;
            addr_failed(c, err);
            continue;
        }
        if (loop_add_fd(c->loop, c->fd, EPOLLOUT, on_io, c) != 0) {
            fail(c, NET_FAIL_CONNECT, "cannot watch the socket");
            close(c->fd);
            c->fd = -1;
            return -1;
        }
        c->in_loop    = true;
        c->registered = EPOLLOUT;
        /* A loopback connect finishes immediately. Do not report readiness
         * from inside conn_open() -- the caller has not returned from it
         * yet -- so let the EPOLLOUT that is already pending drive the
         * transition. */
        return 0;
    }
    return -1;
}

static uint64_t g_wear_limit = CONN_WEAR_BYTES;

void conn_set_wear_limit(uint64_t bytes)
{
    g_wear_limit = bytes ? bytes : CONN_WEAR_BYTES;
}

bool conn_worn(const conn *c)
{
    return c->carried >= g_wear_limit;
}

int conn_open(conn *c)
{
    if (c->state != CONN_CLOSED)
        conn_close(c);

    c->err[0]       = '\0';
    c->carried      = 0;
    c->attempting   = true;
    c->attempt_ms   = now_mono_ms();
    c->handshake_ms = c->attempt_ms;

    if (c->tls && !conn_tls_available()) {
        fail(c, NET_FAIL_TLS, "this build has no TLS support; cannot connect to %s over TLS",
             c->host);
        attempt_settle(c);
        return -1;
    }

    c->addr_count  = 0;
    c->addr_at     = 0;
    c->deadline_ms = c->attempt_ms + c->connect_timeout_ms;
    c->late_look   = false;
    int known = dns_cached(c->host, c->port, c->addrs, &c->addr_count, c->err, sizeof(c->err));
    if (known < 0 && resolver_running() && dns_ask(c->host, c->port)) {
        /* Connecting from here on, the deadline running; the answer comes
         * back through the loop. */
        c->state = CONN_CONNECTING;
        wait_add(c);
        return 0;
    }
    if (known < 0)
        known = dns_lookup_here(c->host, c->port, c->addrs, &c->addr_count, c->err,
                                sizeof(c->err))
                    ? 1
                    : 0;
    if (!known) {
        c->state   = CONN_FAILED;
        c->failure = NET_FAIL_RESOLVE;
        attempt_settle(c);
        return -1;
    }
    int rc = connect_from(c, 0);
    attempt_settle(c);
    return rc;
}

/* The resolver's thread has an answer for a name: into the cache, and every
 * connection waiting on it goes on -- to its addresses, with the whole
 * connect timeout before it, or to its failure. One at a time and the list
 * read again after each, since a connection's callback may close others. */
static void dns_answered(const resolver_answer *a)
{
    dns_unask(a->host, a->port);
    if (a->spent_ms >= DNS_SLOW_MS)
        log_warn("dns: resolving %s took %" PRIu64 "ms", a->host, a->spent_ms);

    dns_addr got[DNS_ADDRS_MAX];
    uint32_t n = 0;
    for (uint32_t i = 0; i < a->count && n < DNS_ADDRS_MAX; i++) {
        if (a->addr[i].len > sizeof(got[0].u))
            continue;
        memset(&got[n], 0, sizeof(got[n]));
        memcpy(&got[n].u, &a->addr[i].addr, a->addr[i].len);
        got[n].len = a->addr[i].len;
        n++;
    }
    /* What the answer comes to, as a connection is to take it; the cache
     * may hold it for a minute, or -- a failure of this machine's rather
     * than the resolver's -- not at all. */
    dns_addr addrs[DNS_ADDRS_MAX];
    uint32_t addr_count = 0;
    char     err[CONN_ERR_MAX];
    bool     ok = dns_store(a->host, a->port, a->rc, got, n, addrs, &addr_count, err, sizeof(err));

    for (;;) {
        conn *c = g_waiting;
        while (c && !(c->port == a->port && strcmp(c->host, a->host) == 0))
            c = c->wait_next;
        if (!c)
            return;
        wait_remove(c);
        if (ok) {
            memcpy(c->addrs, addrs, sizeof(addrs[0]) * addr_count);
            c->addr_count  = addr_count;
            c->deadline_ms = now_mono_ms() + c->connect_timeout_ms;
            if (connect_from(c, 0) == 0)
                continue;
        } else {
            fail(c, NET_FAIL_RESOLVE, "%s", err);
        }
        attempt_settle(c);
        if (c->cb)
            c->cb(c->ud);
    }
}

bool conn_resolver_start(evloop *l)
{
    if (resolver_start(l, dns_answered))
        return true;
    log_warn("dns: cannot start the resolver's thread (%s); names are looked up on the event "
             "loop, which waits for each",
             strerror(errno));
    return false;
}

void conn_resolver_stop(void)
{
    resolver_stop();
    g_asked_count = 0;
}

/* --------------------------------------------------------------- driving -- */

static void finish_connect(conn *c)
{
    int       soerr = 0;
    socklen_t len   = sizeof(soerr);
    if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0) {
        fail(c, NET_FAIL_CONNECT, "getsockopt(SO_ERROR): %s", strerror(errno));
        return;
    }
    if (soerr != 0) {
        /* Refused, or unreachable: the next address, in the same attempt and
         * against the same deadline. */
        addr_failed(c, soerr);
        close(c->fd);
        c->fd = -1;
        if (c->addr_at + 1 < c->addr_count)
            (void)connect_from(c, c->addr_at + 1);
        return;
    }

    if (!c->tls) {
        now_ready(c);
        log_debug("conn: connected to %s:%u", c->host, (unsigned)c->port);
        return;
    }

    c->state        = CONN_HANDSHAKING;
    c->handshake_ms = now_mono_ms();
    if (!tls_start(c))
        return;
    tls_pump_handshake(c);
}

static void on_io(void *ud, uint32_t events)
{
    conn *c = ud;
    (void)events;

    switch (c->state) {
    case CONN_CONNECTING:
        finish_connect(c);
        break;
    case CONN_HANDSHAKING:
        tls_pump_handshake(c);
        break;
    default:
        break;
    }

    update_interest(c);
    attempt_settle(c);

    /* Last, and nothing after it: the callback is allowed to close us. */
    if (c->cb)
        c->cb(c->ud);
}

bool conn_has_news(const conn *c)
{
    if (!c || c->fd < 0 || c->resolving)
        return false;
    struct pollfd p = { .fd = c->fd, .events = c->state == CONN_CONNECTING ? POLLOUT : POLLIN };
    return poll(&p, 1, 0) == 1 && p.revents != 0;
}

void conn_tick(conn *c, uint64_t now_ms)
{
    if (c->state != CONN_CONNECTING && c->state != CONN_HANDSHAKING)
        return;
    if (now_ms < c->deadline_ms)
        return;
    /* What came while the process was not running is read after this is
     * judged: put off once, for the loop to read it. */
    if (!c->late_look && conn_has_news(c)) {
        c->late_look   = true;
        c->deadline_ms = now_ms + c->connect_timeout_ms;
        return;
    }

    if (c->resolving) {
        /* The lookup goes on, and its answer is kept for the next attempt. */
        wait_remove(c);
        fail(c, NET_FAIL_RESOLVE, "resolving %s timed out after %ums", c->host,
             c->connect_timeout_ms);
        attempt_settle(c);
        if (c->cb)
            c->cb(c->ud);
        return;
    }

    /* Out of time at this address, connecting or in the handshake: the next
     * attempt starts at the one after. */
    bool connecting = c->state == CONN_CONNECTING;
    char at[96];
    attempt_failed_here(c, at, sizeof(at));
    fail(c, connecting ? NET_FAIL_CONNECT : NET_FAIL_TLS, "%s to %s:%u timed out after %ums%s",
         connecting ? "connect" : "TLS handshake", c->host, (unsigned)c->port,
         c->connect_timeout_ms, at);
    attempt_settle(c);
    if (c->cb)
        c->cb(c->ud);
}

bool conn_give_up(conn *c, uint32_t waited_ms)
{
    if (c->state != CONN_CONNECTING && c->state != CONN_HANDSHAKING)
        return false;
    if (c->resolving) {
        wait_remove(c);
        fail(c, NET_FAIL_RESOLVE, "resolving %s did not finish within %ums", c->host, waited_ms);
        attempt_settle(c);
        return true;
    }
    bool connecting = c->state == CONN_CONNECTING;
    char at[96];
    attempt_failed_here(c, at, sizeof(at));
    fail(c, connecting ? NET_FAIL_CONNECT : NET_FAIL_TLS,
         "%s to %s:%u did not finish within %ums%s", connecting ? "connect" : "TLS handshake",
         c->host, (unsigned)c->port, waited_ms, at);
    attempt_settle(c);
    return true;
}

void conn_want_write(conn *c, bool yes)
{
    if (c->want_write == yes)
        return;
    c->want_write = yes;
    update_interest(c);
}

conn_state conn_state_of(const conn *c)
{
    return c->state;
}

const char *conn_error(const conn *c)
{
    return c->err[0] ? c->err : "no error";
}

net_failure conn_failure(const conn *c)
{
    return c->state == CONN_FAILED ? c->failure : NET_FAIL_NONE;
}

bool conn_is_tls(const conn *c)
{
    return c->tls;
}

/* ------------------------------------------------------------------- io -- */

ssize_t conn_write(conn *c, const void *p, size_t n)
{
    if (c->state == CONN_FAILED)
        return CONN_ERROR;
    if (c->state != CONN_READY)
        return CONN_AGAIN;
    if (n == 0)
        return 0;

    /* See the note in conn.h: after CONN_AGAIN the arguments are pinned. This
     * only actually matters for TLS, but it is checked in both modes so that a
     * caller cannot pass the plaintext tests and then corrupt a TLS stream. */
    if (c->pending_ptr && (c->pending_ptr != p || c->pending_len != n)) {
        fail(c, NET_FAIL_LOCAL, "internal error: a write that returned CONN_AGAIN was retried with "
                "different arguments");
        return CONN_ERROR;
    }

#if LOGAGENT_HAVE_TLS
    if (c->tls) {
        int ret = mbedtls_ssl_write(&c->ssl, p, n);
        if (ret > 0) {
            c->pending_ptr   = nullptr;
            c->io_want_read  = false;
            c->io_want_write = false;
            c->carried += (uint64_t)ret;
            return ret;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            c->pending_ptr   = p;
            c->pending_len   = n;
            c->io_want_read  = (ret == MBEDTLS_ERR_SSL_WANT_READ);
            c->io_want_write = (ret == MBEDTLS_ERR_SSL_WANT_WRITE);
            update_interest(c);
            return CONN_AGAIN;
        }
        fail(c, NET_FAIL_CONNECTION, "TLS write to %s: %s", c->host, tls_strerror(ret));
        return CONN_ERROR;
    }
#endif

    ssize_t r = send(c->fd, p, n, MSG_NOSIGNAL);
    if (r > 0) {
        c->pending_ptr = nullptr;
        c->carried += (uint64_t)r;
        return r;
    }
    if (r < 0 && (errno_would_block(errno) || errno == EINTR)) {
        c->pending_ptr = p;
        c->pending_len = n;
        return CONN_AGAIN;
    }
    fail(c, NET_FAIL_CONNECTION, "write to %s:%u: %s", c->host, (unsigned)c->port,
         r == 0 ? "connection closed" : strerror(errno));
    return CONN_ERROR;
}

ssize_t conn_read(conn *c, void *p, size_t n)
{
    if (c->state == CONN_FAILED)
        return CONN_ERROR;
    if (c->state != CONN_READY)
        return CONN_AGAIN;
    if (n == 0)
        return 0;

#if LOGAGENT_HAVE_TLS
    if (c->tls) {
        int ret = mbedtls_ssl_read(&c->ssl, p, n);
        if (ret > 0) {
            c->io_want_read  = false;
            c->io_want_write = false;
            c->carried += (uint64_t)ret;
            return ret;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            c->io_want_read  = (ret == MBEDTLS_ERR_SSL_WANT_READ);
            c->io_want_write = (ret == MBEDTLS_ERR_SSL_WANT_WRITE);
            update_interest(c);
            return CONN_AGAIN;
        }
        if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return CONN_EOF;
        if (ret == MBEDTLS_ERR_SSL_CONN_EOF) {
            /* The peer went away without a close_notify. Every response we
             * wait for is length-delimited, so whoever is reading knows
             * whether this arrived too early; it is not conn's call. */
            log_debug("conn: %s closed the connection without a close_notify", c->host);
            return CONN_EOF;
        }
        fail(c, NET_FAIL_CONNECTION, "TLS read from %s: %s", c->host, tls_strerror(ret));
        return CONN_ERROR;
    }
#endif

    ssize_t r = recv(c->fd, p, n, 0);
    if (r > 0) {
        c->carried += (uint64_t)r;
        return r;
    }
    if (r == 0)
        return CONN_EOF;
    if (errno_would_block(errno) || errno == EINTR)
        return CONN_AGAIN;
    fail(c, NET_FAIL_CONNECTION, "read from %s:%u: %s", c->host, (unsigned)c->port,
         strerror(errno));
    return CONN_ERROR;
}

api_error api_error_of_net(net_failure where)
{
    switch (where) {
    case NET_FAIL_RESOLVE:
        return API_ERR_RESOLVE;
    case NET_FAIL_CONNECT:
        return API_ERR_CONNECT;
    case NET_FAIL_TLS:
        return API_ERR_TLS;
    case NET_FAIL_TIMEOUT:
        return API_ERR_TIMEOUT;
    case NET_FAIL_CONNECTION:
        return API_ERR_CONNECTION;
    case NET_FAIL_ANSWER:
        return API_ERR_ANSWER;
    case NET_FAIL_NONE:
    case NET_FAIL_LOCAL:
        break;
    }
    return API_ERR_LOCAL;
}

api_error api_error_of_status(int status)
{
    switch (status) {
    case 401:
        return API_ERR_UNAUTHORIZED;
    case 403:
        return API_ERR_FORBIDDEN;
    case 404:
        return API_ERR_NOT_FOUND;
    case 409:
        return API_ERR_CONFLICT;
    case 429:
        return API_ERR_THROTTLED;
    default:
        break;
    }
    if (status >= 500)
        return API_ERR_SERVER;
    /* A success that is counted as a failure is one whose body was not what
     * was asked for. */
    if (status >= 200 && status < 300)
        return API_ERR_ANSWER;
    return API_ERR_REJECTED;
}

const char *api_error_name(api_error cause)
{
    static const char *const NAME[API_ERR_CAUSES] = {
        [API_ERR_RESOLVE] = "resolve",           [API_ERR_CONNECT] = "connect",
        [API_ERR_TLS] = "tls",                   [API_ERR_TIMEOUT] = "timeout",
        [API_ERR_CONNECTION] = "connection",     [API_ERR_TOKEN] = "token",
        [API_ERR_UNAUTHORIZED] = "unauthorized", [API_ERR_FORBIDDEN] = "forbidden",
        [API_ERR_NOT_FOUND] = "not_found",       [API_ERR_CONFLICT] = "conflict",
        [API_ERR_THROTTLED] = "throttled",       [API_ERR_SERVER] = "server",
        [API_ERR_REJECTED] = "rejected",         [API_ERR_ANSWER] = "answer",
        [API_ERR_LOCAL] = "local",
    };
    return (unsigned)cause < API_ERR_CAUSES ? NAME[cause] : "local";
}
