/* test_cacerts.c -- the trust anchors compiled into the binary.
 *
 * What the Cloud Logging sink verifies logging.googleapis.com against when no
 * ca_file is configured. The bundle is embedded from src/cacerts.pem as it
 * is, preamble and all, so this checks what the binary actually carries: that
 * mbedTLS parses every certificate in it, that they are the roots the file
 * claims to hold, and that none has expired -- an anchor past its date is a
 * sink that stops delivering on that day with a certificate error nobody
 * changed anything to cause. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cacerts.h"
#include "conn.h"
#include "loop.h"
#include "suites.h"
#include "test.h"

#if LOGAGENT_HAVE_TLS
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

static void test_the_bundle_parses_whole(void)
{
    /* Parsing a certificate reads its key through the library's
     * cryptography, which has to have been started -- as conn.c starts it
     * before its first connection. */
    CHECK(psa_crypto_init() == PSA_SUCCESS);

    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    /* The terminator counted in, which is how conn.c hands it over. */
    int failed = mbedtls_x509_crt_parse(&chain, (const unsigned char *)LOGAGENT_GOOGLE_CA_PEM,
                                        strlen(LOGAGENT_GOOGLE_CA_PEM) + 1);
    CHECK(failed == 0);

    unsigned gts = 0, globalsign = 0, expired = 0, total = 0;
    for (const mbedtls_x509_crt *c = &chain; c != nullptr && c->version != 0; c = c->next) {
        char subject[256];
        CHECK(mbedtls_x509_dn_gets(subject, sizeof subject, &c->subject) > 0);
        if (strstr(subject, "Google Trust Services"))
            gts++;
        else if (strstr(subject, "GlobalSign"))
            globalsign++;
        if (mbedtls_x509_time_is_past(&c->valid_to))
            expired++;
        total++;
    }
    CHECK_U64(total, 7);
    CHECK_U64(gts, 4);
    CHECK_U64(globalsign, 3);
    CHECK_U64(expired, 0);

    mbedtls_x509_crt_free(&chain);
    /* And stopped, so that what it allocated is not left for the leak
     * checkers to find at exit. */
    mbedtls_psa_crypto_free();
}

static void on_conn(void *ud)
{
    (void)ud;
}

/* A bundle mbedTLS can read some of and not all -- a system bundle with a
 * certificate in a form or an algorithm it does not take -- trusts the rest,
 * and the connection goes on to its handshake. Turned down whole, every
 * connection failed before it began, for as long as the file said what it
 * said, and the sink delivered nothing. */
static void test_a_bundle_partly_read_trusts_what_was_read(void)
{
    int                l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t          al = sizeof(a);
    CHECK(l >= 0);
    if (l < 0)
        return;
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0);
    CHECK(listen(l, 4) == 0);
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);

    /* "Not a certificate at all", as a certificate. */
    static const char junk[] = "-----BEGIN CERTIFICATE-----\n"
                               "Tm90IGEgY2VydGlmaWNhdGUgYXQgYWxs\n"
                               "-----END CERTIFICATE-----\n";
    size_t n   = strlen(LOGAGENT_GOOGLE_CA_PEM);
    char  *pem = malloc(n + sizeof(junk));
    CHECK(pem != nullptr);
    if (!pem) {
        close(l);
        return;
    }
    memcpy(pem, LOGAGENT_GOOGLE_CA_PEM, n);
    memcpy(pem + n, junk, sizeof(junk));

    evloop     *loop = loop_new();
    conn_config cfg  = { .host               = "127.0.0.1",
                         .port               = ntohs(a.sin_port),
                         .tls                = true,
                         .ca_pem             = pem,
                         .connect_timeout_ms = 5000 };
    conn       *c    = loop ? conn_new(loop, &cfg, on_conn, nullptr) : nullptr;
    CHECK(c != nullptr);
    if (c) {
        CHECK(conn_open(c) == 0);
        for (int i = 0; i < 100 && conn_state_of(c) == CONN_CONNECTING; i++)
            loop_run_once(loop, 10);
        CHECK(conn_state_of(c) == CONN_HANDSHAKING);
        const char *err = conn_error(c);
        if (err && strstr(err, "CA"))
            test_failf(__FILE__, __LINE__, "the connection says: %s", err);
        conn_free(c);
    }
    if (loop)
        loop_free(loop);
    free(pem);
    close(l);
    /* As the case above, for the leak checkers; the suite starts no other
     * connection after this one. */
    mbedtls_psa_crypto_free();
}
#endif

void suite_cacerts(void)
{
#if LOGAGENT_HAVE_TLS
    test_run("cacerts/bundle-parses-whole", test_the_bundle_parses_whole);
    test_run("cacerts/a-bundle-partly-read-trusts-what-was-read",
             test_a_bundle_partly_read_trusts_what_was_read);
#endif
}
