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
    CHECK(psa_crypto_init() == PSA_SUCCESS);

    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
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
    mbedtls_psa_crypto_free();
}

static void on_conn(void *ud)
{
    (void)ud;
}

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
