/* test_cacerts.c -- the trust anchors compiled into the binary.
 *
 * What the Cloud Logging sink verifies logging.googleapis.com against when no
 * ca_file is configured. The bundle is embedded from src/cacerts.pem as it
 * is, preamble and all, so this checks what the binary actually carries: that
 * mbedTLS parses every certificate in it, that they are the roots the file
 * claims to hold, and that none has expired -- an anchor past its date is a
 * sink that stops delivering on that day with a certificate error nobody
 * changed anything to cause. */
#include <string.h>

#include "cacerts.h"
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
#endif

void suite_cacerts(void)
{
#if LOGAGENT_HAVE_TLS
    test_run("cacerts/bundle-parses-whole", test_the_bundle_parses_whole);
#endif
}
