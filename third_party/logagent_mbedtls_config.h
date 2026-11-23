/* logagent_mbedtls_config.h -- what we keep of mbedTLS.
 *
 * Written as a *diff* against the upstream default rather than as a copy of
 * it: upgrading the vendored tree then means replacing third_party/mbedtls and
 * nothing else, and anything new that upstream turns on arrives turned on. A
 * copied 4000-line configuration would silently freeze at whatever the
 * release it was copied from happened to think, including its idea of which
 * algorithms are safe.
 *
 * The agent is a TLS *client* that talks to three things -- the Kubernetes
 * apiserver, Google's APIs, and possibly a Loki behind HTTPS -- so everything
 * below is either unreachable from that role or an algorithm none of those
 * three will ever negotiate. Nothing that affects whether a handshake with a
 * modern server succeeds has been touched: when the choice was between a
 * smaller binary and a connection that works, the connection wins.
 */
#ifndef LOGAGENT_MBEDTLS_CONFIG_H
#define LOGAGENT_MBEDTLS_CONFIG_H

#include "mbedtls/mbedtls_config.h"

/* We are never the server. This also removes the machinery that exists only
 * to serve sessions: caches, tickets, cookies, and the DTLS HelloVerify. */
#undef MBEDTLS_SSL_SRV_C
#undef MBEDTLS_SSL_CACHE_C
#undef MBEDTLS_SSL_TICKET_C
#undef MBEDTLS_SSL_COOKIE_C
#undef MBEDTLS_SSL_DTLS_CONNECTION_ID
#undef MBEDTLS_SSL_DTLS_ANTI_REPLAY
#undef MBEDTLS_SSL_DTLS_HELLO_VERIFY
#undef MBEDTLS_SSL_DTLS_SRTP
#undef MBEDTLS_SSL_PROTO_DTLS

/* Pre-shared keys and J-PAKE: no endpoint we talk to offers either, and both
 * pull in their own key-exchange and key-derivation paths. */
#undef MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_DHE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_RSA_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED
#undef MBEDTLS_ECJPAKE_C
#undef MBEDTLS_PSA_CRYPTO_SE_C

/* Ciphers no TLS 1.2 or 1.3 server in this decade will select. */
#undef MBEDTLS_DES_C
#undef MBEDTLS_ARIA_C
#undef MBEDTLS_CAMELLIA_C
#undef MBEDTLS_RIPEMD160_C
#undef MBEDTLS_CIPHER_MODE_CFB
#undef MBEDTLS_CIPHER_MODE_OFB
#undef MBEDTLS_CIPHER_MODE_XTS
#undef MBEDTLS_NIST_KW_C

/* Encrypted PKCS#5/#12 private keys and CSR handling. The agent presents no
 * client certificate and issues nothing. */
#undef MBEDTLS_PKCS5_C
#undef MBEDTLS_PKCS12_C
#undef MBEDTLS_X509_CSR_PARSE_C
#undef MBEDTLS_X509_CREATE_C
#undef MBEDTLS_X509_CSR_WRITE_C
#undef MBEDTLS_X509_CRT_WRITE_C

/* Built-in self tests, and the padlock/AESNI-free fallbacks' test vectors. */
#undef MBEDTLS_SELF_TEST

/* mbedTLS's own socket layer. src/conn.c supplies BIO callbacks over a
 * non-blocking fd driven by epoll, and switching this off means nobody can
 * reach for the blocking version by accident and stall the event loop.
 * (The MBEDTLS_ERR_NET_* constants in net_sockets.h stay available: they are
 * plain macros and conn.c returns them from its callbacks.) */
#undef MBEDTLS_NET_C

/* Deliberately kept, and worth saying why:
 *
 *   MBEDTLS_ERROR_C      turns a handshake failure into a sentence instead of
 *                        a negative number, which is the difference between a
 *                        five-minute diagnosis and an afternoon.
 *   MBEDTLS_FS_IO        a ca_file has to be readable from disk; the
 *                        apiserver's CA arrives as a projected file.
 *   MBEDTLS_SHA1_C       still signs some intermediates in chains that are
 *                        otherwise perfectly current.
 *   MBEDTLS_DHM_C        finite-field DHE. Nothing we talk to needs it, but a
 *                        Loki behind an old proxy might, and the cost is a few
 *                        kilobytes against a failure mode that looks like a
 *                        network problem.
 *   MBEDTLS_HAVE_TIME_DATE  without a clock, certificate expiry is not
 *                        checked at all.
 *
 *   the elliptic curves   all of them, including the Koblitz and Brainpool
 *                        families nothing on the public internet negotiates.
 *                        Removing the lot measured at 29 KB out of 1010 -- an
 *                        unmeasurable win against a failure that would look
 *                        like an intermittent network fault at some customer
 *                        site. Most of the curve code is reached through PSA
 *                        rather than the legacy switches anyway.
 */

#endif /* LOGAGENT_MBEDTLS_CONFIG_H */
