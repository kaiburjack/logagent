/* logagent_mbedtls_config.h -- what we keep of Mbed TLS: the TLS and X.509
 * half. The cryptography under it is TF-PSA-Crypto, configured the same way
 * by logagent_crypto_config.h beside this file.
 *
 * Written as a *diff* against the upstream default rather than as a copy of
 * it: upgrading the vendored tree then means replacing third_party/mbedtls and
 * nothing else, and anything new that upstream turns on arrives turned on. A
 * copied configuration would silently freeze at whatever the release it was
 * copied from happened to think.
 *
 * The agent is a TLS *client* that talks to three things -- the Kubernetes
 * apiserver, Google's APIs, and possibly a Loki behind HTTPS -- so everything
 * below is unreachable from that role. Nothing that affects whether a
 * handshake with a modern server succeeds has been touched: when the choice
 * was between a smaller binary and a connection that works, the connection
 * wins.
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
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE
#undef MBEDTLS_SSL_PROTO_DTLS

/* Session tickets. Nothing here resumes a session: a connection is kept for
 * as long as the far end allows, and the one after it is a fresh handshake.
 * With tickets compiled in, a TLS 1.3 server's NewSessionTicket is not only
 * parsed for a client that will never use it -- mbedtls_ssl_read() hands it
 * back as a return code of its own, for an application that keeps sessions
 * to act on, in the middle of the response the caller was reading. Without
 * them the library reads past the ticket, which is all there is to do with
 * one. */
#undef MBEDTLS_SSL_SESSION_TICKETS

/* Pre-shared keys in TLS 1.2: no endpoint we talk to offers them, and they
 * pull in their own key-exchange and key-derivation paths. */
#undef MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#undef MBEDTLS_KEY_EXCHANGE_ECDHE_PSK_ENABLED

/* CSR handling and certificate writing. The agent presents no client
 * certificate and issues nothing. */
#undef MBEDTLS_X509_CSR_PARSE_C
#undef MBEDTLS_X509_CREATE_C
#undef MBEDTLS_X509_CSR_WRITE_C
#undef MBEDTLS_X509_CRT_WRITE_C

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
 *   TLS 1.2              beside 1.3. Its key exchanges are the ephemeral
 *                        elliptic-curve ones and nothing else -- the library
 *                        has no RSA or finite-field exchange in 1.2 at all --
 *                        which is what every endpoint here negotiates.
 */

#endif /* LOGAGENT_MBEDTLS_CONFIG_H */
