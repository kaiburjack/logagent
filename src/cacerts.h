/* cacerts.h -- the trust anchors for Google's API endpoints.
 *
 * The agent ships in a FROM scratch image: there is no /etc/ssl/certs to read
 * and no package manager to keep it current, so the anchors the Cloud Logging
 * sink needs are compiled in: src/cacerts.c embeds src/cacerts.pem, which
 * scripts/mkcacerts.sh writes from the build host's Mozilla bundle.
 *
 * A sink's `ca_file` overrides this entirely, which is the escape hatch for a
 * TLS-inspecting proxy or a private endpoint.
 */
#ifndef LOGAGENT_CACERTS_H
#define LOGAGENT_CACERTS_H

/* PEM, several certificates concatenated, NUL-terminated. */
extern const char LOGAGENT_GOOGLE_CA_PEM[];

#endif /* LOGAGENT_CACERTS_H */
