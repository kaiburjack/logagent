/* cacerts.h -- the trust anchors for Google's API endpoints.
 *
 * The image is FROM scratch, with no /etc/ssl/certs, so the anchors the Cloud
 * Logging sink needs are compiled in (see cacerts.c). A sink's `ca_file`
 * replaces them, e.g. for a TLS-inspecting proxy or a private endpoint. */
#ifndef LOGAGENT_CACERTS_H
#define LOGAGENT_CACERTS_H

/* PEM, several certificates concatenated, NUL-terminated. */
extern const char LOGAGENT_GOOGLE_CA_PEM[];

#endif /* LOGAGENT_CACERTS_H */
