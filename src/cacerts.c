/* cacerts.c -- trust anchors for Google's API endpoints, embedded.
 *
 * The bytes are src/cacerts.pem, as scripts/mkcacerts.sh writes it from the
 * build host's Mozilla bundle; the file's own preamble names the certificates
 * it holds. #embed puts it here unchanged, and the suffix makes it the C
 * string cacerts.h promises: mbedTLS wants the terminator counted in, and
 * reads past the preamble to the first certificate. The terminator is a
 * parameter of the directive rather than an element after it because a
 * preprocessor that does not know #embed -- cppcheck's -- drops the directive
 * whole, and an initializer that then begins with a comma is a syntax error.
 */
#include "cacerts.h"

const char LOGAGENT_GOOGLE_CA_PEM[] = {
#embed "cacerts.pem" suffix(, 0)
};
