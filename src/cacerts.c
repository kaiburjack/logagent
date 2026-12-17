/* cacerts.c -- trust anchors for Google's API endpoints, embedded.
 *
 * #embed includes src/cacerts.pem unchanged; scripts/mkcacerts.sh writes it
 * from the build host's Mozilla bundle, and its preamble lists what it holds.
 * The suffix makes it the C string cacerts.h promises: mbedTLS wants the
 * terminator counted, and skips the preamble. The terminator is a directive
 * parameter, not an element after it, because cppcheck's preprocessor drops
 * an unknown #embed whole, and an initializer starting with a comma does not
 * parse. */
#include "cacerts.h"

const char LOGAGENT_GOOGLE_CA_PEM[] = {
#embed "cacerts.pem" suffix(, 0)
};
