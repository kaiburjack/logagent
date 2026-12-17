#include "cacerts.h"

const char LOGAGENT_GOOGLE_CA_PEM[] = {
#embed "cacerts.pem" suffix(, 0)
};
