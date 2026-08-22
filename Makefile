# logagent -- lightweight Kubernetes-native log agent
#
#   make                 build $(BUILD)/logagent
#   make test            build + run unit tests
#   make itest           build + run integration tests
#   make ASAN=1 test     build + run under AddressSanitizer + UBSan
#   make UBSAN=1 test    build + run under UBSan only
#   make static          cross-build static musl binaries for amd64 + arm64 (needs zig)
#   make native-static   one static binary for this machine (what the image uses)
#   make TLS=0           build without TLS (https sinks then refuse to start)
#   make clean

VERSION  := 0.1.0-dev
CC       ?= cc
BUILD    ?= build
ZIG      ?= zig

BIN      := $(BUILD)/logagent
SRC      := $(sort $(wildcard src/*.c))
OBJ      := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
OBJ_LIB  := $(filter-out $(BUILD)/main.o,$(OBJ))

HARNESS_OBJ := $(BUILD)/tests/harness.o

# TLS comes from a vendored mbedTLS, configured by third_party/logagent_mbedtls_config.h.
# It is built with its own flags: our warning set is tuned for code we wrote and
# maintain, and turning a third-party library's style choices into build errors
# would just mean patching it on every upgrade.
TLS         ?= 1
MBEDTLS_DIR := third_party/mbedtls

UNIT_SRC := $(sort $(wildcard tests/unit/*.c))
UNIT_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(UNIT_SRC))
UNIT_BIN := $(BUILD)/unit_tests

ITEST_SRC := $(sort $(wildcard tests/integration/*.c))
ITEST_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(ITEST_SRC))
ITEST_BIN := $(BUILD)/itest

DEP      := $(OBJ:.o=.d) $(UNIT_OBJ:.o=.d) $(ITEST_OBJ:.o=.d) $(HARNESS_OBJ:.o=.d)

CPPFLAGS += -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)"' -Isrc -MMD -MP

ifeq ($(TLS),1)
  MBEDTLS_SRC := $(sort $(wildcard $(MBEDTLS_DIR)/library/*.c))
  MBEDTLS_OBJ := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(BUILD)/mbedtls/%.o,$(MBEDTLS_SRC))
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -I$(MBEDTLS_DIR)/include -Ithird_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
endif
CFLAGS   ?= -O2 -g
CFLAGS   += -std=c11 -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wpointer-arith -Wwrite-strings -Wvla -fno-common

ifeq ($(ASAN),1)
  CFLAGS  := $(filter-out -O2,$(CFLAGS)) -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
  LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  CFLAGS  += -fsanitize=undefined -fno-sanitize-recover=all
  LDFLAGS += -fsanitize=undefined
endif

MBEDTLS_CFLAGS ?= -O2 -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  # AddressSanitizer, yes: a buffer bug inside a TLS library is exactly the
  # kind we want to hear about. UBSan, no: the bignum code wraps unsigned
  # arithmetic on purpose and -fno-sanitize-recover would abort on it.
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif

.PHONY: all test itest static static-amd64 static-arm64 native-static clean

all: $(BIN)

$(BIN): $(OBJ) $(MBEDTLS_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) -I$(MBEDTLS_DIR)/library $(MBEDTLS_CFLAGS) -c -o $@ $<

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Itests -c -o $@ $<

$(UNIT_BIN): $(UNIT_OBJ) $(HARNESS_OBJ) $(OBJ_LIB) $(MBEDTLS_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: $(UNIT_BIN)
	$(UNIT_BIN)

$(ITEST_BIN): $(ITEST_OBJ) $(HARNESS_OBJ) $(OBJ_LIB) $(MBEDTLS_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

itest: $(BIN) $(ITEST_BIN)
	$(ITEST_BIN) $(BIN)

# Release: fully static musl binaries, cross-built with zig (works from any host).
static: static-amd64 static-arm64

# -s strips the release binaries: debug information is an order of magnitude
# larger than the code and never reaches the FROM scratch image anyway.
static-amd64:
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(ZIG) cc -target x86_64-linux-musl" 	        CFLAGS="-O2 -std=c11 -Wall -Wextra -Wshadow -Wstrict-prototypes 	                -Wmissing-prototypes -Wpointer-arith -Wwrite-strings -Wvla -fno-common" 	        LDFLAGS="-static -s" all

static-arm64:
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(ZIG) cc -target aarch64-linux-musl" 	        CFLAGS="-O2 -std=c11 -Wall -Wextra -Wshadow -Wstrict-prototypes 	                -Wmissing-prototypes -Wpointer-arith -Wwrite-strings -Wvla -fno-common" 	        LDFLAGS="-static -s" all

# The image is built from this: one statically linked binary for whatever
# architecture the build is running on. `docker buildx` runs it once per
# platform, natively, which is why there is no cross-compiler in the
# Dockerfile -- and why this differs from `static`, which cross-builds both
# from a workstation with zig.
native-static:
	$(MAKE) BUILD=$(BUILD)/static LDFLAGS="-static -s" all

clean:
	rm -rf $(BUILD)

-include $(DEP)
