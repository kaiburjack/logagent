# logagent -- lightweight Kubernetes-native log agent
#
#   make                 build $(BUILD)/logagent
#   make test            build + run unit tests
#   make itest           build + run integration tests
#   make analyze         static analysis: GCC's analyzer, clang, cppcheck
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
  # -isystem, not -I: a vendored library's headers are not ours to keep warning
  # clean, and with -I every one of its declarations is a -Wredundant-decls or
  # a -Wundef we would have to suppress by hand.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -isystem $(MBEDTLS_DIR)/include -isystem third_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
else
  # Defined either way, not defined-or-absent: the code tests it with #if, and
  # -Wundef is right that a build whose behaviour turns on a macro nobody
  # defined is one typo away from silently taking the wrong branch.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=0
endif

# The warning set, in a variable because the cross-builds at the bottom need
# exactly the same one: a flag that applies only to the host build is a flag
# that finds problems on a workstation and not in the release.
#
# The two expensive-looking ones, -Wconversion and -Wsign-conversion, are free
# here -- this code already writes out every narrowing conversion as a cast, so
# they were silent from the day they were switched on. Keeping them on is what
# makes that stay true.
WARNINGS := -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wmissing-variable-declarations -Wpointer-arith -Wwrite-strings -Wvla \
            -Wformat=2 -Wconversion -Wsign-conversion -Wcast-qual -Wdouble-promotion \
            -Wold-style-definition -Wnull-dereference -Walloca \
            -Wundef -Wredundant-decls -Wunused-macros -Wfloat-equal -Wstack-protector \
            -Wimplicit-fallthrough

# Warnings only one of the two frontends has. zig cc builds the release
# binaries and is clang underneath, so asking it for GCC's extras produces a
# warning about the warning and nothing else.
WARNINGS_GCC   := -Wformat-signedness -Wcast-align=strict -Wduplicated-cond \
                  -Wduplicated-branches -Wlogical-op -Wtrampolines \
                  -Wstringop-overflow=4 -Wimplicit-fallthrough=5 -Wshift-overflow=2
WARNINGS_CLANG := -Wcast-align -Wcomma -Wloop-analysis -Wshadow-all -Wshift-overflow

IS_CLANG := $(shell $(CC) -E -dM -x c /dev/null 2>/dev/null | grep -c __clang__)
ifeq ($(IS_CLANG),0)
  WARNINGS += $(WARNINGS_GCC)
else
  WARNINGS += $(WARNINGS_CLANG)
endif

CFLAGS   ?= -O2 -g
# override, so that the warning set survives a CFLAGS given on the command line
# -- including the one the cross-builds below pass to pick a different -O.
override CFLAGS += -std=c11 $(WARNINGS) -fno-common

# `override` again, and not optional: CFLAGS carries an override origin from the
# line above, and GNU make ignores an ordinary assignment to such a variable.
# Written as plain `CFLAGS :=`, these two blocks parse, run, and quietly produce
# a build with no sanitiser in it.
ifeq ($(ASAN),1)
  override CFLAGS := $(filter-out -O2,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=address,undefined
  LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  override CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all
  LDFLAGS += -fsanitize=undefined
endif

MBEDTLS_CFLAGS ?= -O2 -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  # AddressSanitizer, yes: a buffer bug inside a TLS library is exactly the
  # kind we want to hear about. UBSan, no: the bignum code wraps unsigned
  # arithmetic on purpose and -fno-sanitize-recover would abort on it.
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif

.PHONY: all test itest analyze analyze-gcc analyze-clang analyze-cppcheck \
        static static-amd64 static-arm64 native-static clean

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

# The tests build with the same warnings as the code, minus one. -Wcast-qual
# is unusable here: execv takes `char *const argv[]`, so every command an
# integration case spawns is a row of string literals cast to char *, and a
# fabricated pod_identity is const-incorrect by construction because the real
# one owns strings it later frees. Both are the test's business, not a defect.
TEST_CFLAGS := $(filter-out -Wcast-qual,$(CFLAGS))

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) -Itests -c -o $@ $<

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

# ------------------------------------------------------------------ analyze --
#
# Static analysis, run on demand rather than on every build: these take minutes
# where a build takes seconds, and a check nobody can afford to run is a check
# nobody runs.
#
# The rule is that `make analyze` is clean before a release. Everything here is
# a real finding or a suppression with a reason next to it -- an analyzer with
# a backlog of known-noise reports the same as an analyzer with a new bug.
ANALYZE_DIR := $(BUILD)/analyze
ANALYZE_GCC := $(patsubst src/%.c,$(ANALYZE_DIR)/%.gcc,$(SRC))

analyze: analyze-gcc analyze-clang analyze-cppcheck

# GCC's own analyzer: path-sensitive and interprocedural, so it reasons about
# what a caller did rather than one function at a time. That is also why it is
# slow, and why each file gets a stamp -- `make -j8 analyze` then does the
# eight-way thing, and an unchanged file is not re-analysed.
#
# -Werror on purpose: a finding that does not fail the target is a finding
# somebody scrolls past.
analyze-gcc: $(ANALYZE_GCC)

$(ANALYZE_DIR)/%.gcc: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -fanalyzer -Werror -c -o /dev/null $<
	@touch $@

# A second frontend, run twice over each file: once as the clang static
# analyzer, once as a compile at the same warning level GCC uses. clang
# disagrees with GCC often enough to be worth the minute -- it is the one that
# knows a "fall through" comment is not an annotation.
#
# -analyzer-werror, because --analyze reports its findings and exits zero
# regardless: without it the target prints a division-by-zero report and then
# says it is clean.
CLANG ?= clang
analyze-clang:
	@command -v $(CLANG) >/dev/null || { echo "analyze: no $(CLANG); skipping"; exit 0; }
	@set -e; for f in $(SRC); do \
	    $(CLANG) $(CPPFLAGS) -std=c11 -O2 $(WARNINGS_CLANG) $(filter-out $(WARNINGS_GCC),$(WARNINGS)) \
	        --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror \
	        $$f -o /dev/null; \
	    $(CLANG) $(CPPFLAGS) -std=c11 -O2 $(WARNINGS_CLANG) $(filter-out $(WARNINGS_GCC),$(WARNINGS)) \
	        -Werror -c -o /dev/null $$f; \
	done
	@echo "analyze-clang: clean"

# cppcheck reaches conclusions the other two do not -- unused struct members
# and dead conditions, mostly, which is how a 4 KB scratch buffer nobody reads
# gets noticed.
#
# --check-level=exhaustive costs time and finds more, and the build directory
# makes a second run cheap -- it is also what lets the unusedFunction check run
# at all under -j, which is the one that notices a helper nothing calls.
#
# missingInclude* is off because cppcheck has no system header set and saying
# so once per file is not information. unmatchedSuppression is off because
# which suppressions fire depends on whether this is a TLS build.
CPPCHECK ?= cppcheck
analyze-cppcheck:
	@command -v $(CPPCHECK) >/dev/null || { echo "analyze: no $(CPPCHECK); skipping"; exit 0; }
	@mkdir -p $(ANALYZE_DIR)/cppcheck
	$(CPPCHECK) --quiet --error-exitcode=1 --std=c11 --enable=all --inconclusive \
	    --check-level=exhaustive --cppcheck-build-dir=$(ANALYZE_DIR)/cppcheck \
	    --suppress=missingIncludeSystem --suppress=checkersReport \
	    --suppress=unmatchedSuppression --suppressions-list=.cppcheck-suppressions \
	    -D_GNU_SOURCE -DLOGAGENT_HAVE_TLS=1 -DLOGAGENT_VERSION='"$(VERSION)"' \
	    -Isrc -Itests -j$(shell nproc 2>/dev/null || echo 4) src/ tests/
	@echo "analyze-cppcheck: clean"

# Release: fully static musl binaries, cross-built with zig (works from any host).
static: static-amd64 static-arm64

# -s strips the release binaries: debug information is an order of magnitude
# larger than the code and never reaches the FROM scratch image anyway.
static-amd64:
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(ZIG) cc -target x86_64-linux-musl" \
	        CFLAGS="-O2" LDFLAGS="-static -s" all

static-arm64:
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(ZIG) cc -target aarch64-linux-musl" \
	        CFLAGS="-O2" LDFLAGS="-static -s" all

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
