VERSION  := $(shell sed -nE 's/^ *"\.": *"([^"]+)".*/\1/p' .release-please-manifest.json)-dev
ifeq ($(origin CC),default)
  CC := clang
endif

BUILD_MODE :=
ifeq ($(ASAN),1)
  BUILD_MODE := $(BUILD_MODE)-asan
endif
ifeq ($(UBSAN),1)
  BUILD_MODE := $(BUILD_MODE)-ubsan
endif
ifeq ($(TSAN),1)
  BUILD_MODE := $(BUILD_MODE)-tsan
endif
ifeq ($(TLS),0)
  BUILD_MODE := $(BUILD_MODE)-notls
endif
BUILD    ?= build$(BUILD_MODE)

BIN      := $(BUILD)/logagent
SRC      := $(sort $(wildcard src/*.c))
OBJ      := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
OBJ_LIB  := $(filter-out $(BUILD)/main.o,$(OBJ))

HARNESS_OBJ := $(BUILD)/tests/harness.o $(BUILD)/tests/snappy_ref.o $(BUILD)/tests/lz4_ref.o

TLS            ?= 1
MBEDTLS_DIR    := third_party/mbedtls
MBEDTLS_CRYPTO := $(MBEDTLS_DIR)/tf-psa-crypto

H2           ?= 1
NGHTTP2_DIR  := third_party/nghttp2

UNIT_SRC := $(sort $(wildcard tests/unit/*.c))
UNIT_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(UNIT_SRC))
UNIT_BIN := $(BUILD)/unit_tests

ITEST_SRC := $(sort $(wildcard tests/integration/*.c))
ITEST_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(ITEST_SRC))
ITEST_BIN := $(BUILD)/itest

DEP      := $(OBJ:.o=.d) $(UNIT_OBJ:.o=.d) $(ITEST_OBJ:.o=.d) $(HARNESS_OBJ:.o=.d) \
            $(BUILD)/tests/memstat_faults.d $(BUILD)/tests/mono_fake.d

CPPFLAGS += -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)"' -Isrc -MMD -MP

ifeq ($(TLS),1)
  MBEDTLS_SRC := $(sort $(wildcard $(MBEDTLS_DIR)/library/*.c \
                                   $(MBEDTLS_CRYPTO)/core/*.c \
                                   $(MBEDTLS_CRYPTO)/drivers/builtin/src/*.c \
                                   $(MBEDTLS_CRYPTO)/extras/*.c \
                                   $(MBEDTLS_CRYPTO)/platform/*.c \
                                   $(MBEDTLS_CRYPTO)/utilities/*.c))
  MBEDTLS_OBJ := $(patsubst $(MBEDTLS_DIR)/%.c,$(BUILD)/mbedtls/%.o,$(MBEDTLS_SRC))
  MBEDTLS_PRIVATE := -I$(MBEDTLS_DIR)/library -I$(MBEDTLS_CRYPTO)/core \
                     -I$(MBEDTLS_CRYPTO)/drivers/builtin/src -I$(MBEDTLS_CRYPTO)/dispatch \
                     -I$(MBEDTLS_CRYPTO)/extras -I$(MBEDTLS_CRYPTO)/platform \
                     -I$(MBEDTLS_CRYPTO)/utilities
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -isystem $(MBEDTLS_DIR)/include \
                 -isystem $(MBEDTLS_CRYPTO)/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/builtin/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/pqcp/include -isystem third_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"' \
                 -DTF_PSA_CRYPTO_CONFIG_FILE='"logagent_crypto_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
else
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=0
endif

ifeq ($(H2),1)
  NGHTTP2_SRC := $(filter-out $(NGHTTP2_DIR)/lib/nghttp2_hd.c,$(sort $(wildcard $(NGHTTP2_DIR)/lib/*.c)))
  NGHTTP2_OBJ := $(patsubst $(NGHTTP2_DIR)/lib/%.c,$(BUILD)/nghttp2/%.o,$(NGHTTP2_SRC)) \
                 $(BUILD)/nghttp2/logagent_nghttp2_hd.o
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=1 -isystem $(NGHTTP2_DIR)/lib/includes
  DEP         += $(NGHTTP2_OBJ:.o=.d)
else
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=0
endif

WARNINGS := -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wmissing-variable-declarations -Wpointer-arith -Wwrite-strings -Wvla \
            -Wformat=2 -Wconversion -Wsign-conversion -Wcast-qual -Wdouble-promotion \
            -Wold-style-definition -Wnull-dereference -Walloca \
            -Wundef -Wredundant-decls -Wunused-macros -Wfloat-equal -Wstack-protector \
            -Wimplicit-fallthrough

WARNINGS_GCC   := -Wformat-signedness -Wcast-align=strict -Wduplicated-cond \
                  -Wduplicated-branches -Wlogical-op -Wtrampolines \
                  -Wstringop-overflow=4 -Wimplicit-fallthrough=5 -Wshift-overflow=2
WARNINGS_CLANG := -Wcast-align -Wcomma -Wloop-analysis -Wshadow-all -Wshift-overflow \
                  -Wno-deprecated-octal-literals

la-newest = $(firstword $(shell ls -1 /usr/lib/llvm-*/bin/$(1) 2>/dev/null | sort -rV) \
                        $(shell command -v $(1) 2>/dev/null) $(1))

CLANG           ?= $(call la-newest,clang)
CLANG_TIDY      ?= $(call la-newest,clang-tidy)
LLVM_SYMBOLIZER ?= $(call la-newest,llvm-symbolizer)
GCC             ?= gcc

IS_CLANG := $(shell $(CC) -E -dM -x c /dev/null 2>/dev/null | grep -c __clang__)
ifeq ($(IS_CLANG),0)
  WARNINGS += $(WARNINGS_GCC)
else
  WARNINGS += $(WARNINGS_CLANG)
endif

ifeq ($(IS_CLANG),0)
  LTO := -flto=auto
else
  LTO := -flto=thin
  override LDFLAGS += -fuse-ld=lld
endif

CFLAGS   ?= -O3 -g $(LTO)

override CFLAGS += -std=c2y $(WARNINGS) -fno-common -ffunction-sections -fdata-sections

ifeq ($(ASAN),1)
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=address,undefined -fno-sanitize-recover=all \
                     -fsanitize-address-use-after-scope
  override LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  override CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all
  override LDFLAGS += -fsanitize=undefined
endif
ifeq ($(TSAN),1)
  ifeq ($(ASAN),1)
    $(error TSAN=1 and ASAN=1 are two builds: each runtime wants the address space to itself)
  endif
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=thread
  override LDFLAGS += -fsanitize=thread
endif

SIZE_MODULES := config yaml main sandbox cpstore cpserver cpclient lcstore \
                k8s podcache gcemeta server cpustat
ifneq ($(ASAN),1)
$(patsubst %,$(BUILD)/%.o,$(SIZE_MODULES)): override CFLAGS += -Oz
endif

ASAN_RUNTIME_OPTIONS := detect_leaks=1:detect_stack_use_after_return=1:\
strict_string_checks=1:check_initialization_order=1:strict_init_order=1:\
detect_invalid_pointer_pairs=2:halt_on_error=1:print_stats=0:\
allocator_may_return_null=0
UBSAN_RUNTIME_OPTIONS := print_stacktrace=1:halt_on_error=1
TSAN_RUNTIME_OPTIONS := halt_on_error=1:abort_on_error=1:second_deadlock_stack=1
SAN_ENV := ASAN_OPTIONS='$(ASAN_RUNTIME_OPTIONS)' UBSAN_OPTIONS='$(UBSAN_RUNTIME_OPTIONS)' \
           TSAN_OPTIONS='$(TSAN_RUNTIME_OPTIONS)'

comma       := ,
WRAP_SYMS   := malloc calloc realloc free strdup strndup
WRAP_LDFLAGS := $(addprefix -Wl$(comma)--wrap=,$(WRAP_SYMS))
WRAP ?= 1
ifeq ($(WRAP),1)
  override CFLAGS += -DLOGAGENT_WRAP_MALLOC -fno-builtin-malloc -fno-builtin-calloc \
                     -fno-builtin-realloc -fno-builtin-free
  override LDFLAGS += $(WRAP_LDFLAGS)
endif

ifeq ($(TLS),1)
  AEAD_WRAP := -Wl,--wrap=mbedtls_psa_aead_encrypt
  override CPPFLAGS += -DLOGAGENT_WRAP_AEAD
  override LDFLAGS += $(AEAD_WRAP)
endif

override LDFLAGS += -Wl,--gc-sections

override LDFLAGS += -Wl,-z,relro,-z,now

MBEDTLS_CFLAGS ?= -Os -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer \
                    -fsanitize=address,undefined -fno-sanitize-recover=all
endif
override MBEDTLS_CFLAGS += -ffunction-sections -fdata-sections $(LIB_CFLAGS)

NGHTTP2_CFLAGS ?= -Os -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  NGHTTP2_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer \
                    -fsanitize=address,undefined -fno-sanitize-recover=all
endif
override NGHTTP2_CFLAGS += -ffunction-sections -fdata-sections $(LIB_CFLAGS)

PGO_PROFILE ?=
ifeq ($(PGO_PROFILE),record)
  PGO_RT           ?= $(shell $(CLANG) --print-file-name=libclang_rt.profile.a)
  PGO_FLAGS        := -fprofile-generate
  override LDFLAGS += -Wl,-u,__llvm_profile_runtime $(PGO_RT)
else ifneq ($(PGO_PROFILE),)
  PGO_FLAGS := -fprofile-use=$(PGO_PROFILE)
  $(OBJ) $(NGHTTP2_OBJ): $(PGO_PROFILE)
endif
ifneq ($(PGO_PROFILE),)
  $(OBJ): override CFLAGS += $(PGO_FLAGS)
  override NGHTTP2_CFLAGS += $(PGO_FLAGS)
endif
ifeq ($(origin PGO_PROFILE),command line)
  $(OBJ) $(NGHTTP2_OBJ): $(BUILD)/pgo-profile
endif

.PHONY: FORCE all test itest analyze analyze-all analyze-gcc analyze-clang analyze-cppcheck \
        analyze-tidy fuzz fuzz-build fuzz-merge fuzz-regress valgrind leakdrill \
        static static-amd64 static-arm64 test-amd64 test-arm64 test-noh2 clean

all: $(BIN) $(BUILD)/loggen

$(BUILD)/pgo-profile: FORCE
	@mkdir -p $(@D)
	@echo '$(PGO_PROFILE)' | cmp -s - $@ || echo '$(PGO_PROFILE)' > $@

$(BIN): $(OBJ) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

LOGGEN_LDFLAGS = $(filter-out $(WRAP_LDFLAGS) $(AEAD_WRAP) -fsanitize=%,$(LDFLAGS))
$(BUILD)/loggen: deploy/dev/loggen/loggen.c
	@mkdir -p $(@D)
	$(CC) -D_GNU_SOURCE -std=c2y -O2 -g $(WARNINGS) $(LOGGEN_LDFLAGS) -o $@ $<

$(BUILD)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(MBEDTLS_PRIVATE) $(MBEDTLS_CFLAGS) -c -o $@ $<

$(MBEDTLS_OBJ) $(BUILD)/conn.o $(BUILD)/tests/unit/test_cacerts.o \
    $(BUILD)/tests/unit/test_tlscrypto.o: \
    third_party/logagent_mbedtls_config.h third_party/logagent_crypto_config.h

NGHTTP2_DEFS := -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 \
                -DHAVE_CLOCK_GETTIME=1 -DHAVE_DECL_CLOCK_MONOTONIC=1

$(BUILD)/nghttp2/%.o: $(NGHTTP2_DIR)/lib/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

$(BUILD)/nghttp2/logagent_nghttp2_hd.o: third_party/logagent_nghttp2_hd.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

TEST_CFLAGS := $(filter-out -Wcast-qual,$(CFLAGS))

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) -Itests -c -o $@ $<

UNIT_LIB := $(filter-out $(BUILD)/memstat.o $(BUILD)/mono.o,$(OBJ_LIB)) \
            $(BUILD)/tests/memstat_faults.o $(BUILD)/tests/mono_fake.o

$(BUILD)/tests/memstat_faults.o: src/memstat.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_ALLOC_FAULTS -c -o $@ $<

$(BUILD)/tests/mono_fake.o: src/mono.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_MONO_FAKE -c -o $@ $<

UNIT_WRAP := -Wl,--wrap=inotify_add_watch

$(UNIT_BIN): $(UNIT_OBJ) $(HARNESS_OBJ) $(UNIT_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $(UNIT_WRAP) -o $@ $^ $(LDLIBS)

test: $(UNIT_BIN)
	$(SAN_ENV) $(UNIT_BIN)

$(ITEST_BIN): $(ITEST_OBJ) $(HARNESS_OBJ) $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

itest: $(BIN) $(ITEST_BIN)
	$(SAN_ENV) $(ITEST_BIN) $(BIN)

ANALYZE_DIR   := $(BUILD)/analyze
ANALYZE_GCC   := $(patsubst src/%.c,$(ANALYZE_DIR)/%.gcc,$(SRC))
ANALYZE_CLANG := $(patsubst src/%.c,$(ANALYZE_DIR)/%.clang,$(SRC))
ANALYZE_TIDY  := $(patsubst src/%.c,$(ANALYZE_DIR)/%.tidy,$(SRC))

ANALYZE_CPPFLAGS := $(filter-out -MMD -MP,$(CPPFLAGS))
ANALYZE_DEP := $(ANALYZE_GCC:.gcc=.gcc.d) $(ANALYZE_CLANG:.clang=.clang.d) \
               $(ANALYZE_TIDY:.tidy=.tidy.d)

NPROC := $(shell sh scripts/cpus.sh 2>/dev/null || echo 4)
analyze:
	@$(MAKE) --no-print-directory -j$(NPROC) analyze-all

analyze-all: analyze-gcc analyze-clang analyze-cppcheck analyze-tidy

analyze-gcc: $(ANALYZE_GCC)
	@echo "analyze-gcc: clean"

$(ANALYZE_DIR)/%.gcc: src/%.c
	@mkdir -p $(@D)
	$(GCC) $(ANALYZE_CPPFLAGS) $(GCC_ANALYZE_FLAGS) -MMD -MP -MF $(@:.gcc=.gcc.d) -MT $@ \
	    -fanalyzer -Werror -c -o /dev/null $<
	@touch $@

CLANG_ANALYZE_FLAGS := $(ANALYZE_CPPFLAGS) -std=c2y -O2 $(WARNINGS_CLANG) \
                       $(filter-out $(WARNINGS_GCC),$(WARNINGS))

GCC_ANALYZE_FLAGS := -std=c2y -O3 -DLOGAGENT_GCC_ANALYZER $(WARNINGS_GCC) \
                     $(filter-out $(WARNINGS_CLANG),$(WARNINGS))

ifneq ($(shell command -v $(CLANG) 2>/dev/null),)
analyze-clang: $(ANALYZE_CLANG)
	@echo "analyze-clang: clean"

$(ANALYZE_DIR)/%.clang: src/%.c
	@mkdir -p $(@D)
	$(CLANG) $(CLANG_ANALYZE_FLAGS) --analyze -Xanalyzer -analyzer-output=text \
	    -Xanalyzer -analyzer-werror $< -o /dev/null
	$(CLANG) $(CLANG_ANALYZE_FLAGS) -MMD -MP -MF $(@:.clang=.clang.d) -MT $@ \
	    -Werror -c -o /dev/null $<
	@touch $@
else
analyze-clang:
	@echo "analyze: no $(CLANG); skipping"
endif

CPPCHECK ?= cppcheck
analyze-cppcheck:
	@command -v $(CPPCHECK) >/dev/null || { echo "analyze: no $(CPPCHECK); skipping"; exit 0; }
	@mkdir -p $(ANALYZE_DIR)/cppcheck
	$(CPPCHECK) --quiet --error-exitcode=1 --std=c2y --enable=all --inconclusive \
	    --check-level=exhaustive --cppcheck-build-dir=$(ANALYZE_DIR)/cppcheck \
	    --suppress=missingIncludeSystem --suppress=checkersReport \
	    --suppressions-list=.cppcheck-suppressions \
	    -D_GNU_SOURCE -DLOGAGENT_HAVE_TLS=1 -DLOGAGENT_HAVE_H2=1 -DLOGAGENT_VERSION='"$(VERSION)"' \
	    -Isrc -Itests -isystem $(NGHTTP2_DIR)/lib/includes -j$(NPROC) src/ tests/
	@echo "analyze-cppcheck: clean"

ifneq ($(shell command -v $(CLANG_TIDY) 2>/dev/null),)
analyze-tidy: $(ANALYZE_TIDY)
	@echo "analyze-tidy: clean"

$(ANALYZE_DIR)/%.tidy: src/%.c $(ANALYZE_DIR)/compile_commands.json
	@mkdir -p $(@D)
	@$(CC) $(ANALYZE_CPPFLAGS) -MM -MP -MT $@ -MF $(@:.tidy=.tidy.d) $<
	$(CLANG_TIDY) -p $(ANALYZE_DIR) --warnings-as-errors='*' --quiet $<
	@touch $@
else
analyze-tidy:
	@echo "analyze: no $(CLANG_TIDY); skipping"
endif

$(ANALYZE_DIR)/compile_commands.json: Makefile
	@mkdir -p $(@D)
	@{ printf '[\n'; sep=''; \
	   for f in $(SRC); do \
	     printf '%s {"directory": "%s", "file": "%s", "arguments": [' "$$sep" "$(CURDIR)" "$$f"; \
	     asep=''; \
	     for a in cc $(CPPFLAGS) $(CFLAGS) -c "$$f"; do \
	       esc=$$(printf '%s' "$$a" | sed 's/\\/\\\\/g; s/"/\\"/g'); \
	       printf '%s"%s"' "$$asep" "$$esc"; \
	       asep=', '; \
	     done; \
	     printf ']}\n'; sep=','; \
	   done; printf ']\n'; } > $@

FUZZ_CC      ?= $(CLANG)
FUZZ_SECONDS ?= 10
FUZZ_TARGET  ?=
FUZZ_DIR     := $(BUILD)/fuzz
FUZZ_CORPUS  := tests/fuzz/corpus
FUZZ_REGRESS := tests/fuzz/regressions

FUZZ_SRC := $(filter-out tests/fuzz/fuzz_sink.c,$(sort $(wildcard tests/fuzz/fuzz_*.c)))
FUZZ_BIN := $(patsubst tests/fuzz/%.c,$(FUZZ_DIR)/%,$(FUZZ_SRC))

FUZZ_LIB_SRC := $(filter-out src/main.c,$(SRC))
FUZZ_LIB_OBJ := $(patsubst src/%.c,$(FUZZ_DIR)/obj/%.o,$(FUZZ_LIB_SRC))

FUZZ_CPPFLAGS := -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)-fuzz"' -DLOGAGENT_HAVE_TLS=0 \
                 -DLOGAGENT_HAVE_H2=0 -Isrc -Itests/fuzz
FUZZ_CFLAGS   := -std=c2y -O1 -g -fno-omit-frame-pointer -fno-sanitize-recover=all
FUZZ_SAN_LIB  := -fsanitize=fuzzer-no-link,address,undefined
FUZZ_SAN_BIN  := -fsanitize=fuzzer,address,undefined

FUZZ_NAMES := $(patsubst $(FUZZ_DIR)/fuzz_%,%,$(FUZZ_BIN))
FUZZ_JOBS  ?= $(NPROC)

fuzz: fuzz-build
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz: no $(FUZZ_CC); skipping"; exit 0; }
	@$(MAKE) --no-print-directory -k -j$(FUZZ_JOBS) -Otarget \
	    $(addprefix fuzz-one-,$(if $(FUZZ_TARGET),$(FUZZ_TARGET),$(FUZZ_NAMES))) && \
	    echo "fuzz: nothing found"

fuzz-one-%:
	@name=$*; \
	mkdir -p $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name; \
	if out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	          UBSAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	          $(FUZZ_DIR)/fuzz_$$name $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name \
	          -max_total_time=$(FUZZ_SECONDS) \
	          -max_len=65536 -print_funcs=0 -print_final_stats=1 \
	          -artifact_prefix=$(FUZZ_CORPUS)/$$name/ 2>&1); then \
	    printf 'fuzz: %-10s %s\n' "$$name" "$$(echo "$$out" | \
	        sed -nE 's/^#([0-9]+).*DONE.*cov: ([0-9]+).*corp: ([0-9]+).*/\1 execs, \2 edges, \3 inputs/p' | \
	        tail -1)"; \
	else \
	    printf 'fuzz: %-10s FOUND SOMETHING\n' "$$name"; \
	    echo "$$out" | tail -40; \
	    exit 1; \
	fi

HAVE_FUZZ_CC := $(shell command -v $(FUZZ_CC) 2>/dev/null)

fuzz-build: $(if $(HAVE_FUZZ_CC),$(FUZZ_BIN))
	@$(if $(HAVE_FUZZ_CC),:,echo "fuzz: no $(FUZZ_CC); skipping")

$(FUZZ_DIR)/obj/%.o: src/%.c
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_LIB) -MMD -MP -c -o $@ $<

$(FUZZ_DIR)/%: tests/fuzz/%.c tests/fuzz/fuzz_sink.c $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -o $@ \
	    $< tests/fuzz/fuzz_sink.c $(FUZZ_LIB_OBJ)

$(FUZZ_DIR)/fuzz_snappy: tests/fuzz/fuzz_snappy.c tests/fuzz/fuzz_sink.c tests/snappy_ref.c \
                         $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -Itests -o $@ \
	    $< tests/fuzz/fuzz_sink.c tests/snappy_ref.c $(FUZZ_LIB_OBJ)

$(FUZZ_DIR)/fuzz_lz4: tests/fuzz/fuzz_lz4.c tests/fuzz/fuzz_sink.c tests/lz4_ref.c \
                      $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -Itests -o $@ \
	    $< tests/fuzz/fuzz_sink.c tests/lz4_ref.c $(FUZZ_LIB_OBJ)

HTTP_OBJ := $(FUZZ_DIR)/obj/http.o

$(FUZZ_DIR)/fuzz_httpresp: tests/fuzz/fuzz_httpresp.c tests/fuzz/fuzz_sink.c src/http.c \
                           $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -o $@ \
	    $< tests/fuzz/fuzz_sink.c $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))

fuzz-merge: fuzz-build
	@test -n "$(HAVE_FUZZ_CC)" || { echo "fuzz-merge: no $(FUZZ_CC); skipping"; exit 0; }
	@set -e; for b in $(if $(FUZZ_TARGET),$(FUZZ_DIR)/fuzz_$(FUZZ_TARGET),$(FUZZ_BIN)); do \
	    name=$${b##*/fuzz_}; \
	    dir=$(FUZZ_CORPUS)/$$name; \
	    [ -d $$dir ] || continue; \
	    if find $$dir -name 'crash-*' -o -name 'leak-*' -o -name 'timeout-*' -o -name 'oom-*' \
	        | grep . >/dev/null; then \
	        echo "fuzz-merge: $$dir holds a finding; move it to $(FUZZ_REGRESS)/$$name first"; exit 1; \
	    fi; \
	    rm -rf $$dir.merge; mkdir -p $$dir.merge; \
	    out=$$($$b -merge=1 -max_len=65536 -print_funcs=0 $$dir.merge $$dir 2>&1) \
	        || { echo "$$out" | tail -40; rm -rf $$dir.merge; exit 1; }; \
	    before=$$(find $$dir -type f | wc -l); \
	    rm -rf $$dir; mv $$dir.merge $$dir; \
	    echo "fuzz-merge: $$name -- $$before input(s), $$(find $$dir -type f | wc -l) kept"; \
	done

fuzz-regress: fuzz-build
	@test -n "$(HAVE_FUZZ_CC)" || { echo "fuzz-regress: no $(FUZZ_CC); skipping"; exit 0; }
	@$(MAKE) --no-print-directory -k -j$(FUZZ_JOBS) -Otarget \
	    $(addprefix fuzz-replay-,$(FUZZ_NAMES)) && \
	    echo "fuzz-regress: clean"

fuzz-replay-%:
	@name=$*; dirs=""; \
	[ -d $(FUZZ_REGRESS)/$$name ] && dirs="$$dirs $(FUZZ_REGRESS)/$$name"; \
	[ -d $(FUZZ_CORPUS)/$$name ] && dirs="$$dirs $(FUZZ_CORPUS)/$$name"; \
	[ -n "$$dirs" ] || exit 0; \
	out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) $(FUZZ_DIR)/fuzz_$$name -runs=0 \
	       -print_funcs=0 $$dirs 2>&1) || { echo "$$out" | tail -40; exit 1; }; \
	echo "fuzz-regress: $$name -- $$(find $$dirs -type f | wc -l) input(s) replayed"

DEP += $(FUZZ_LIB_OBJ:.o=.d)

VALGRIND ?= valgrind
bench-redact: tests/bench/bench_redact.c src/redact.c src/util.c src/mono.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_redact $^
	$(BUILD)/bench_redact

bench-gzip: tests/bench/bench_gzip.c src/deflate.c src/util.c src/mono.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_gzip $^
	$(BUILD)/bench_gzip

bench-proto: tests/bench/bench_proto.c src/proto.c src/util.c src/mono.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_proto $^
	$(BUILD)/bench_proto

bench-grpc: tests/bench/bench_grpc.c tests/integration/itlib.c $(OBJ_LIB) $(MBEDTLS_OBJ) \
            $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(filter-out -Wcast-qual,$(CFLAGS)) -Itests -o $(BUILD)/bench_grpc $^ \
	    $(LDLIBS)
	$(BUILD)/bench_grpc

bench-text: tests/bench/bench_text.c $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(LDFLAGS) -o $(BUILD)/bench_text $< \
	    $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ) $(LDLIBS)
	$(BUILD)/bench_text

valgrind: $(UNIT_BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "valgrind: not installed; skipping"; exit 0; }
	ulimit -n 1024 2>/dev/null || true; \
	$(VALGRIND) --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	    --errors-for-leak-kinds=all --track-origins=yes --track-fds=yes \
	    --child-silent-after-fork=yes \
	    --trace-children=yes --trace-children-skip='/bin/*,/sbin/*,/usr/*' \
	    --num-callers=40 --expensive-definedness-checks=yes \
	    --partial-loads-ok=no $(UNIT_BIN)

leakdrill: $(BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "leakdrill: valgrind not installed; skipping"; exit 0; }
	sh scripts/leakdrill.sh $(BIN)

static: static-amd64 static-arm64

SYSROOT_DIR ?= /opt/sysroot
cross-cc = $(CLANG) --target=$(1)-alpine-linux-musl \
           --sysroot=$(SYSROOT_DIR)/$(1)-alpine-linux-musl
CROSS_LDFLAGS := -static-pie -s -fuse-ld=lld -rtlib=libgcc --unwindlib=none \
                 -Wl,-z,pack-relative-relocs

NO_UNWIND   := -fno-asynchronous-unwind-tables -fno-unwind-tables
RELEASE_OPT ?= -O3 $(LTO) $(NO_UNWIND)
PGO         ?= 1
RELEASE_ARCH = $(lastword $(subst -, ,$@))
RELEASE_PGO  = $(patsubst 1,src/pgo/$(RELEASE_ARCH).profdata,$(filter 1 record,$(PGO)))
RELEASE_MAKE = CFLAGS="$(RELEASE_OPT)" LDFLAGS="$(CROSS_LDFLAGS)" LIB_CFLAGS="$(NO_UNWIND)" \
               PGO_PROFILE="$(RELEASE_PGO)"

static-amd64: musl-is-x86_64
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) all

static-arm64: musl-is-aarch64
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) all

musl-is-%:
	@want=$$(cat third_party/musl/VERSION); \
	got=$$(strings -a $(SYSROOT_DIR)/$*-alpine-linux-musl/usr/lib/libc.a | \
	       grep -x -E '[0-9]+\.[0-9]+\.[0-9]+' | sort -u | tr '\n' ' '); \
	[ "$$got" = "$$want " ] || { \
	    echo "musl in $(SYSROOT_DIR)/$*-alpine-linux-musl is '$$got', third_party/musl/VERSION says '$$want'" >&2; \
	    exit 1; }

test-amd64:
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) test

test-arm64:
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) test

test-noh2:
	$(MAKE) BUILD=$(BUILD)/noh2 H2=0 $(BUILD)/noh2/logagent $(BUILD)/noh2/itest test

clean:
	rm -rf $(BUILD)

-include $(DEP)
-include $(ANALYZE_DEP)
